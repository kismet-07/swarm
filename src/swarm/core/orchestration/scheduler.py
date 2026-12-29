"""Central bounded scheduler primitives for SWARM's staged scan pipeline.

Handlers perform network work only. The scheduler serializes result persistence
on its result thread; handlers must use bounded I/O timeouts and call
TaskContext.checkpoint() around cancellable work.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
import queue
import threading
import time
from typing import Any, Callable, Mapping
from types import MappingProxyType


class TaskKind(str, Enum):
    DISCOVERY = "discovery"
    INITIAL_DETECTION = "initial_detection"
    VERIFICATION = "verification"


class TaskState(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    RETRYING = "retrying"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class SchedulerError(RuntimeError):
    """Base scheduler error."""


class QueueFullError(SchedulerError):
    """Raised when a bounded task queue cannot accept another task."""


class TaskCancelledError(SchedulerError):
    """Raised when a task observes cancellation."""


class TaskTimeoutError(SchedulerError):
    """Raised when a task exceeds its cooperative deadline."""


@dataclass(frozen=True, slots=True)
class ScanTask:
    task_id: str
    kind: TaskKind
    target_id: str
    dedupe_key: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    timeout_seconds: float = 30.0
    max_retries: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.kind, TaskKind):
            raise ValueError("kind must be a TaskKind")
        if not self.task_id or not self.target_id or not self.dedupe_key:
            raise ValueError("task_id, target_id, and dedupe_key are required")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if self.max_retries < 0:
            raise ValueError("max_retries cannot be negative")
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))


@dataclass(frozen=True, slots=True)
class TaskOutcome:
    task: ScanTask
    state: TaskState
    result: Any = None
    error_type: str | None = None
    attempts: int = 1
    duration_seconds: float = 0.0


class TaskContext:
    """Cooperative cancellation/deadline context passed to every handler."""

    def __init__(self, cancel_event: threading.Event, timeout_seconds: float) -> None:
        self._cancel_event = cancel_event
        self._deadline = time.monotonic() + timeout_seconds

    @property
    def cancel_event(self) -> threading.Event:
        return self._cancel_event

    def checkpoint(self) -> None:
        if self._cancel_event.is_set():
            raise TaskCancelledError("task cancelled")
        if time.monotonic() >= self._deadline:
            raise TaskTimeoutError("task deadline exceeded")


@dataclass(slots=True)
class _QueuedTask:
    task: ScanTask
    attempts: int = 0


_STOP = object()


class ScanScheduler:
    """Bounded, per-kind worker queues with dedupe and serialized persistence."""

    def __init__(
        self,
        handlers: Mapping[TaskKind, Callable[[ScanTask, TaskContext], Any]],
        persist_result: Callable[[TaskOutcome], None],
        *,
        event_handler: Callable[[dict[str, Any]], None] | None = None,
        queue_capacity: int = 256,
        workers: Mapping[TaskKind, int] | None = None,
        per_target_concurrency: int = 2,
    ) -> None:
        if queue_capacity < 1 or per_target_concurrency < 1:
            raise ValueError("queue_capacity and per_target_concurrency must be positive")
        self._handlers = dict(handlers)
        if set(self._handlers) != set(TaskKind):
            raise ValueError("a handler is required for every TaskKind")
        self._persist_result = persist_result
        self._event_handler = event_handler or (lambda event: None)
        self._workers_per_kind = {kind: (workers or {}).get(kind, 1) for kind in TaskKind}
        if any(count < 1 for count in self._workers_per_kind.values()):
            raise ValueError("each task kind requires at least one worker")
        self._queues = {kind: queue.Queue(maxsize=queue_capacity) for kind in TaskKind}
        self._results: queue.Queue[TaskOutcome | object] = queue.Queue()
        self._per_target_limit = per_target_concurrency
        self._target_slots: dict[str, threading.BoundedSemaphore] = {}
        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._dedupe: set[tuple[TaskKind, str, str]] = set()
        self._outstanding = 0
        self._accepted = self._completed = self._failed = self._cancelled = 0
        self._started = False
        self._stopping = False
        self._idle = threading.Event()
        self._idle.set()
        self._threads: list[threading.Thread] = []
        self._result_thread: threading.Thread | None = None

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            if self._stopping:
                raise SchedulerError("a stopped scheduler cannot be restarted")
            self._started = True
            self._result_thread = threading.Thread(
                target=self._result_loop, name="swarm-result-persistence", daemon=True
            )
            self._result_thread.start()
            for kind, count in self._workers_per_kind.items():
                for index in range(count):
                    thread = threading.Thread(
                        target=self._worker_loop, args=(kind,),
                        name=f"swarm-{kind.value}-{index + 1}", daemon=True,
                    )
                    thread.start()
                    self._threads.append(thread)

    def submit(self, task: ScanTask) -> bool:
        """Submit once. Returns False for duplicate; raises when queue is full."""
        key = (task.kind, task.target_id, task.dedupe_key)
        with self._lock:
            if not self._started or self._stopping:
                raise SchedulerError("scheduler is not accepting tasks")
            if key in self._dedupe:
                return False
            self._dedupe.add(key)
            self._outstanding += 1
            self._accepted += 1
            self._idle.clear()
            try:
                self._queues[task.kind].put_nowait(_QueuedTask(task))
            except queue.Full as exc:
                self._dedupe.remove(key)
                self._outstanding -= 1
                self._accepted -= 1
                if self._outstanding == 0:
                    self._idle.set()
                raise QueueFullError(f"{task.kind.value} queue is full") from exc
        self._emit({"type": "task_queued", "task_id": task.task_id, "kind": task.kind.value})
        return True

    def _target_semaphore(self, target_id: str) -> threading.BoundedSemaphore:
        with self._lock:
            return self._target_slots.setdefault(
                target_id, threading.BoundedSemaphore(self._per_target_limit)
            )

    def _worker_loop(self, kind: TaskKind) -> None:
        work_queue = self._queues[kind]
        while True:
            item = work_queue.get()
            try:
                if item is _STOP:
                    return
                queued: _QueuedTask = item
                self._run_one(queued)
            finally:
                work_queue.task_done()

    def _run_one(self, queued: _QueuedTask) -> None:
        task = queued.task
        slot = self._target_semaphore(task.target_id)
        while True:
            queued.attempts += 1
            started = time.monotonic()
            context = TaskContext(self._cancel_event, task.timeout_seconds)
            acquired = False
            try:
                while not acquired:
                    context.checkpoint()
                    acquired = slot.acquire(timeout=min(0.1, task.timeout_seconds))
                context.checkpoint()
                self._emit({"type": "task_started", "task_id": task.task_id,
                            "kind": task.kind.value, "attempt": queued.attempts})
                result = self._handlers[task.kind](task, context)
                context.checkpoint()
                outcome = TaskOutcome(task, TaskState.SUCCEEDED, result=result,
                                      attempts=queued.attempts,
                                      duration_seconds=time.monotonic() - started)
            except TaskTimeoutError:
                outcome = TaskOutcome(task, TaskState.TIMED_OUT, error_type="TaskTimeoutError",
                                      attempts=queued.attempts,
                                      duration_seconds=time.monotonic() - started)
            except TaskCancelledError:
                outcome = TaskOutcome(task, TaskState.CANCELLED, error_type="TaskCancelledError",
                                      attempts=queued.attempts,
                                      duration_seconds=time.monotonic() - started)
            except Exception as exc:
                if not self._cancel_event.is_set() and queued.attempts <= task.max_retries:
                    self._emit({"type": "task_retrying", "task_id": task.task_id,
                                "attempt": queued.attempts, "error_type": type(exc).__name__})
                    if acquired:
                        slot.release()
                        acquired = False
                    continue
                outcome = TaskOutcome(task, TaskState.FAILED, error_type=type(exc).__name__,
                                      attempts=queued.attempts,
                                      duration_seconds=time.monotonic() - started)
            except BaseException as exc:
                # An unexpected BaseException must not silently kill a worker
                # and strand the scheduler's outstanding-task count.
                outcome = TaskOutcome(task, TaskState.FAILED, error_type=type(exc).__name__,
                                      attempts=queued.attempts,
                                      duration_seconds=time.monotonic() - started)
            finally:
                if acquired:
                    slot.release()
            self._results.put(outcome)
            return

    def _result_loop(self) -> None:
        while True:
            outcome = self._results.get()
            try:
                if outcome is _STOP:
                    return
                assert isinstance(outcome, TaskOutcome)
                persistence_error = None
                try:
                    self._persist_result(outcome)
                except Exception as exc:
                    persistence_error = type(exc).__name__
                with self._lock:
                    self._outstanding -= 1
                    self._dedupe.discard(
                        (outcome.task.kind, outcome.task.target_id, outcome.task.dedupe_key)
                    )
                    if outcome.state == TaskState.SUCCEEDED and persistence_error is None:
                        self._completed += 1
                    elif outcome.state == TaskState.CANCELLED:
                        self._cancelled += 1
                    else:
                        self._failed += 1
                    if self._outstanding == 0:
                        self._idle.set()
                event = {"type": "task_finished", "task_id": outcome.task.task_id,
                         "state": outcome.state.value, "attempts": outcome.attempts}
                if persistence_error:
                    event["persistence_error"] = persistence_error
                self._emit(event)
            finally:
                self._results.task_done()

    def _emit(self, event: dict[str, Any]) -> None:
        try:
            self._event_handler(event)
        except Exception:
            # Observability must never terminate task execution or persistence.
            pass

    def wait_for_idle(self, timeout: float | None = None) -> bool:
        """Wait until queued, running, and persistence work have all settled."""
        return self._idle.wait(timeout)

    def snapshot(self) -> dict[str, int | bool]:
        with self._lock:
            return {
                "accepted": self._accepted, "completed": self._completed,
                "failed": self._failed, "cancelled": self._cancelled,
                "outstanding": self._outstanding, "running": self._started and not self._stopping,
            }

    def shutdown(self, *, cancel_pending: bool = True, timeout: float = 5.0) -> None:
        """Stop admission and join owned threads without blocking past timeout."""
        first_call = False
        with self._lock:
            if not self._stopping:
                self._stopping = True
                if cancel_pending:
                    self._cancel_event.set()
                first_call = True
        if first_call and cancel_pending:
            for work_queue in self._queues.values():
                while True:
                    try:
                        item = work_queue.get_nowait()
                    except queue.Empty:
                        break
                    try:
                        if item is not _STOP:
                            queued: _QueuedTask = item
                            self._results.put(TaskOutcome(
                                queued.task, TaskState.CANCELLED,
                                error_type="TaskCancelledError", attempts=queued.attempts,
                            ))
                    finally:
                        work_queue.task_done()
        if first_call and not cancel_pending:
            # Prefer a graceful drain, but escalate to cancellation at the
            # deadline rather than waiting forever on a blocked handler.
            if not self.wait_for_idle(timeout):
                self._cancel_event.set()
                for work_queue in self._queues.values():
                    while True:
                        try:
                            item = work_queue.get_nowait()
                        except queue.Empty:
                            break
                        try:
                            if item is not _STOP:
                                queued: _QueuedTask = item
                                self._results.put(TaskOutcome(
                                    queued.task, TaskState.CANCELLED,
                                    error_type="TaskCancelledError", attempts=queued.attempts,
                                ))
                        finally:
                            work_queue.task_done()
        if first_call:
            for kind, count in self._workers_per_kind.items():
                for _ in range(count):
                    self._queues[kind].put(_STOP)
        deadline = time.monotonic() + max(0.0, timeout)
        for thread in self._threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in self._threads):
            # Python cannot safely kill a blocked thread. Leave the daemon
            # persistence thread alive so eventual worker results are not lost.
            return
        self._results.join()
        if self._result_thread is not None and self._result_thread.is_alive():
            self._results.put(_STOP)
            self._result_thread.join(timeout=max(0.0, deadline - time.monotonic()))
