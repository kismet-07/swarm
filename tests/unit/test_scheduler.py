from __future__ import annotations

import threading
import time

import pytest

from swarm.core.orchestration.scheduler import (
    QueueFullError, ScanScheduler, ScanTask, TaskKind, TaskState,
)


def _handlers(fn=None):
    fn = fn or (lambda task, context: task.payload.get("value"))
    return {kind: fn for kind in TaskKind}


def test_bounded_queue_rejects_overflow_and_recovers():
    gate = threading.Event()
    scheduler = ScanScheduler(
        _handlers(lambda task, context: (gate.wait(1), task.task_id)[1]),
        lambda outcome: None, queue_capacity=1,
        workers={kind: 1 for kind in TaskKind},
    )
    scheduler.start()
    task1 = ScanTask("1", TaskKind.DISCOVERY, "target", "one")
    task2 = ScanTask("2", TaskKind.DISCOVERY, "target", "two")
    task3 = ScanTask("3", TaskKind.DISCOVERY, "target", "three")
    scheduler.submit(task1)
    time.sleep(0.05)
    scheduler.submit(task2)
    with pytest.raises(QueueFullError):
        scheduler.submit(task3)
    gate.set()
    assert scheduler.wait_for_idle(2)
    assert scheduler.snapshot()["outstanding"] == 0
    scheduler.shutdown()


def test_deduplicates_queued_and_running_tasks_until_persisted():
    gate = threading.Event()
    persisted = []
    scheduler = ScanScheduler(
        _handlers(lambda task, context: (gate.wait(1), "ok")[1]),
        persisted.append, workers={kind: 1 for kind in TaskKind},
    )
    scheduler.start()
    task = ScanTask("one", TaskKind.DISCOVERY, "t", "same")
    assert scheduler.submit(task) is True
    assert scheduler.submit(ScanTask("two", TaskKind.DISCOVERY, "t", "same")) is False
    gate.set()
    assert scheduler.wait_for_idle(2)
    assert len(persisted) == 1
    assert scheduler.submit(ScanTask("three", TaskKind.DISCOVERY, "t", "same")) is True
    assert scheduler.wait_for_idle(2)
    scheduler.shutdown()


def test_handler_failure_is_isolated_and_retry_ceiling_is_honored():
    calls = {"bad": 0, "good": 0}
    outcomes = []

    def handler(task, context):
        calls[task.task_id] += 1
        if task.task_id == "bad":
            raise RuntimeError("do not forward exception text")
        return "ok"

    scheduler = ScanScheduler(_handlers(handler), outcomes.append)
    scheduler.start()
    scheduler.submit(ScanTask("bad", TaskKind.DISCOVERY, "t", "bad", max_retries=1))
    scheduler.submit(ScanTask("good", TaskKind.DISCOVERY, "t", "good"))
    assert scheduler.wait_for_idle(2)
    scheduler.shutdown()
    assert calls == {"bad": 2, "good": 1}
    states = {item.task.task_id: item.state for item in outcomes}
    assert states == {"bad": TaskState.FAILED, "good": TaskState.SUCCEEDED}


def test_cancellation_marks_queued_work_and_keeps_accounting_consistent():
    gate = threading.Event()
    outcomes = []
    scheduler = ScanScheduler(
        _handlers(lambda task, context: (gate.wait(1), context.checkpoint())[1]),
        outcomes.append, workers={kind: 1 for kind in TaskKind},
    )
    scheduler.start()
    scheduler.submit(ScanTask("active", TaskKind.DISCOVERY, "t", "active", timeout_seconds=2))
    time.sleep(0.05)
    scheduler.submit(ScanTask("queued", TaskKind.DISCOVERY, "t", "queued"))
    scheduler.shutdown(cancel_pending=True, timeout=2)
    assert scheduler.snapshot()["outstanding"] == 0
    assert {item.task.task_id for item in outcomes} == {"active", "queued"}
    assert all(item.state == TaskState.CANCELLED for item in outcomes)


def test_per_target_concurrency_is_bounded():
    lock = threading.Lock()
    active = {"count": 0, "max": 0}
    release = threading.Event()

    def handler(task, context):
        with lock:
            active["count"] += 1
            active["max"] = max(active["max"], active["count"])
        release.wait(1)
        with lock:
            active["count"] -= 1

    scheduler = ScanScheduler(
        _handlers(handler), lambda outcome: None,
        workers={kind: 3 for kind in TaskKind}, per_target_concurrency=1,
    )
    scheduler.start()
    for i in range(3):
        scheduler.submit(ScanTask(str(i), TaskKind.DISCOVERY, "same-target", str(i)))
    time.sleep(0.1)
    release.set()
    assert scheduler.wait_for_idle(2)
    scheduler.shutdown()
    assert active["max"] == 1


def test_task_payload_is_immutable_after_submission_contract_creation():
    from swarm.core.orchestration.scheduler import ScanTask
    payload = {"endpoint": "/search"}
    task = ScanTask("immutable", TaskKind.DISCOVERY, "t", "immutable", payload=payload)
    payload["endpoint"] = "/changed"
    assert task.payload["endpoint"] == "/search"
    with pytest.raises(TypeError):
        task.payload["endpoint"] = "/mutated"


def test_cooperative_deadline_marks_slow_handler_timed_out():
    from swarm.core.orchestration.scheduler import TaskState
    outcomes = []
    scheduler = ScanScheduler(
        _handlers(lambda task, context: time.sleep(0.06)),
        outcomes.append,
    )
    scheduler.start()
    scheduler.submit(ScanTask(
        "slow", TaskKind.DISCOVERY, "t", "slow", timeout_seconds=0.02,
    ))
    assert scheduler.wait_for_idle(2)
    scheduler.shutdown()
    assert outcomes[0].state == TaskState.TIMED_OUT


def test_graceful_shutdown_drains_accepted_work():
    outcomes = []
    scheduler = ScanScheduler(
        _handlers(lambda task, context: task.task_id),
        outcomes.append,
    )
    scheduler.start()
    scheduler.submit(ScanTask("first", TaskKind.DISCOVERY, "t", "first"))
    scheduler.submit(ScanTask("second", TaskKind.DISCOVERY, "t", "second"))
    scheduler.shutdown(cancel_pending=False, timeout=2)
    assert {item.state for item in outcomes} == {TaskState.SUCCEEDED}
    assert scheduler.snapshot()["outstanding"] == 0


def test_task_rejects_unknown_kind_and_non_finite_timeout():
    with pytest.raises(ValueError):
        ScanTask("bad-kind", "discovery", "t", "bad")
    with pytest.raises(ValueError):
        ScanTask("bad-timeout", TaskKind.DISCOVERY, "t", "bad", timeout_seconds=float("nan"))
