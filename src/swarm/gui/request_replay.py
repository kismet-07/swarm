"""Background request replay thread; performs network I/O only."""
from __future__ import annotations

from PySide6.QtCore import QThread, Signal


class RequestReplayThread(QThread):
    completed = Signal(dict)
    failed = Signal(str)

    def __init__(self, target, url, settings, method, headers, body, cookie):
        super().__init__()
        self._args = (target, url, settings, method, headers, body, cookie)

    def run(self) -> None:
        try:
            from swarm.engines.scanner.engine import send_scanner_request
            observation = send_scanner_request(*self._args)
            truncated = any(
                name == "x-swarm-body-truncated" and value == "true"
                for name, value in observation.headers
            )
            self.completed.emit({
                "url": observation.url,
                "status": observation.status_code,
                "duration_ms": observation.duration_ms,
                "headers": [(name, value) for name, value in observation.headers
                            if name != "x-swarm-body-truncated"],
                "body": observation.body.decode("utf-8", errors="replace"),
                "truncated": truncated,
            })
        except Exception as exc:
            self.failed.emit(type(exc).__name__)
