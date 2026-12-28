"""Dedicated, explicitly authorized local DVWA SQL injection workspace."""

from __future__ import annotations

import multiprocessing
from typing import Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from swarm.config import Settings
from swarm.core.dvwa_assessment import (
    persist_dvwa_sqli_result,
    prepare_dvwa_assessment,
    result_from_worker_payload,
)
from swarm.storage.database import Database


class SqlInjectionLabDialog(QDialog):
    """Run the narrowly scoped DVWA adapter and display the exact payloads sent."""

    TARGET_URL = "http://127.0.0.1/dvwa"

    def __init__(self, database: Database, settings: Settings, parent=None) -> None:
        super().__init__(parent)
        self.database = database
        self.settings = settings
        self.context = None
        self.process = None
        self.event_queue = None
        self._cookie_sender = None
        self._cookie_receiver = None
        self._terminal_event_received = False

        self.setWindowTitle("SWARM - SQL Injection Lab")
        self.setMinimumSize(980, 620)
        layout = QVBoxLayout(self)

        heading = QLabel("SQL Injection Assessment · Local DVWA")
        heading.setObjectName("sectionTitle")
        intro = QLabel(
            "This adapter currently tests only your local DVWA instance at "
            "http://127.0.0.1/dvwa, using three fixed GET checks against "
            "/dvwa/vulnerabilities/sqli/. It is not a general-purpose bug bounty SQLi engine."
        )
        intro.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(intro)

        form = QFormLayout()
        self.target_field = QLineEdit(self.TARGET_URL)
        self.target_field.setReadOnly(True)
        self.cookie_field = QLineEdit()
        self.cookie_field.setEchoMode(QLineEdit.EchoMode.Password)
        self.cookie_field.setPlaceholderText("PHPSESSID=...; security=low")
        self.authorization_note = QLineEdit()
        self.authorization_note.setPlaceholderText(
            "e.g. Owned local DVWA instance for controlled SQL injection testing"
        )
        self.authorization_checkbox = QCheckBox(
            "I own this local DVWA instance or have explicit authorization to test it."
        )
        form.addRow("Authorized target", self.target_field)
        form.addRow("DVWA session cookie", self.cookie_field)
        form.addRow("Authorization note", self.authorization_note)
        form.addRow("", self.authorization_checkbox)
        layout.addLayout(form)

        self.payload_table = QTableWidget(0, 10)
        self.payload_table.setHorizontalHeaderLabels([
            "Test", "Payload", "Endpoint", "Method", "Parameter",
            "HTTP", "Duration", "Response bytes", "Result rows", "Body SHA-256",
        ])
        self.payload_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.payload_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.payload_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        self.payload_table.setWordWrap(True)
        self.payload_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.payload_table.setAlternatingRowColors(True)
        layout.addWidget(self.payload_table, 1)

        self.status_label = QLabel(
            "Ready. Payloads are displayed as each request is prepared. "
            "Session cookies are never written to SWARM records."
        )
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        actions = QHBoxLayout()
        self.run_button = QPushButton("RUN SQLi LAB")
        self.run_button.clicked.connect(self._start_assessment)
        self.close_button = QPushButton("Close")
        self.close_button.clicked.connect(self.close)
        actions.addStretch()
        actions.addWidget(self.run_button)
        actions.addWidget(self.close_button)
        layout.addLayout(actions)

        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self._poll_worker)

    def _start_assessment(self) -> None:
        if self.process is not None:
            return
        if not self.authorization_checkbox.isChecked():
            QMessageBox.warning(
                self, "Authorization required",
                "Confirm that you own this local DVWA instance or have explicit authorization.",
            )
            return
        note = self.authorization_note.text().strip()
        cookie = self.cookie_field.text()
        if not cookie:
            QMessageBox.warning(self, "Session required", "Enter the current DVWA session cookie.")
            return
        try:
            # Core validates the fixed loopback target and persists authorization
            # before any network request is sent.
            self.context = prepare_dvwa_assessment(
                self.database,
                target_url=self.TARGET_URL,
                authorization_note=note,
                confirmed_authorization=True,
            )
        except (ValueError, PermissionError) as exc:
            QMessageBox.warning(self, "Preflight validation failed", str(exc))
            return
        except Exception as exc:
            QMessageBox.critical(
                self, "Unable to prepare assessment",
                f"Could not create the assessment record ({type(exc).__name__}).",
            )
            return

        context = multiprocessing.get_context("spawn")
        self.event_queue = context.Queue(maxsize=16)
        from swarm.gui.sqli_worker import sqli_lab_process_entry
        self._cookie_receiver, self._cookie_sender = context.Pipe(duplex=False)
        self.process = context.Process(
            target=sqli_lab_process_entry,
            args=(
                self.event_queue,
                self.settings.model_dump(mode="python"),
                self.TARGET_URL,
                self._cookie_receiver,
            ),
            name="swarm-dvwa-sqli-worker",
            daemon=True,
        )
        self.cookie_field.clear()
        self.cookie_field.setEnabled(False)
        self.authorization_note.setEnabled(False)
        self.authorization_checkbox.setEnabled(False)
        self.run_button.setEnabled(False)
        self.payload_table.setRowCount(0)
        try:
            self.process.start()
            self._cookie_receiver.close()
            self._cookie_receiver = None
            self._cookie_sender.send(cookie)
            self._cookie_sender.close()
            self._cookie_sender = None
            cookie = ""
        except Exception as exc:
            self._cleanup_worker()
            self.status_label.setText(
                f"Worker could not start ({type(exc).__name__}). No assessment result was recorded."
            )
            return
        self.status_label.setText("SQLi worker started. Waiting for the first test event...")
        self.timer.start()

    def _add_test_event(self, event: dict[str, Any]) -> None:
        expected = {
            "baseline": "1",
            "boolean_true": "1' AND '1'='1",
            "boolean_false": "1' AND '1'='2",
        }
        name = event.get("test_name")
        payload = event.get("payload")
        expected_order = ("baseline", "boolean_true", "boolean_false")
        if self.payload_table.rowCount() >= len(expected_order) or name != expected_order[self.payload_table.rowCount()]:
            raise ValueError("Worker emitted SQLi tests out of the approved sequence.")
        endpoint = event.get("endpoint")
        if (
            name not in expected
            or payload != expected[name]
            or endpoint != "/dvwa/vulnerabilities/sqli/"
            or event.get("method") != "GET"
            or event.get("parameter") != "id"
            or event.get("parameter_location") != "query"
        ):
            raise ValueError("Worker emitted an unexpected SQLi test definition.")
        row = self.payload_table.rowCount()
        self.payload_table.insertRow(row)
        values = [name, payload, endpoint, "GET", "id (query)", "Pending", "Pending", "Pending", "Pending", "Pending"]
        for column, value in enumerate(values):
            self.payload_table.setItem(row, column, QTableWidgetItem(str(value)))
        self.status_label.setText(
            f"Sending {name}: GET {endpoint} · query parameter id · payload: {payload}"
        )

    def _apply_test_result(self, event: dict[str, Any]) -> None:
        names = {"baseline": 0, "boolean_true": 1, "boolean_false": 2}
        name = event.get("test_name")
        if name not in names:
            raise ValueError("Worker returned an unknown SQLi test result.")
        row = names[name]
        if row >= self.payload_table.rowCount():
            raise ValueError("SQLi response arrived before its payload row was displayed.")
        status = event.get("status_code")
        duration = event.get("duration_ms")
        size = event.get("response_bytes")
        digest = event.get("body_sha256")
        rows = event.get("result_rows")
        if (
            type(status) is not int or not 100 <= status <= 599
            or type(duration) is not int or not 0 <= duration <= 60_000
            or type(size) is not int or not 0 <= size <= 10_485_760
            or not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or (rows is not None and (type(rows) is not int or not 0 <= rows <= 100_000))
        ):
            raise ValueError("Worker returned invalid SQLi response metadata.")
        values = [status, f"{duration} ms", size, rows if rows is not None else "N/A", digest]
        for offset, value in enumerate(values, start=5):
            self.payload_table.setItem(row, offset, QTableWidgetItem(str(value)))

    def _apply_result(self, event: dict[str, Any]) -> None:
        result = result_from_worker_payload(event)
        if self.context is None:
            raise ValueError("Assessment authorization context is missing.")
        outcome = persist_dvwa_sqli_result(self.database, self.context, result)
        if outcome.finding_id:
            self.status_label.setText(
                "CONFIRMED: Boolean-based SQL injection. "
                f"Confidence: {round(result.confidence * 100)}%. "
                f"Finding ID: {outcome.finding_id}. "
                "Exact payloads and per-request evidence are stored in the finding record."
            )
        else:
            self.status_label.setText(
                "No SQL injection finding confirmed. The three payloads were sent, "
                "but the response differential did not meet the detector's confirmation rule."
            )
        self._terminal_event_received = True

    def _poll_worker(self) -> None:
        if self.event_queue is None:
            return
        while True:
            try:
                event = self.event_queue.get_nowait()
            except Exception:
                break
            if not isinstance(event, dict):
                continue
            try:
                if event.get("type") == "test_started":
                    self._add_test_event(event)
                elif event.get("type") == "test_completed":
                    self._apply_test_result(event)
                elif event.get("type") == "completed":
                    self._apply_result(event)
                elif event.get("type") == "error":
                    self.status_label.setText(
                        "Assessment failed. Worker error: "
                        f"{str(event.get('error_type', 'UnknownError'))[:80]}. "
                        "Check DVWA login state, security level (Low), and target availability."
                    )
                    self._terminal_event_received = True
            except Exception as exc:
                self.status_label.setText(
                    f"Assessment result rejected ({type(exc).__name__}). "
                    "No finding was persisted from this worker result."
                )
                self._terminal_event_received = True

        if self.process is not None and not self.process.is_alive():
            self.process.join(timeout=0.1)
            if not self._terminal_event_received:
                self.status_label.setText(
                    "SQLi worker exited without a complete result. No finding was persisted."
                )
            self._cleanup_worker()

    def _cleanup_worker(self) -> None:
        self.timer.stop()
        if self.process is not None:
            if self.process.is_alive():
                self.process.terminate()
                self.process.join(timeout=2)
                if self.process.is_alive():
                    self.process.kill()
                    self.process.join(timeout=2)
            try:
                self.process.close()
            except ValueError:
                pass
        if self._cookie_receiver is not None:
            self._cookie_receiver.close()
            self._cookie_receiver = None
        if self._cookie_sender is not None:
            self._cookie_sender.close()
            self._cookie_sender = None
        if self.event_queue is not None:
            self.event_queue.close()
            self.event_queue.join_thread()
        self.process = None
        self.event_queue = None
        self.run_button.setEnabled(True)
        self.cookie_field.setEnabled(True)
        self.authorization_note.setEnabled(True)
        self.authorization_checkbox.setEnabled(True)

    def closeEvent(self, event) -> None:
        if self.process is not None and self.process.is_alive():
            answer = QMessageBox.question(
                self, "Assessment running",
                "Terminate the active SQLi assessment?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.process.terminate()
            self.process.join(timeout=2)
            if self.process.is_alive():
                self.process.kill()
                self.process.join(timeout=2)
        self._cleanup_worker()
        event.accept()
