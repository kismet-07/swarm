"""Main PySide6 window for the first usable SWARM assessment workflow."""

from __future__ import annotations

import multiprocessing
from queue import Empty
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from sqlalchemy import func, select

from swarm import __app_name__, __version__
from swarm.config import Settings
from swarm.security.local_lab import LocalLabScope, validate_dvwa_cookie
from swarm.core.dvwa_assessment import (
    DvwaAssessmentContext,
    persist_dvwa_sqli_result,
    prepare_dvwa_assessment,
    result_from_worker_payload,
)
from swarm.storage.database import Database
from swarm.storage.models import Project, SecurityFinding, Target
from swarm.gui.worker import assessment_process_entry


class MainWindow(QMainWindow):
    """Dashboard, fixed-scope DVWA SQLi assessment, and findings browser."""

    def __init__(
        self,
        settings: Settings | None = None,
        database: Database | None = None,
    ) -> None:
        super().__init__()
        self.settings = settings or Settings.from_environment()
        self.database = database or Database(self.settings)
        self._owns_database = database is None
        self.database.upgrade_schema()

        self._worker_process: Any | None = None
        self._worker_queue: Any | None = None
        self._assessment_context: DvwaAssessmentContext | None = None
        self._pending_worker_result: dict[str, Any] | None = None
        self._mp_context = multiprocessing.get_context("spawn")

        self.setWindowTitle(f"{__app_name__} v{__version__}")
        self.setMinimumSize(1040, 680)
        self.resize(1280, 820)

        self._build_ui()
        self._apply_style()
        self._refresh_dashboard()
        self._refresh_findings()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(250)
        self._poll_timer.timeout.connect(self._poll_assessment)

    def _build_ui(self) -> None:
        root = QWidget(self)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(218)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(18, 24, 18, 18)

        brand = QLabel("SWARM")
        brand.setObjectName("brand")
        tagline = QLabel("SECURITY ASSESSMENT")
        tagline.setObjectName("tagline")
        sidebar_layout.addWidget(brand)
        sidebar_layout.addWidget(tagline)
        sidebar_layout.addSpacing(28)

        self.navigation = QListWidget()
        self.navigation.setObjectName("navigation")
        self.navigation.addItems(["Dashboard", "SQLi Lab", "Findings"])
        self.navigation.setCurrentRow(0)
        sidebar_layout.addWidget(self.navigation)
        sidebar_layout.addStretch()

        version = QLabel(f"Version {__version__}\nKali Linux · Local")
        version.setObjectName("sidebarFooter")
        sidebar_layout.addWidget(version)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(30, 24, 30, 24)
        content_layout.setSpacing(18)

        header = QHBoxLayout()
        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("pageTitle")
        self.system_status = QLabel("LOCAL DATABASE CONNECTED")
        self.system_status.setObjectName("systemStatus")
        header.addWidget(self.page_title)
        header.addStretch()
        header.addWidget(self.system_status)
        content_layout.addLayout(header)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_dashboard_page())
        self.pages.addWidget(self._build_sqli_page())
        self.pages.addWidget(self._build_findings_page())
        content_layout.addWidget(self.pages)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(content, 1)
        self.setCentralWidget(root)

        self.navigation.currentRowChanged.connect(self._change_page)

    def _build_dashboard_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)

        intro = QLabel("Assessment overview")
        intro.setObjectName("sectionTitle")
        description = QLabel(
            "Review local assessment activity and launch the currently supported lab workflow."
        )
        description.setObjectName("muted")
        layout.addWidget(intro)
        layout.addWidget(description)

        metrics = QHBoxLayout()
        self.metric_projects = self._metric_card("PROJECTS", "0")
        self.metric_targets = self._metric_card("TARGETS", "0")
        self.metric_findings = self._metric_card("FINDINGS", "0")
        metrics.addWidget(self.metric_projects)
        metrics.addWidget(self.metric_targets)
        metrics.addWidget(self.metric_findings)
        layout.addLayout(metrics)

        lab_card = QFrame()
        lab_card.setObjectName("contentCard")
        lab_layout = QVBoxLayout(lab_card)
        lab_title = QLabel("Available assessment")
        lab_title.setObjectName("cardTitle")
        lab_copy = QLabel(
            "DVWA Boolean SQL Injection\n"
            "A fixed, loopback-only assessment with three bounded checks. "
            "This is a lab adapter, not yet the general-purpose SQLi engine."
        )
        lab_copy.setWordWrap(True)
        lab_copy.setObjectName("muted")
        open_button = QPushButton("Open SQLi Lab")
        open_button.setObjectName("primaryButton")
        open_button.clicked.connect(lambda: self.navigation.setCurrentRow(1))
        lab_layout.addWidget(lab_title)
        lab_layout.addWidget(lab_copy)
        lab_layout.addWidget(open_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(lab_card)
        layout.addStretch()
        return page

    def _metric_card(self, caption: str, value: str) -> QFrame:
        card = QFrame()
        card.setObjectName("metricCard")
        card_layout = QVBoxLayout(card)
        label = QLabel(caption)
        label.setObjectName("metricLabel")
        value_label = QLabel(value)
        value_label.setObjectName("metricValue")
        card_layout.addWidget(label)
        card_layout.addWidget(value_label)
        card.value_label = value_label  # type: ignore[attr-defined]
        return card

    def _build_sqli_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)

        title = QLabel("DVWA Boolean SQL Injection")
        title.setObjectName("sectionTitle")
        intro = QLabel(
            "This first GUI workflow supports only your local DVWA instance at "
            "127.0.0.1, HTTP port 80, /dvwa. Other hosts and ports are rejected."
        )
        intro.setWordWrap(True)
        intro.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(intro)

        form_card = QFrame()
        form_card.setObjectName("contentCard")
        form = QFormLayout(form_card)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(14)

        self.target_input = QLineEdit("http://127.0.0.1/dvwa")
        self.target_input.setReadOnly(True)
        self.target_input.setObjectName("targetInput")
        form.addRow("Authorized lab target", self.target_input)

        self.authorization_note = QTextEdit()
        self.authorization_note.setObjectName("authorizationNote")
        self.authorization_note.setPlaceholderText(
            "Example: Owned local DVWA instance for controlled SQL injection testing"
        )
        self.authorization_note.setFixedHeight(82)
        form.addRow("Authorization record", self.authorization_note)

        self.authorization_check = QCheckBox(
            "I own this local DVWA instance or have explicit permission to test it."
        )
        form.addRow("", self.authorization_check)

        self.cookie_input = QLineEdit()
        self.cookie_input.setObjectName("cookieInput")
        self.cookie_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.cookie_input.setPlaceholderText(
            "PHPSESSID=<session>; security=low"
        )
        form.addRow("DVWA session cookie", self.cookie_input)

        self.start_button = QPushButton("Start Boolean SQLi Assessment")
        self.start_button.setObjectName("primaryButton")
        self.start_button.clicked.connect(self._start_assessment)
        form.addRow("", self.start_button)
        layout.addWidget(form_card)

        self.assessment_status = QLabel(
            "Ready. No assessment is currently running."
        )
        self.assessment_status.setObjectName("statusPanel")
        self.assessment_status.setWordWrap(True)
        layout.addWidget(self.assessment_status)

        self.assessment_output = QTableWidget(0, 4)
        self.assessment_output.setObjectName("assessmentOutput")
        self.assessment_output.setHorizontalHeaderLabels(
            ["Check", "HTTP status", "Result rows", "Response bytes"]
        )
        self.assessment_output.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.assessment_output.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.assessment_output.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        layout.addWidget(self.assessment_output, 1)
        return page

    def _build_findings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        title = QLabel("Security findings")
        title.setObjectName("sectionTitle")
        description = QLabel(
            "Persisted findings from completed assessments. Raw session cookies and response bodies are not displayed."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(description)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setObjectName("findingsTable")
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Finding", "Target", "Parameter", "Confidence", "Created"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setAlternatingRowColors(True)
        layout.addWidget(self.findings_table)
        refresh = QPushButton("Refresh findings")
        refresh.clicked.connect(self._refresh_findings)
        layout.addWidget(refresh, 0, Qt.AlignmentFlag.AlignRight)
        return page

    def _apply_style(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget { background: #10151d; color: #e7edf5; font-size: 13px; }
            #sidebar { background: #0b1017; border-right: 1px solid #263241; }
            #brand { color: #f4f7fb; font-size: 27px; font-weight: 800; letter-spacing: 2px; }
            #tagline, #sidebarFooter, #metricLabel { color: #8392a6; font-size: 10px; font-weight: 700; }
            #navigation { background: transparent; border: 0; outline: 0; }
            #navigation::item { padding: 13px 12px; border-radius: 6px; color: #aab7c8; }
            #navigation::item:selected { background: #1c2b3d; color: #ffffff; }
            #pageTitle { font-size: 21px; font-weight: 700; }
            #sectionTitle { font-size: 19px; font-weight: 700; }
            #cardTitle { font-size: 15px; font-weight: 700; }
            #muted { color: #9aa9ba; }
            #systemStatus { color: #74d5a1; font-size: 10px; font-weight: 700; }
            #metricCard, #contentCard { background: #171f2b; border: 1px solid #2a3748; border-radius: 9px; }
            #metricValue { font-size: 28px; font-weight: 700; }
            QLineEdit, QTextEdit, QTableWidget { background: #0e141d; border: 1px solid #344255; border-radius: 5px; padding: 8px; selection-background-color: #315a83; }
            QTableWidget { gridline-color: #293647; }
            QHeaderView::section { background: #1a2532; color: #bdc9d8; border: 0; padding: 9px; font-weight: 700; }
            QPushButton { background: #263548; border: 1px solid #3b4c61; border-radius: 5px; padding: 9px 14px; }
            QPushButton:hover { background: #31465f; }
            QPushButton:disabled { color: #6e7c8e; background: #202a36; }
            #primaryButton { background: #2367a5; border: 1px solid #347fbe; color: white; font-weight: 700; }
            #primaryButton:hover { background: #2c78bb; }
            #statusPanel { background: #171f2b; border: 1px solid #2a3748; border-radius: 6px; padding: 12px; }
            """
        )

    def _change_page(self, index: int) -> None:
        if 0 <= index < self.pages.count():
            self.pages.setCurrentIndex(index)
            self.page_title.setText(
                ["Dashboard", "SQLi Lab", "Findings"][index]
            )
            if index == 0:
                self._refresh_dashboard()
            elif index == 2:
                self._refresh_findings()

    def _refresh_dashboard(self) -> None:
        with self.database.sessions() as session:
            projects = session.scalar(select(func.count()).select_from(Project)) or 0
            targets = session.scalar(select(func.count()).select_from(Target)) or 0
            findings = session.scalar(
                select(func.count()).select_from(SecurityFinding)
            ) or 0
        self.metric_projects.value_label.setText(str(projects))
        self.metric_targets.value_label.setText(str(targets))
        self.metric_findings.value_label.setText(str(findings))

    def _refresh_findings(self) -> None:
        with self.database.sessions() as session:
            records = session.execute(
                select(SecurityFinding, Target.base_url)
                .join(Target, SecurityFinding.target_id == Target.id)
                .order_by(SecurityFinding.created_at.desc())
                .limit(500)
            ).all()

        self.findings_table.setRowCount(len(records))
        for row, (finding, target_url) in enumerate(records):
            values = [
                finding.severity.upper(),
                finding.title,
                target_url,
                finding.parameter,
                f"{finding.confidence}%",
                finding.created_at.strftime("%Y-%m-%d %H:%M"),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.findings_table.setItem(row, column, item)

    def _start_assessment(self) -> None:
        if self._worker_process is not None:
            return
        target_url = self.target_input.text()
        note = self.authorization_note.toPlainText().strip()
        cookie = self.cookie_input.text().strip()

        try:
            LocalLabScope.from_target_url(target_url)
            if not self.authorization_check.isChecked():
                raise PermissionError("Confirm that you are authorized to test this lab.")
            if len(note) < 12:
                raise ValueError("Authorization note must contain at least 12 characters.")
            safe_cookie = validate_dvwa_cookie(cookie)
            context = prepare_dvwa_assessment(
                self.database,
                target_url=target_url,
                authorization_note=note,
                confirmed_authorization=True,
            )
        except (ValueError, PermissionError) as exc:
            QMessageBox.warning(self, "Preflight validation failed", str(exc))
            return
        except Exception as exc:
            QMessageBox.critical(
                self, "Unable to prepare assessment",
                f"Core could not save the authorization record ({type(exc).__name__}).",
            )
            return

        result_queue = self._mp_context.Queue(maxsize=1)
        process = self._mp_context.Process(
            target=assessment_process_entry,
            args=(
                result_queue,
                {
                    "http_timeout_seconds": self.settings.http_timeout_seconds,
                    "max_response_bytes": self.settings.max_response_bytes,
                },
                target_url,
                safe_cookie,
            ),
            name="swarm-dvwa-assessment",
            daemon=False,
        )
        try:
            process.start()
        except Exception as exc:
            result_queue.close()
            QMessageBox.critical(
                self, "Unable to start assessment",
                f"The isolated assessment process could not start ({type(exc).__name__}).",
            )
            return

        self._worker_queue = result_queue
        self._worker_process = process
        self._assessment_context = context
        self._pending_worker_result = None
        self.cookie_input.clear()
        self.authorization_note.setEnabled(False)
        self.authorization_check.setEnabled(False)
        self.start_button.setEnabled(False)
        self.assessment_output.setRowCount(0)
        self.assessment_status.setText(
            "Assessment running in an isolated worker process. The GUI remains responsive."
        )
        self._poll_timer.start()

    def _poll_assessment(self) -> None:
        if self._worker_queue is None or self._worker_process is None:
            self._poll_timer.stop()
            return

        try:
            candidate = self._worker_queue.get_nowait()
            if isinstance(candidate, dict):
                self._pending_worker_result = candidate
        except Empty:
            pass
        except (EOFError, OSError):
            self._pending_worker_result = {
                "ok": False,
                "error_type": "WorkerCommunicationError",
            }

        process = self._worker_process
        # Queue data can arrive just before the child exits. Do not close a
        # still-running multiprocessing.Process object.
        if process.is_alive():
            return

        result = self._pending_worker_result
        if result is None:
            result = {"ok": False, "error_type": f"WorkerExit{process.exitcode}"}

        process.join()
        process.close()
        self._worker_queue.close()
        self._worker_queue.join_thread()
        self._worker_process = None
        self._worker_queue = None
        self._pending_worker_result = None
        self._poll_timer.stop()
        self.authorization_note.setEnabled(True)
        self.authorization_check.setEnabled(True)
        self.start_button.setEnabled(True)

        if not result.get("ok"):
            self.assessment_status.setText(
                f"Assessment failed. Error category: {result.get('error_type', 'Unknown')}."
            )
            self._assessment_context = None
            return

        try:
            if self._assessment_context is None:
                raise RuntimeError("Missing Core assessment context.")
            typed_result = result_from_worker_payload(result)
            outcome = persist_dvwa_sqli_result(
                self.database,
                self._assessment_context,
                typed_result,
            )
        except Exception as exc:
            self.assessment_status.setText(
                f"Core could not persist the assessment result ({type(exc).__name__})."
            )
            self._assessment_context = None
            return

        self._assessment_context = None
        checks = result.get("observations", [])
        self.assessment_output.setRowCount(len(checks))
        for row, check in enumerate(checks):
            values = [
                check.get("test_name", ""),
                check.get("status_code", ""),
                check.get("result_rows", ""),
                check.get("response_bytes", ""),
            ]
            for column, value in enumerate(values):
                self.assessment_output.setItem(row, column, QTableWidgetItem(str(value)))

        if typed_result.vulnerable:
            self.assessment_status.setText(
                "BOOLEAN-BASED SQL INJECTION CONFIRMED · "
                f"High severity · {round(typed_result.confidence * 100)}% confidence · "
                f"Finding ID: {outcome.finding_id}"
            )
        else:
            self.assessment_status.setText(
                "Assessment completed. This bounded boolean test did not confirm SQL injection."
            )
        self._refresh_dashboard()
        self._refresh_findings()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API naming
        if self._worker_process is not None:
            QMessageBox.information(
                self,
                "Assessment result pending",
                "Wait for the worker result to be collected and saved before closing SWARM.",
            )
            event.ignore()
            return
        if self._owns_database:
            self.database.close()
        event.accept()
