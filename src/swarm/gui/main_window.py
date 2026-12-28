"""Main PySide6 window for SWARM's scanner and findings workflow."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from sqlalchemy import func, select

from swarm import __version__
from swarm.config import Settings
from swarm.security.scope import ScopeViolation
from swarm.security.scanner_scope import ScannerTarget
from swarm.storage.database import Database
from swarm.storage.models import Project, SecurityFinding, Target


class AssessmentWorkspaceDialog(QDialog):
    """Dedicated assessment workspace opened from a finding's context menu."""

    def __init__(self, engine_name: str, finding: dict[str, str], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"SWARM - {engine_name} Assessment")
        self.setMinimumSize(760, 420)
        layout = QVBoxLayout(self)
        heading = QLabel(f"{engine_name} Assessment")
        heading.setObjectName("sectionTitle")
        description = QLabel(
            "The selected finding is loaded as the assessment starting point. "
            "The specialized verification engine is not yet connected."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(heading)
        layout.addWidget(description)

        form = QFormLayout()
        self.url_input = QLineEdit(finding["url"])
        self.url_input.setReadOnly(True)
        self.parameter_input = QLineEdit(finding["parameter"])
        self.parameter_input.setReadOnly(True)
        self.type_input = QLineEdit(finding["type"])
        self.type_input.setReadOnly(True)
        form.addRow("Finding URL", self.url_input)
        form.addRow("Parameter", self.parameter_input)
        form.addRow("Finding type", self.type_input)
        layout.addLayout(form)

        self.engine_status = QLabel(
            "Finding context loaded. No additional network requests have been sent."
        )
        self.engine_status.setObjectName("statusPanel")
        self.engine_status.setWordWrap(True)
        layout.addWidget(self.engine_status)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class MainWindow(QMainWindow):
    """Dashboard, general Scanner entry point, and centralized findings manager."""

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

        self.setWindowTitle("Security Workflow and Assessment Research Management")
        self.setMinimumSize(1040, 680)
        self.resize(1280, 820)

        self._build_ui()
        self._apply_style()
        self._refresh_dashboard()
        self._refresh_findings()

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
        sidebar_layout.addWidget(brand)
        sidebar_layout.addSpacing(28)

        self.navigation = QListWidget()
        self.navigation.setObjectName("navigation")
        self.navigation.addItems(["Dashboard", "Scanner", "Findings"])
        self.findings_navigation_item = self.navigation.item(2)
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
        self.pages.addWidget(self._build_scanner_page())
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
            "Manage authorized targets, review findings, and route findings to specialized assessment workspaces."
        )
        description.setWordWrap(True)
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

        info = QFrame()
        info.setObjectName("contentCard")
        info_layout = QVBoxLayout(info)
        info_title = QLabel("Assessment workflow")
        info_title.setObjectName("cardTitle")
        info_copy = QLabel(
            "Scanner discovers potential issues. Findings stores and tracks them. "
            "Right-click a finding to copy its URL, mark it as a false positive, "
            "or send it to a specialized SQL Injection or XSS workspace."
        )
        info_copy.setWordWrap(True)
        info_copy.setObjectName("muted")
        info_layout.addWidget(info_title)
        info_layout.addWidget(info_copy)
        layout.addWidget(info)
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

    def _build_scanner_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)

        title = QLabel("Website Vulnerability Scanner")
        title.setObjectName("sectionTitle")
        intro = QLabel(
            "Enter the exact authorized website origin. The initial scope is limited to that origin; "
            "subdomains, additional ports, and external API origins require separate scope configuration."
        )
        intro.setWordWrap(True)
        intro.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(intro)

        form_card = QFrame()
        form_card.setObjectName("contentCard")
        form = QFormLayout(form_card)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        self.target_input = QLineEdit()
        self.target_input.setObjectName("targetInput")
        self.target_input.setPlaceholderText("https://www.example.com")
        form.addRow("Authorized Target", self.target_input)

        self.start_button = QPushButton("Check Vulnerability")
        self.start_button.setObjectName("primaryButton")
        self.start_button.clicked.connect(self._start_scan)
        form.addRow("", self.start_button)
        layout.addWidget(form_card)

        self.scan_status = QLabel("Ready. No scan is currently running.")
        self.scan_status.setObjectName("statusPanel")
        self.scan_status.setWordWrap(True)
        layout.addWidget(self.scan_status)

        self.scan_progress = QProgressBar()
        self.scan_progress.setObjectName("scanProgress")
        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setTextVisible(True)
        self.scan_progress.setFormat("Idle")
        layout.addWidget(self.scan_progress)
        layout.addStretch()
        return page

    def _build_findings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        title = QLabel("Security findings")
        title.setObjectName("sectionTitle")
        description = QLabel(
            "Right-click a finding to copy its complete URL, mark it as a false positive, "
            "or send it to a specialized assessment workspace."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(description)

        self.findings_table = QTableWidget(0, 7)
        self.findings_table.setObjectName("findingsTable")
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Finding", "Target", "Parameter", "Confidence", "Status", "Created"]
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
        self.findings_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.findings_table.customContextMenuRequested.connect(self._show_finding_context_menu)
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
            #sidebarFooter, #metricLabel { color: #8392a6; font-size: 10px; font-weight: 700; }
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
            QLineEdit, QTableWidget { background: #0e141d; border: 1px solid #344255; border-radius: 5px; padding: 8px; selection-background-color: #315a83; }
            QTableWidget { gridline-color: #293647; }
            QHeaderView::section { background: #1a2532; color: #bdc9d8; border: 0; padding: 9px; font-weight: 700; }
            QPushButton { background: #263548; border: 1px solid #3b4c61; border-radius: 5px; padding: 9px 14px; }
            QPushButton:hover { background: #31465f; }
            QPushButton:disabled { color: #6e7c8e; background: #202a36; }
            #primaryButton { background: #2367a5; border: 1px solid #347fbe; color: white; font-weight: 700; }
            #primaryButton:hover { background: #2c78bb; }
            #statusPanel { background: #171f2b; border: 1px solid #2a3748; border-radius: 6px; padding: 12px; }
            QProgressBar { background: #0e141d; border: 1px solid #344255; border-radius: 5px; min-height: 18px; text-align: center; }
            QProgressBar::chunk { background: #2879b8; border-radius: 4px; }
            """
        )

    def _change_page(self, index: int) -> None:
        if 0 <= index < self.pages.count():
            self.pages.setCurrentIndex(index)
            self.page_title.setText(["Dashboard", "Scanner", "Findings"][index])
            if index == 0:
                self._refresh_dashboard()
            elif index == 2:
                self._refresh_findings()

    def _refresh_dashboard(self) -> None:
        with self.database.sessions() as session:
            projects = session.scalar(select(func.count()).select_from(Project)) or 0
            targets = session.scalar(select(func.count()).select_from(Target)) or 0
            findings = session.scalar(select(func.count()).select_from(SecurityFinding)) or 0
        self.metric_projects.value_label.setText(str(projects))
        self.metric_targets.value_label.setText(str(targets))
        self.metric_findings.value_label.setText(str(findings))

    @staticmethod
    def _finding_url(target_url: str, endpoint: str, parameter: str) -> str:
        """Build a copyable URL without inventing or retaining an injection payload."""
        if endpoint.startswith(("http://", "https://")):
            base = endpoint
        else:
            target_parts = urlsplit(target_url)
            if endpoint.startswith("/"):
                base = urlunsplit((target_parts.scheme, target_parts.netloc, endpoint, "", ""))
            else:
                base = urljoin(target_url.rstrip("/") + "/", endpoint)
        parts = urlsplit(base)
        # Retain query parameter names but never copy potentially sensitive values.
        query_pairs = [(key, "") for key, _value in parse_qsl(parts.query, keep_blank_values=True)]
        query = urlencode(query_pairs)
        if parameter and not any(
            key == parameter for key, _value in parse_qsl(query, keep_blank_values=True)
        ):
            query = "&".join(part for part in (query, urlencode({parameter: ""})) if part)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))

    def _refresh_findings(self) -> None:
        with self.database.sessions() as session:
            records = session.execute(
                select(SecurityFinding, Target.base_url)
                .join(Target, SecurityFinding.target_id == Target.id)
                .order_by(SecurityFinding.created_at.desc())
                .limit(500)
            ).all()

        self.findings_table.setRowCount(len(records))
        new_count = 0
        for row, (finding, target_url) in enumerate(records):
            status = getattr(finding, "status", "new")
            if status == "new":
                new_count += 1
            full_url = self._finding_url(target_url, finding.endpoint, finding.parameter)
            values = [
                finding.severity.upper(),
                finding.title,
                target_url,
                finding.parameter,
                f"{finding.confidence}%",
                status.replace("_", " ").title(),
                finding.created_at.strftime("%Y-%m-%d %H:%M"),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if column == 1:
                    item.setToolTip(full_url)
                self.findings_table.setItem(row, column, item)
            self.findings_table.item(row, 0).setData(Qt.ItemDataRole.UserRole, finding.id)
            self.findings_table.item(row, 0).setData(Qt.ItemDataRole.UserRole + 1, full_url)
            self.findings_table.item(row, 0).setData(Qt.ItemDataRole.UserRole + 2, finding.parameter)
            self.findings_table.item(row, 0).setData(Qt.ItemDataRole.UserRole + 3, finding.vulnerability_type)
            self.findings_table.item(row, 0).setData(Qt.ItemDataRole.UserRole + 4, status)

        self.findings_navigation_item.setText(
            f"Findings ({new_count})" if new_count else "Findings"
        )

    def _selected_finding_context(self, row: int) -> dict[str, str] | None:
        item = self.findings_table.item(row, 0)
        if item is None:
            return None
        return {
            "id": str(item.data(Qt.ItemDataRole.UserRole)),
            "url": str(item.data(Qt.ItemDataRole.UserRole + 1)),
            "parameter": str(item.data(Qt.ItemDataRole.UserRole + 2) or ""),
            "type": str(item.data(Qt.ItemDataRole.UserRole + 3) or ""),
            "status": str(item.data(Qt.ItemDataRole.UserRole + 4) or "new"),
        }

    def _show_finding_context_menu(self, position) -> None:
        index = self.findings_table.indexAt(position)
        if not index.isValid():
            return
        self.findings_table.selectRow(index.row())
        finding = self._selected_finding_context(index.row())
        if finding is None:
            return

        menu = QMenu(self)
        copy_action = menu.addAction("Copy URL")
        false_positive_action = menu.addAction("Mark as False Positive")
        menu.addSeparator()
        sqli_action = menu.addAction("Send to SQL Injection")
        xss_action = menu.addAction("Send to XSS")
        if finding["status"] == "false_positive":
            false_positive_action.setEnabled(False)
        selected = menu.exec(self.findings_table.viewport().mapToGlobal(position))
        if selected == copy_action:
            QApplication.clipboard().setText(finding["url"])
        elif selected == false_positive_action:
            self._mark_false_positive(finding["id"])
        elif selected == sqli_action:
            self._open_assessment_workspace("SQL Injection", finding)
        elif selected == xss_action:
            self._open_assessment_workspace("XSS", finding)

    def _mark_false_positive(self, finding_id: str) -> None:
        try:
            with self.database.sessions.begin() as session:
                finding = session.get(SecurityFinding, finding_id)
                if finding is None:
                    raise ValueError("Finding no longer exists.")
                finding.status = "false_positive"
        except Exception as exc:
            QMessageBox.critical(
                self, "Unable to update finding",
                f"Could not mark this finding as false positive ({type(exc).__name__}).",
            )
            return
        self._refresh_findings()
        self._refresh_dashboard()

    def _open_assessment_workspace(self, engine_name: str, finding: dict[str, str]) -> None:
        dialog = AssessmentWorkspaceDialog(engine_name, finding, self)
        dialog.exec()

    def _start_scan(self) -> None:
        target_url = self.target_input.text().strip()
        try:
            ScannerTarget.from_url(target_url)
        except (ScopeViolation, ValueError) as exc:
            QMessageBox.warning(self, "Invalid target", str(exc))
            return

        # Target parsing is path-prefix aware. The scanner orchestrator and
        # scope-enforced worker are still being implemented.
        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setFormat("Not started")
        self.scan_status.setText(
            "Target syntax and exact path-prefix scope validated. The general-purpose scanner engine "
            "is not connected yet; no network requests were sent."
        )
        QMessageBox.information(
            self,
            "Scanner engine unavailable",
            "The general-purpose Scanner engine is not implemented yet. "
            "SWARM has not sent any requests to this target.",
        )

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API naming
        if self._owns_database:
            self.database.close()
        event.accept()
