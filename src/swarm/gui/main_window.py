"""Main PySide6 window for SWARM's scanner and findings workflow."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from html import escape as html_escape
from html.parser import HTMLParser
import json
import multiprocessing
import re

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QTextCursor

from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QComboBox,
    QCheckBox,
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
    QScrollArea,
    QStackedWidget,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QTabWidget,
    QTextEdit,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)
from sqlalchemy import case, delete, func, select
from sqlalchemy.exc import IntegrityError

from swarm import __version__
from swarm.config import Settings
from swarm.security.scope import ScopeViolation
from swarm.security.scanner_scope import ScannerTarget
from swarm.engines.scanner.engine import validate_cookie_header, validate_replay_headers
from swarm.storage.database import Database
from swarm.storage.models import (
    Base, AuthorizationGrant, DiscoveryEndpointSource, DiscoveredEndpoint,
    DiscoveredParameter, HttpObservation, Project, SecurityFinding, Target,
)


MAX_GUI_DUMP_COLUMNS = 100
# The engine permits 64 KiB per raw field. Binary values are represented as
# 0x-prefixed hex, so their rendered cell can be slightly over 128 KiB.
MAX_GUI_DUMP_CELL_CHARS = 131074

_SUPPORTED_SQLI_DBMS_KEYS = frozenset({
    "mysql", "postgresql", "microsoft_sql_server", "oracle", "sqlite", "ibm_db2",
})


def _normalize_sqli_dbms_key(value: object) -> str:
    """Preserve only DBMS keys with an explicit capability-registry entry."""
    if not isinstance(value, str):
        return ""
    normalized = value.strip().lower()
    return normalized if normalized in _SUPPORTED_SQLI_DBMS_KEYS else ""



def _valid_dbms_database_metadata_evidence(evidence: dict) -> bool:
    """Validate database-name evidence emitted by each supported extraction channel."""
    if evidence.get("detection") != "dbms_database_metadata":
        return False
    if evidence.get("payload_values_stored") is not False:
        return False
    dbms = evidence.get("dbms")
    technique = evidence.get("technique")
    name = evidence.get("database_name")
    if not isinstance(name, str) or not name or any(ord(char) < 0x20 or ord(char) == 0x7f for char in name):
        return False
    if dbms == "mysql":
        if len(name) > 64 or not re.fullmatch(r"[A-Za-z0-9_$.-]+", name):
            return False
        if technique == "current_database":
            return evidence.get("metadata_marker") == "hex_delimited_result"
        if technique in {"boolean_blind_metadata", "error_based_metadata"}:
            return "metadata_marker" not in evidence
        return False
    if dbms in {"postgresql", "microsoft_sql_server", "oracle", "ibm_db2"}:
        valid_name = (
            len(name) <= 128
            and re.fullmatch(r"[A-Za-z0-9_$.-]+", name) is not None
        )
        if technique == "current_database":
            return valid_name and evidence.get("metadata_marker") == "named_result_marker"
        if technique == "boolean_blind_metadata":
            # Boolean extraction returns a decoded identifier from repeatable
            # dialect predicates; it does not use a rendered named marker.
            return valid_name and "metadata_marker" not in evidence
        return False
    return False



class _SafePreviewParser(HTMLParser):
    """Render a passive, sanitized HTML preview without active browser features."""

    _allowed = {
        "html", "body", "main", "header", "footer", "nav", "section", "article",
        "aside", "div", "span", "p", "br", "hr", "h1", "h2", "h3", "h4", "h5",
        "h6", "strong", "b", "em", "i", "u", "s", "small", "sub", "sup",
        "ul", "ol", "li", "dl", "dt", "dd", "table", "thead", "tbody", "tfoot",
        "tr", "td", "th", "caption", "pre", "code", "blockquote", "label",
        "a", "form", "input", "button", "select", "option", "textarea", "style",
    }
    _void = {"br", "hr", "input"}
    _drop_content = {"script", "iframe", "object", "embed", "svg", "math"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.output: list[str] = []
        self._blocked: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if self._blocked:
            if tag in self._drop_content:
                self._blocked.append(tag)
            return
        if tag in self._drop_content:
            self._blocked.append(tag)
            return
        if tag == "img":
            values = dict(attrs)
            alt = values.get("alt", "")
            if alt:
                self.output.append(f"[Image: {html_escape(alt[:300])}]")
            return
        if tag not in self._allowed:
            return
        if tag == "style":
            self._in_style = True
            self.output.append("<style>")
            return
        safe_attrs = []
        for name, value in attrs:
            name = name.lower()
            if name in {"class", "id", "title", "colspan", "rowspan", "width", "height", "align", "type", "placeholder", "disabled"}:
                safe_attrs.append(f' {name}="{html_escape((value or "")[:300], quote=True)}"')
            elif name == "style" and value and not re.search(
                r"(?i)(url\s*\(|expression\s*\(|@import|behavior\s*:|-moz-binding)",
                value,
            ):
                safe_attrs.append(f' style="{html_escape(value[:1000], quote=True)}"')
        self.output.append(f"<{tag}{''.join(safe_attrs)}>")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self._blocked:
            if tag == self._blocked[-1]:
                self._blocked.pop()
            elif tag in self._blocked:
                self._blocked = self._blocked[:len(self._blocked) - 1 - self._blocked[::-1].index(tag)]
            return
        if tag == "style" and self._in_style:
            self._in_style = False
            self.output.append("</style>")
            return
        if tag in self._allowed and tag not in self._void:
            self.output.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._blocked:
            return
        if self._in_style:
            safe_css = re.sub(
                r"(?is)(url\s*\([^)]*\)|@import[^;]*;|expression\s*\([^)]*\)|javascript:|behavior\s*:\s*[^;]*|-moz-binding)",
                "",
                data,
            )
            self.output.append(safe_css[:20000])
        else:
            self.output.append(html_escape(data))

    def render(self, source: str) -> str:
        self.feed(source[:2_000_000])
        self.close()
        return "".join(self.output)



def _safe_integrity_error_detail(exc: IntegrityError) -> str:
    """Describe a database constraint failure without exposing SQL or bound values."""
    original = getattr(exc, "orig", None)
    diagnostic = getattr(original, "diag", None)
    constraint_name = getattr(diagnostic, "constraint_name", None)
    if isinstance(constraint_name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", constraint_name):
        return f"result_persistence:IntegrityError constraint={constraint_name}"
    message = str(original or "").splitlines()[0][:180]
    safe_prefixes = (
        "UNIQUE constraint failed:",
        "NOT NULL constraint failed:",
        "CHECK constraint failed:",
        "FOREIGN KEY constraint failed",
    )
    safe_message = next((message for prefix in safe_prefixes if message.startswith(prefix)), "")
    if safe_message:
        return f"result_persistence:IntegrityError ({safe_message})"
    return "result_persistence:IntegrityError constraint=unknown"


def _safe_response_header_value(name: str, value: str) -> str:
    """Redact response credentials before rendering them in the request workbench."""
    normalized = name.strip().lower()
    if normalized in {
        "authorization", "proxy-authorization", "cookie", "www-authenticate",
        "proxy-authenticate", "x-api-key", "x-auth-token",
    }:
        return "<redacted>"
    if normalized in {"set-cookie", "set-cookie2"}:
        cookie_pair, separator, attributes = value.partition(";")
        cookie_name = cookie_pair.partition("=")[0][:128] or "cookie"
        return f"{cookie_name}=<redacted>" + (f";{attributes}" if separator else "")
    return value

def _safe_preview_html(body: str, content_type: str) -> str:
    """Prepare response content for QTextBrowser; scripts, forms and remote assets are inert."""
    if "html" not in (content_type or "").lower():
        return f"<html><body><pre>{html_escape((body or '')[:2_000_000])}</pre></body></html>"
    parser = _SafePreviewParser()
    try:
        safe = parser.render(body or "")
    except Exception:
        safe = f"<pre>{html_escape((body or '')[:2_000_000])}</pre>"
    default_style = """
    <style>
      body { font-family: Arial, sans-serif; font-size: 10pt; color: #202b38;
             background: #ffffff; margin: 16px; line-height: 1.45; }
      h1,h2,h3,h4 { color: #173b5e; margin: 12px 0 7px; }
      p { margin: 6px 0; }
      a { color: #1769aa; text-decoration: underline; }
      ul,ol { margin-top: 5px; margin-bottom: 8px; }
      table { border-collapse: collapse; margin: 8px 0; }
      th,td { border: 1px solid #b8c4d0; padding: 5px 8px; }
      th { background: #e7eef5; }
      pre,code { background: #f1f4f7; color: #243447; }
      pre { padding: 8px; white-space: pre-wrap; }
      input,button,select,textarea { border: 1px solid #9aa9b8; padding: 3px 6px; }
    </style>
    """
    return f"<html><head>{default_style}</head><body>{safe}</body></html>"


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
            "The selected finding is context only. It is not automatically retested. "
            "The specialized SQL Injection and XSS engines are separate assessment modules."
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
    """Scanner, vulnerability workspaces, and centralized findings manager."""

    def __init__(
        self,
        settings: Settings | None = None,
        database: Database | None = None,
    ) -> None:
        super().__init__()
        self.settings = settings or Settings.from_environment()
        self.database = database or Database(self.settings)
        self._owns_database = database is None
        self._scan_process = None
        self._scan_queue = None
        self._scan_target: ScannerTarget | None = None
        self._scan_project_id = None
        self._scan_target_id = None
        self._scan_authorization_id = None
        self._sqli_assessment_parameter = None
        self._sqli_assessment_finding_id = None
        self._sqli_assessment_endpoint_identity = None
        self._sqli_assessment_verified_findings: set[str] = set()
        self._request_replay_thread = None
        self._request_history: list[str] = []
        self._findings_page = 0
        self._findings_total = 0
        self._scan_timer = QTimer(self)
        self._scan_timer.setInterval(100)
        self._scan_timer.timeout.connect(self._poll_scan_worker)
        self.database.upgrade_schema()

        self.setWindowTitle("Security Workflow and Assessment Research Management")
        self.setMinimumSize(1040, 680)
        self.resize(1280, 820)

        self._build_ui()
        self._apply_style()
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
        self.navigation.addItems(["Scanner", "Findings"])
        self.findings_navigation_item = self.navigation.item(1)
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
        self.page_title = QLabel("Scanner")
        self.page_title.setObjectName("pageTitle")
        self.system_status = QLabel("LOCAL DATABASE CONNECTED")
        self.system_status.setObjectName("systemStatus")
        header.addWidget(self.page_title)
        header.addStretch()
        header.addWidget(self.system_status)
        content_layout.addLayout(header)

        self.tool_navigation = QHBoxLayout()
        self.tool_navigation.setSpacing(5)
        self.tool_buttons = {}
        for tool_name in ("SQLi", "XSS", "CSRF", "CORS", "Directory Traversal", "XXE", "SSTI", "Command Injection", "SSRF", "IDOR"):
            button = QPushButton(tool_name)
            button.setObjectName("toolTab")
            button.setCheckable(True)
            button.clicked.connect(lambda checked=False, name=tool_name: self._select_vulnerability_tool(name))
            self.tool_buttons[tool_name] = button
            self.tool_navigation.addWidget(button)
        self.tool_navigation.addStretch()
        content_layout.addLayout(self.tool_navigation)
        self.tool_status = QLabel("Select a vulnerability module.")
        self.tool_status.setObjectName("muted")
        content_layout.addWidget(self.tool_status)
        self.coming_soon_page = QWidget()
        coming_layout = QVBoxLayout(self.coming_soon_page)
        coming_layout.addStretch(1)
        coming_title = QLabel("COMING SOON")
        coming_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        coming_title.setStyleSheet("font-size: 48px; font-weight: 900; color: #7f8da3;")
        coming_layout.addWidget(coming_title)
        coming_layout.addStretch(1)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_scanner_page())
        self.pages.addWidget(self._build_findings_page())
        self.pages.addWidget(self._build_sqli_page())
        self.pages.addWidget(self.coming_soon_page)
        content_layout.addWidget(self.pages)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(content, 1)
        self.setCentralWidget(root)
        self.navigation.currentRowChanged.connect(self._change_page)
        self.navigation.itemClicked.connect(self._navigation_item_clicked)

    @staticmethod
    def _copy_activity_logs(activity_widget: QListWidget) -> None:
        """Copy every activity row, in display order, to the system clipboard."""
        lines = [
            activity_widget.item(index).text()
            for index in range(activity_widget.count())
        ]
        QApplication.clipboard().setText("\n".join(lines))

    def _select_vulnerability_tool(self, tool_name: str) -> None:
        for name, button in self.tool_buttons.items():
            button.setChecked(name == tool_name)
        self.active_tool = tool_name
        if tool_name == "SQLi":
            self.tool_status.setText("")
            self.pages.setCurrentIndex(2)
            self.page_title.setText("SQL Injection Assessment")
        else:
            self.tool_status.setText(f"{tool_name} is not implemented yet.")
            self.pages.setCurrentWidget(self.coming_soon_page)
            self.page_title.setText(tool_name)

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

        target_row = QHBoxLayout()
        target_row.setContentsMargins(0, 0, 0, 0)
        target_row.addWidget(self.target_input, 1)
        self.start_button = QPushButton("SWARM IT")
        self.start_button.setObjectName("primaryButton")
        self.start_button.setMinimumWidth(132)
        self.start_button.clicked.connect(self._handle_scan_button)
        target_row.addWidget(self.start_button)
        form.addRow("Authorized Target", target_row)

        self.cookie_input = QLineEdit()
        self.cookie_input.setObjectName("cookieInput")
        self.cookie_input.setPlaceholderText("Optional: sessionid=...; other_cookie=...")
        self.cookie_input.setEchoMode(QLineEdit.EchoMode.Normal)
        form.addRow("Session Cookie (optional)", self.cookie_input)
        cookie_note = QLabel(
            "Used only for this scan. The cookie is sent to the exact authorized origin, "
            "passed to the worker through a one-shot local pipe, and not saved."
        )
        cookie_note.setWordWrap(True)
        cookie_note.setObjectName("muted")
        form.addRow("", cookie_note)

        layout.addWidget(form_card)

        activity_header = QHBoxLayout()
        activity_heading = QLabel("Scan activity")
        activity_heading.setObjectName("sectionTitle")
        activity_header.addWidget(activity_heading)
        activity_header.addStretch()
        self.copy_scan_activity_button = QPushButton("Copy all logs")
        self.copy_scan_activity_button.setObjectName("secondaryButton")
        self.copy_scan_activity_button.clicked.connect(
            lambda: self._copy_activity_logs(self.scan_activity)
        )
        activity_header.addWidget(self.copy_scan_activity_button)
        layout.addLayout(activity_header)

        self.scan_activity = QListWidget()
        self.scan_activity.setObjectName("scanActivity")
        self.scan_activity.setAlternatingRowColors(True)
        self.scan_activity.setWordWrap(True)
        self.scan_activity.setUniformItemSizes(False)
        self.scan_activity.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scan_activity.setMinimumHeight(180)
        layout.addWidget(self.scan_activity, 1)
        self._scan_activity_rows: dict[str, int] = {}

        footer = QFrame()
        footer.setObjectName("scanFooter")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(12, 8, 12, 8)
        footer_layout.setSpacing(6)

        self.scan_status = QLabel("Ready. No scan is currently running.")
        self.scan_status.setObjectName("statusPanel")
        self.scan_status.setWordWrap(True)
        footer_layout.addWidget(self.scan_status)

        self.scan_progress = QProgressBar()
        self.scan_progress.setObjectName("scanProgress")
        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setTextVisible(True)
        self.scan_progress.setFormat("Idle")
        footer_layout.addWidget(self.scan_progress)
        layout.addWidget(footer)
        return page

    def _build_sqli_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 6, 0, 0)
        layout.setSpacing(6)
        warning = QLabel("WARNING: SWARM is intended for educational purposes and authorized security testing only. Use only against systems you own or have explicit permission to assess.")
        warning.setObjectName("warningPanel")
        warning.setWordWrap(True)
        warning.setStyleSheet("padding: 7px 10px; border: 1px solid #b7791f; border-radius: 5px; background-color: #3a2b12; color: #ffe2a8;")
        layout.addWidget(warning)
        actions_panel = QFrame()
        actions_panel.setObjectName("sqliActionsPanel")
        actions_layout = QVBoxLayout(actions_panel)
        actions_layout.setContentsMargins(8, 6, 8, 6)
        actions_layout.setSpacing(4)
        toolbar = QHBoxLayout()
        toolbar.setContentsMargins(0, 0, 0, 0)
        toolbar.setSpacing(5)
        self.sqli_assess_button = QPushButton("Check SQLi")
        self.sqli_assess_button.setObjectName("primaryButton")
        self.sqli_assess_button.clicked.connect(self._handle_sqli_assess_button)
        self.sqli_get_databases_button = QPushButton("Get Databases")
        self.sqli_get_schemas_button = QPushButton("Get Schemas")
        self.sqli_get_tables_button = QPushButton("Get Tables")
        self.sqli_get_columns_button = QPushButton("Get Columns")
        self.sqli_dump_button = QPushButton("Dump Data")
        self.sqli_clear_button = QPushButton("Clear")
        for button in (self.sqli_get_databases_button, self.sqli_get_schemas_button, self.sqli_get_tables_button, self.sqli_get_columns_button, self.sqli_dump_button):
            button.setObjectName("secondaryButton")
            button.setMinimumWidth(82)
        self.sqli_clear_button.setObjectName("secondaryButton")
        for button in (self.sqli_assess_button, self.sqli_get_databases_button, self.sqli_get_schemas_button, self.sqli_get_tables_button, self.sqli_get_columns_button, self.sqli_dump_button):
            toolbar.addWidget(button, 1)
        toolbar.addWidget(self.sqli_clear_button)
        actions_layout.addLayout(toolbar)
        self.sqli_busy_indicator = QProgressBar()
        self.sqli_busy_indicator.setObjectName("sqliBusyIndicator")
        self.sqli_busy_indicator.setRange(0, 0)
        self.sqli_busy_indicator.setTextVisible(False)
        self.sqli_busy_indicator.setFixedHeight(7)
        self.sqli_busy_indicator.setMaximumWidth(110)
        self.sqli_busy_indicator.hide()
        actions_layout.addWidget(self.sqli_busy_indicator)
        layout.addWidget(actions_panel)
        workspace_splitter = QSplitter(Qt.Orientation.Horizontal)
        workspace_splitter.setObjectName("sqliWorkspaceSplitter")
        workspace_splitter.setChildrenCollapsible(False)
        context_card = QFrame()
        context_card.setObjectName("contentCard")
        context_layout = QFormLayout(context_card)
        context_layout.setContentsMargins(10, 10, 10, 10)
        context_layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        context_layout.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.sqli_method = QComboBox()
        self.sqli_method.addItems(["GET", "POST"])
        self.sqli_method.setMaximumHeight(30)
        self.sqli_url = QLineEdit()
        self.sqli_url.setPlaceholderText("Authorized injection endpoint")
        self.sqli_url.setMaximumHeight(30)
        self.sqli_parameter = QLineEdit()
        self.sqli_parameter.setPlaceholderText("Injection parameter")
        self.sqli_parameter.setMaximumHeight(30)
        self.sqli_cookie = QLineEdit()
        self.sqli_cookie.setPlaceholderText("Optional session Cookie header · memory only")
        self.sqli_cookie.setMaximumHeight(30)
        context_layout.addRow("Method", self.sqli_method)
        context_layout.addRow("Endpoint", self.sqli_url)
        context_layout.addRow("Parameter", self.sqli_parameter)
        context_layout.addRow("Cookie", self.sqli_cookie)
        self.sqli_method.currentTextChanged.connect(self._update_sqli_method_fields)
        workspace_splitter.addWidget(context_card)
        explorer_panel = QFrame()
        explorer_panel.setObjectName("contentCard")
        explorer_panel.setMinimumHeight(250)
        explorer_layout = QVBoxLayout(explorer_panel)
        explorer_layout.setContentsMargins(8, 8, 8, 8)
        explorer_layout.setSpacing(6)
        explorer_layout.addWidget(QLabel("DATABASES / TABLES / COLUMNS"))
        self.sqli_metadata_tree = QTreeWidget()
        self.sqli_metadata_tree.setObjectName("sqliMetadataTree")
        self.sqli_metadata_tree.setMinimumHeight(170)
        self.sqli_metadata_tree.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.sqli_metadata_tree.setHeaderLabels(["Database / Schema / Table / Column", "Details"])
        self.sqli_metadata_tree.setAlternatingRowColors(True)
        self.sqli_metadata_tree.currentItemChanged.connect(lambda _current, _previous: self._update_sqli_explorer_controls())
        self.sqli_metadata_tree.itemChanged.connect(self._handle_sqli_metadata_item_changed)
        explorer_layout.addWidget(self.sqli_metadata_tree, 1)
        workspace_splitter.addWidget(explorer_panel)
        workspace_splitter.setStretchFactor(0, 2)
        workspace_splitter.setStretchFactor(1, 5)
        workspace_splitter.setSizes([360, 850])
        self.sqli_get_databases_button.clicked.connect(lambda: self._start_sqli_explorer("databases"))
        self.sqli_get_schemas_button.clicked.connect(lambda: self._start_sqli_explorer("schemas"))
        self.sqli_get_tables_button.clicked.connect(lambda: self._start_sqli_explorer("tables"))
        self.sqli_get_columns_button.clicked.connect(lambda: self._start_sqli_explorer("columns"))
        self.sqli_dump_button.clicked.connect(lambda: self._start_sqli_explorer("dump"))
        self.sqli_clear_button.clicked.connect(self._clear_sqli_request)
        self.sqli_url.textChanged.connect(lambda _value: self._update_sqli_explorer_controls())
        self.sqli_parameter.textChanged.connect(lambda _value: self._update_sqli_explorer_controls())
        for button in (self.sqli_get_databases_button, self.sqli_get_schemas_button, self.sqli_get_tables_button, self.sqli_get_columns_button, self.sqli_dump_button):
            button.setEnabled(False)
        data_panel = QFrame()
        data_panel.setObjectName("contentCard")
        data_panel.setMinimumHeight(220)
        data_layout = QVBoxLayout(data_panel)
        data_layout.setContentsMargins(8, 8, 8, 8)
        data_layout.addWidget(QLabel("RESULTS / DUMP DATA"))
        self.sqli_metadata_table = QTableWidget(0, 0)
        self.sqli_metadata_table.setObjectName("sqliMetadataResults")
        self.sqli_metadata_table.setAlternatingRowColors(True)
        self.sqli_metadata_table.horizontalHeader().setStretchLastSection(True)
        self.sqli_metadata_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.sqli_metadata_table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.sqli_metadata_table.setMinimumHeight(170)
        data_layout.addWidget(self.sqli_metadata_table, 1)
        self.sqli_lower_tabs = QTabWidget()
        activity_page = QWidget()
        activity_layout = QVBoxLayout(activity_page)
        activity_layout.setContentsMargins(0, 0, 0, 0)
        self.sqli_activity = QTextEdit()
        self.sqli_activity.setObjectName("scanActivity")
        self.sqli_activity.setReadOnly(True)
        self.sqli_activity.setAcceptRichText(False)
        self.sqli_activity.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.sqli_activity.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.sqli_activity.setPlaceholderText("Scan activity logs")
        self.sqli_activity.setMinimumHeight(85)
        activity_layout.addWidget(self.sqli_activity, 1)
        self.sqli_lower_tabs.addTab(activity_page, "Activity")
        response_page = QWidget()
        response_layout = QVBoxLayout(response_page)
        self.sqli_response_tabs = QTabWidget()
        self.sqli_response_tabs.setObjectName("sqliResponseTabs")
        self.sqli_response_headers = QTextEdit()
        self.sqli_response_headers.setObjectName("sqliResponseHeaders")
        self.sqli_response_headers.setReadOnly(True)
        self.sqli_response_body = QTextEdit()
        self.sqli_response_body.setObjectName("sqliResponseBody")
        self.sqli_response_body.setReadOnly(True)
        self.sqli_response_preview = QTextBrowser()
        self.sqli_response_preview.setObjectName("sqliResponsePreview")
        self.sqli_response_preview.setReadOnly(True)
        self.sqli_response_preview.setOpenLinks(False)
        self.sqli_response_preview.setOpenExternalLinks(False)
        self.sqli_reveal_headers = QCheckBox("Reveal sensitive response header values (memory only)")
        self.sqli_reveal_headers.setChecked(True)
        response_layout.addWidget(self.sqli_reveal_headers)
        self.sqli_response_tabs.addTab(self.sqli_response_headers, "Headers")
        self.sqli_response_tabs.addTab(self.sqli_response_body, "Body")
        self.sqli_response_tabs.addTab(self.sqli_response_preview, "Preview")
        response_layout.addWidget(self.sqli_response_tabs)
        self.sqli_lower_tabs.addTab(response_page, "HTTP Response")
        advanced_page = QWidget()
        advanced_layout = QVBoxLayout(advanced_page)
        self.sqli_form_page_url = QLineEdit()
        self.sqli_form_page_url.setPlaceholderText("POST form page URL (optional)")
        self.sqli_headers = QTextEdit()
        self.sqli_headers.setPlaceholderText("Advanced request headers · one Header: value per line")
        self.sqli_headers.setMaximumHeight(70)
        self.sqli_body = QTextEdit()
        self.sqli_body.setPlaceholderText("Advanced POST body (form or JSON)")
        self.sqli_body.setMaximumHeight(90)
        self.sqli_post_fields = QWidget()
        post_layout = QVBoxLayout(self.sqli_post_fields)
        post_layout.setContentsMargins(0, 0, 0, 0)
        post_layout.addWidget(self.sqli_form_page_url)
        post_layout.addWidget(self.sqli_headers)
        post_layout.addWidget(self.sqli_body)
        advanced_layout.addWidget(self.sqli_post_fields)
        self.sqli_send_button = QPushButton("Send Manual Request")
        self.sqli_send_button.clicked.connect(self._send_sqli_request)
        advanced_layout.addWidget(self.sqli_send_button)
        self.sqli_history = QListWidget()
        self.sqli_history.setMaximumHeight(70)
        advanced_layout.addWidget(QLabel("Recent request history · metadata only"))
        advanced_layout.addWidget(self.sqli_history)
        self.sqli_lower_tabs.addTab(advanced_page, "Advanced Request")
        vertical_splitter = QSplitter(Qt.Orientation.Vertical)
        vertical_splitter.setObjectName("sqliVerticalWorkspaceSplitter")
        vertical_splitter.setChildrenCollapsible(False)
        vertical_splitter.setHandleWidth(7)
        vertical_splitter.setMinimumHeight(430)
        vertical_splitter.addWidget(workspace_splitter)
        vertical_splitter.addWidget(data_panel)
        vertical_splitter.addWidget(self.sqli_lower_tabs)
        vertical_splitter.setCollapsible(0, False)
        vertical_splitter.setCollapsible(1, False)
        vertical_splitter.setCollapsible(2, False)
        vertical_splitter.setStretchFactor(0, 5)
        vertical_splitter.setStretchFactor(1, 3)
        vertical_splitter.setStretchFactor(2, 1)
        vertical_splitter.setSizes([420, 280, 105])
        layout.addWidget(vertical_splitter, 1)
        self._sqli_busy_button = None
        self._sqli_busy_label = ""
        self._sqli_busy_frame = 0
        self._sqli_busy_cancellable = False
        self._sqli_button_animation_timer = QTimer(self)
        self._sqli_button_animation_timer.setInterval(120)
        self._sqli_button_animation_timer.timeout.connect(self._animate_sqli_busy_button)
        self.sqli_result = QLabel("")
        self.sqli_result.setObjectName("statusPanel")
        self.sqli_result.setWordWrap(True)
        self._sqli_context: dict[str, str] | None = None
        self._sqli_explorer_operation = None
        self._sqli_metadata_cache: dict[tuple, dict] = {}
        self._sqli_explorer_cache_key: tuple | None = None
        self._update_sqli_method_fields(self.sqli_method.currentText())
        return page

    def _animate_sqli_busy_button(self) -> None:
        if self._sqli_busy_button is None:
            return
        if self._sqli_busy_cancellable:
            self._sqli_busy_button.setText("Cancel")
            return
        frames = ("◐", "◓", "◑", "◒")
        self._sqli_busy_button.setText(f"{frames[self._sqli_busy_frame % len(frames)]} {self._sqli_busy_label}")
        self._sqli_busy_frame += 1

    def _start_sqli_button_loading(self, button: QPushButton, label: str, *, cancellable: bool = False) -> None:
        self._sqli_busy_button = button
        self._sqli_busy_label = label
        self._sqli_busy_frame = 0
        self._sqli_busy_cancellable = cancellable
        if cancellable:
            button.setText("Cancel")
            button.setEnabled(True)
            button.setStyleSheet("background-color: #b42318; color: white; border: 1px solid #8f1d16;")
        else:
            button.setEnabled(False)
            self._animate_sqli_busy_button()
        self.sqli_busy_indicator.show()
        self._sqli_button_animation_timer.start()

    def _stop_sqli_button_loading(self) -> None:
        self._sqli_button_animation_timer.stop()
        self.sqli_busy_indicator.hide()
        if self._sqli_busy_button is not None and not self._sqli_busy_cancellable:
            labels = {
                self.sqli_get_databases_button: "Get Databases",
                self.sqli_get_tables_button: "Get Tables",
                self.sqli_get_columns_button: "Get Columns",
                self.sqli_dump_button: "Dump Data",
            }
            self._sqli_busy_button.setText(labels.get(self._sqli_busy_button, self._sqli_busy_label))
            self._sqli_busy_button.setEnabled(True)
        self._sqli_busy_button = None
        self._sqli_busy_label = ""
        self._sqli_busy_cancellable = False
        self.sqli_assess_button.setStyleSheet("")
        self.sqli_assess_button.setText("Check SQLi")

    def _update_sqli_method_fields(self, method: str) -> None:
        self.sqli_post_fields.setVisible(method == "POST")
        self._update_sqli_explorer_controls()

    def _handle_sqli_assess_button(self) -> None:
        if self._scan_process is not None and self._sqli_assessment_parameter:
            self._cancel_sqli_assessment()
            return
        # Make the click observable before validation, confirmation, or process
        # startup. This prevents a rejected preflight from looking like a dead
        # button and gives the operator a precise last-known stage.
        self.sqli_result.setText("Check SQLi clicked · validating the selected request...")
        self.sqli_activity.append("DIRECT SQLI · Check SQLi action received.")
        # A fresh assessment may observe a changed database state or a changed
        # injection context. Never reuse metadata cached by an earlier run.
        self._sqli_metadata_cache.clear()
        self._run_sqli_from_workspace()

    def _cancel_sqli_assessment(self) -> None:
        if self._scan_process is None or not self._sqli_assessment_parameter:
            return
        self._scan_timer.stop()
        if self._scan_process.is_alive():
            self._scan_process.terminate()
        self._scan_process.join(timeout=2)
        self.sqli_activity.append("Assessment cancelled by user.")
        self.sqli_result.setText("SQLi assessment cancelled. Partial results were not persisted.")
        self._cleanup_scan_worker()

    def _load_sqli_request(self, finding: dict[str, str]) -> None:
        if self._scan_process is not None:
            self.sqli_result.setText("Wait for the current assessment or Explorer operation to finish before changing request context.")
            return
        if self._request_replay_thread is not None and self._request_replay_thread.isRunning():
            self.sqli_result.setText("Wait for the current manual request to finish before changing request context.")
            return
        previous_finding_id = str((self._sqli_context or {}).get("id", ""))
        incoming_finding_id = str(finding.get("id", ""))
        if previous_finding_id != incoming_finding_id:
            self._sqli_metadata_cache.clear()
            self.sqli_metadata_tree.clear()
            self.sqli_metadata_table.clearContents()
            self.sqli_metadata_table.setRowCount(0)
        self._sqli_context = dict(finding)
        # Persisted evidence from an earlier app session is historical context.
        # Keep a successful assessment valid while the exact finding is revisited
        # during this app session, without inheriting it across findings.
        finding_id = str(finding.get("id", ""))
        self._sqli_context["assessment_session_verified"] = (
            "true" if finding_id and finding_id in self._sqli_assessment_verified_findings else "false"
        )
        method = finding.get("method", "GET").upper()
        request_url = finding.get("url", "")
        parameter = finding.get("parameter", "")
        if method == "POST" and request_url:
            parts = urlsplit(request_url)
            request_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        # Security-header findings often have no SQLi parameter of their own.
        # Reuse a real, previously discovered parameter on the same endpoint;
        # never manufacture a parameter name or value.
        if not parameter and finding.get("target_id") and request_url:
            try:
                parts = urlsplit(request_url)
                endpoint_identity = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                with self.database.sessions() as session:
                    discovered = session.execute(
                        select(
                            DiscoveredEndpoint.method,
                            DiscoveredEndpoint.url,
                            DiscoveredParameter.name,
                        )
                        .join(DiscoveredParameter, DiscoveredParameter.endpoint_id == DiscoveredEndpoint.id)
                        .where(
                            DiscoveredEndpoint.target_id == finding["target_id"],
                            DiscoveredEndpoint.url_kind == "absolute",
                            DiscoveredEndpoint.identity_url == endpoint_identity,
                            DiscoveredParameter.location == "query",
                        )
                        .order_by(DiscoveredParameter.last_seen_at.desc())
                    ).first()
                    if discovered is not None:
                        method, discovered_url, parameter = discovered
                        request_url = discovered_url
            except Exception:
                # Keep the finding context usable; assessment will explain that
                # no discovered parameter is available.
                pass
        # Restore the last observed non-sensitive GET value from the existing HTTP
        # observation history. Parameter values are not copied into finding evidence.
        if method == "GET" and parameter and finding.get("target_id") and request_url:
            if not re.search(
                r"(?i)(pass(?:word)?|token|secret|session|auth|csrf|key|cookie|credential|email)",
                parameter,
            ):
                try:
                    parts = urlsplit(request_url)
                    endpoint_identity = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                    observed_urls = []
                    with self.database.sessions() as session:
                        observed_urls = session.scalars(
                            select(HttpObservation.requested_url)
                            .where(
                                HttpObservation.target_id == finding["target_id"],
                                HttpObservation.method == "GET",
                            )
                            .order_by(HttpObservation.created_at.desc())
                            .limit(1000)
                        ).all()
                    for observed_url in observed_urls:
                        observed_parts = urlsplit(observed_url)
                        observed_identity = urlunsplit((
                            observed_parts.scheme, observed_parts.netloc, observed_parts.path, "", ""
                        ))
                        if observed_identity != endpoint_identity:
                            continue
                        observed_value = next((
                            value for name, value in parse_qsl(
                                observed_parts.query, keep_blank_values=True, max_num_fields=256
                            ) if name == parameter
                        ), None)
                        if observed_value:
                            request_url = urlunsplit((
                                observed_parts.scheme, observed_parts.netloc, observed_parts.path,
                                urlencode([(parameter, observed_value)]), "",
                            ))
                            break
                except Exception:
                    # Missing history must not break the workbench handoff.
                    pass
        form_page_url = finding.get("form_page_url", "")
        try:
            stored_evidence = json.loads(finding.get("evidence_json", "{}"))
            if not form_page_url and isinstance(stored_evidence, dict):
                form_page_url = stored_evidence.get("form_page_url", "")
        except (TypeError, ValueError, json.JSONDecodeError):
            form_page_url = ""
        self._sqli_context.update({
            "url": request_url, "parameter": parameter, "method": method,
            "form_page_url": form_page_url if isinstance(form_page_url, str) else "",
            "assessment_verified": "true" if finding.get("assessment_verified") == "true" else "false",
        })
        self.sqli_method.setCurrentText(method if method in {"GET", "POST"} else "GET")
        self.sqli_form_page_url.setText(form_page_url if isinstance(form_page_url, str) else "")
        self.sqli_url.setText(request_url)
        self.sqli_parameter.setText(parameter)
        self.sqli_metadata_tree.clear()
        self.sqli_metadata_table.setRowCount(0)
        recovered_database = finding.get("database_name", "") if finding.get("assessment_verified") == "true" else ""
        # Persisted evidence is historical until this exact finding is assessed
        # successfully in the current app session. Only the centralized gate may
        # enable Explorer actions.
        for button in (
            self.sqli_get_databases_button,
            self.sqli_get_tables_button,
            self.sqli_get_columns_button,
            self.sqli_dump_button,
        ):
            button.setEnabled(False)
        self.sqli_headers.clear()
        self.sqli_body.clear()
        self.sqli_cookie.clear()
        self.sqli_response_headers.clear()
        self.sqli_response_body.clear()
        self.sqli_response_preview.clear()
        self.sqli_history.clear()
        self._request_history.clear()
        self.sqli_activity.clear()
        database_note = (
            f" Persisted DBMS metadata: current database '{recovered_database}'. "
            "The Explorer requires a fresh matching assessment in this workbench session and a verified UNION or Boolean metadata channel."
            if isinstance(recovered_database, str) and recovered_database else
            " No validated current-database metadata is stored for this finding."
        )
        self.sqli_result.setText(
            f"{method} request loaded. Review the endpoint and parameter. "
            + (
                "This finding has no discovered parameter. Enter a parameter only if you have a corresponding observed request value; "
                "security-header severity alone does not establish SQL injection."
                if not finding.get("parameter") else
                "Observed headers/body are not currently retained by the scanner inventory; enter any required request details here."
            )
            + database_note
        )
        self.pages.setCurrentIndex(2)
        self.page_title.setText("SQL Injection Assessment")
        for name, button in self.tool_buttons.items():
            button.setChecked(name == "SQLi")
        self._update_sqli_explorer_controls()

    @staticmethod
    def _verified_union_column_count(context: dict) -> int | None:
        """Return a bounded UNION shape only when persisted finding evidence supplied it."""
        value = context.get("union_columns")
        if isinstance(value, str):
            if not value.isascii() or not value.isdigit() or len(value) > 2:
                return None
            value = int(value)
        if (isinstance(value, bool) or not isinstance(value, int)
                or not 1 <= value <= 20):
            return None
        return value

    @staticmethod
    def _verified_union_quote_style(context: dict) -> str | None:
        """Return only an explicitly persisted UNION quote style."""
        value = context.get("union_quote_style")
        return value if value in {"single", "double", "numeric"} else None

    @staticmethod
    def _selected_sqli_columns(table_item) -> tuple[str, ...]:
        """Return only checked, validated column names beneath one table node."""
        if table_item is None:
            return ()
        return tuple(
            str(table_item.child(index).data(0, Qt.ItemDataRole.UserRole + 1))
            for index in range(table_item.childCount())
            if table_item.child(index).data(0, Qt.ItemDataRole.UserRole) == "column"
            and table_item.child(index).checkState(0) == Qt.CheckState.Checked
        )

    def _refresh_sqli_column_selection_preview(self, table_item) -> None:
        """Keep the results pane aligned with the columns currently selected for dumping."""
        if table_item is None:
            self.sqli_metadata_table.clearContents()
            self.sqli_metadata_table.setRowCount(0)
            self.sqli_metadata_table.setColumnCount(0)
            return
        selected = [
            table_item.child(index)
            for index in range(table_item.childCount())
            if table_item.child(index).data(0, Qt.ItemDataRole.UserRole) == "column"
            and table_item.child(index).checkState(0) == Qt.CheckState.Checked
        ]
        self.sqli_metadata_table.clearContents()
        self.sqli_metadata_table.setColumnCount(2)
        self.sqli_metadata_table.setHorizontalHeaderLabels(["Selected column", "Type"])
        self.sqli_metadata_table.setRowCount(len(selected))
        for row, child in enumerate(selected):
            self.sqli_metadata_table.setItem(row, 0, QTableWidgetItem(child.text(0)))
            self.sqli_metadata_table.setItem(row, 1, QTableWidgetItem(child.text(1)))

    def _handle_sqli_metadata_item_changed(self, item, _column: int) -> None:
        """Refresh dump eligibility and the selected-column preview after a checkbox change."""
        self._update_sqli_explorer_controls()
        if (
            getattr(self, "_sqli_explorer_operation", None) == "columns"
            and item is not None
            and item.data(0, Qt.ItemDataRole.UserRole) == "column"
        ):
            table_item = item.parent()
            self._refresh_sqli_column_selection_preview(table_item)
            selected_count = len(self._selected_sqli_columns(table_item))
            if selected_count > MAX_GUI_DUMP_COLUMNS:
                self.sqli_result.setText(
                    f"{selected_count} columns selected. Dump Data supports at most "
                    f"{MAX_GUI_DUMP_COLUMNS} columns."
                )
            else:
                self.sqli_result.setText(
                    f"{selected_count} of {table_item.childCount()} columns selected for dumping."
                )

    def _sqli_context_matches_request(self, context: dict) -> bool:
        """Bind Explorer permission to the exact endpoint and parameter assessed."""
        context_url = context.get("url")
        current_url = self.sqli_url.text().strip()
        context_parameter = context.get("parameter")
        current_parameter = self.sqli_parameter.text().strip()
        if (
            not isinstance(context_url, str) or not context_url
            or not isinstance(current_url, str) or not current_url
            or not isinstance(context_parameter, str) or not context_parameter
            or context_parameter != current_parameter
        ):
            return False
        try:
            expected = urlsplit(context_url)
            current = urlsplit(current_url)
            expected_identity = (expected.scheme.lower(), expected.netloc.lower(), expected.path or "/")
            current_identity = (current.scheme.lower(), current.netloc.lower(), current.path or "/")
            expected_has_parameter = any(
                name == context_parameter for name, _value in parse_qsl(
                    expected.query, keep_blank_values=True, max_num_fields=256
                )
            )
            current_has_parameter = any(
                name == current_parameter for name, _value in parse_qsl(
                    current.query, keep_blank_values=True, max_num_fields=256
                )
            )
            return (
                expected.scheme in {"http", "https"} and current.scheme in {"http", "https"}
                and expected_identity == current_identity
                and expected_has_parameter and current_has_parameter
            )
        except (ValueError, TypeError):
            return False

    def _invalidate_sqli_assessment_session(
        self, finding_id: str | None = None, *, clear_all: bool = False
    ) -> None:
        """Revoke current-session Explorer permission and clear stale result selection."""
        if clear_all:
            self._sqli_assessment_verified_findings.clear()
        elif finding_id:
            self._sqli_assessment_verified_findings.discard(str(finding_id))
        context = getattr(self, "_sqli_context", None)
        if isinstance(context, dict):
            context_id = str(context.get("id", ""))
            if clear_all or (finding_id and context_id == str(finding_id)):
                context["assessment_session_verified"] = "false"
        if hasattr(self, "sqli_metadata_tree"):
            self.sqli_metadata_tree.clear()
            self.sqli_metadata_table.clearContents()
            self.sqli_metadata_table.setRowCount(0)
        if hasattr(self, "sqli_get_databases_button"):
            self._update_sqli_explorer_controls()

    def _update_sqli_explorer_controls(self) -> None:
        context = self._sqli_context or {}
        finding_id = str(context.get("id", ""))
        ready = (
            self.sqli_method.currentText() == "GET"
            and context.get("type") == "sql_injection"
            and context.get("status") == "confirmed"
            and context.get("assessment_verified") == "true"
            and context.get("assessment_session_verified") == "true"
            and bool(finding_id and finding_id in self._sqli_assessment_verified_findings)
            and self._sqli_context_matches_request(context)
            and self._scan_process is None
        )
        item, kind, _value = self._selected_sqli_tree_node()
        if kind == "column" and item is not None:
            item = item.parent()
            kind = "table"
        selected_column_count = len(self._selected_sqli_columns(item)) if item is not None else 0
        from swarm.engines.sql.dbms import get_extraction_capabilities

        capabilities = get_extraction_capabilities(context.get("dbms"))
        dump_column_limit = 8 if capabilities.dump_adapter == "postgresql" else 100
        has_valid_column_selection = 1 <= selected_column_count <= dump_column_limit
        union_ready = ready and self._verified_union_column_count(context) is not None
        error_capabilities = get_extraction_capabilities(context.get("error_dbms"))
        boolean_ready = (
            ready and isinstance(context.get("boolean_true_suffix"), str)
            and bool(context.get("boolean_true_suffix"))
            and isinstance(context.get("boolean_false_suffix"), str)
            and bool(context.get("boolean_false_suffix"))
        )
        union_catalog_ready = union_ready and capabilities.union_catalog and capabilities.metadata_adapter is not None
        boolean_current_ready = boolean_ready and capabilities.boolean_current_database
        boolean_catalog_ready = boolean_ready and capabilities.boolean_catalog and capabilities.metadata_adapter is not None
        error_ready = ready and bool(context.get("error_dbms")) and error_capabilities.error_current_database
        catalog_ready = union_catalog_ready or boolean_catalog_ready
        metadata_ready = union_catalog_ready or boolean_current_ready or boolean_catalog_ready or error_ready
        self.sqli_get_databases_button.setEnabled(metadata_ready)
        self.sqli_get_schemas_button.setEnabled(
            catalog_ready and capabilities.metadata_adapter == "postgresql" and kind == "database"
        )
        self.sqli_get_tables_button.setEnabled(
            catalog_ready and (
                (capabilities.metadata_adapter == "postgresql" and kind == "schema")
                or (capabilities.metadata_adapter == "mysql" and kind == "database")
            )
        )
        self.sqli_get_columns_button.setEnabled(catalog_ready and kind == "table")
        dump_ready = capabilities.dump_adapter is not None and (
            union_catalog_ready or (boolean_ready and capabilities.boolean_dump)
        )
        self.sqli_dump_button.setEnabled(dump_ready and kind == "table" and has_valid_column_selection)

    def _selected_sqli_tree_node(self):
        item = self.sqli_metadata_tree.currentItem()
        if item is None:
            return None, "", ""
        return item, str(item.data(0, Qt.ItemDataRole.UserRole) or ""), str(item.data(0, Qt.ItemDataRole.UserRole + 1) or "")

    def _start_sqli_metadata_enumeration(self) -> None:
        self._start_sqli_explorer("databases")

    def _start_sqli_explorer(self, operation: str) -> None:
        """Run one click-driven SQLi database explorer operation."""
        if self._scan_process is not None:
            QMessageBox.warning(self, "Scanner busy", "Wait for the current assessment to finish.")
            return
        context = self._sqli_context or {}
        endpoint = self.sqli_url.text().strip()
        parameter = self.sqli_parameter.text().strip()
        item, node_kind, node_value = self._selected_sqli_tree_node()
        if operation == "dump" and node_kind == "column" and item is not None:
            item = item.parent()
            node_kind = "table"
            node_value = str(item.data(0, Qt.ItemDataRole.UserRole + 1) or "") if item else ""
        database_name = node_value if node_kind == "database" else ""
        schema_name = node_value if node_kind == "schema" else ""
        table_name = node_value if node_kind == "table" else ""
        if node_kind == "schema" and item is not None:
            parent = item.parent()
            database_name = str(parent.data(0, Qt.ItemDataRole.UserRole + 1) or "") if parent else ""
        if node_kind == "table" and item is not None:
            parent = item.parent()
            if parent is not None and parent.data(0, Qt.ItemDataRole.UserRole) == "schema":
                schema_name = str(parent.data(0, Qt.ItemDataRole.UserRole + 1) or "")
                database_parent = parent.parent()
                database_name = str(database_parent.data(0, Qt.ItemDataRole.UserRole + 1) or "") if database_parent else ""
            else:
                database_name = str(parent.data(0, Qt.ItemDataRole.UserRole + 1) or "") if parent else ""
        if operation == "schemas" and node_kind != "database":
            self.sqli_result.setText("Select a database in the explorer tree first.")
            return
        if operation == "tables" and not (
            (context.get("dbms") == "postgresql" and node_kind == "schema")
            or (context.get("dbms") != "postgresql" and node_kind == "database")
        ):
            self.sqli_result.setText("Select a schema (PostgreSQL) or database (MySQL) in the explorer tree first.")
            return
        if operation in {"columns", "dump"} and node_kind != "table":
            self.sqli_result.setText("Select a table in the explorer tree first.")
            return
        selected_columns = self._selected_sqli_columns(item) if operation == "dump" else ()
        try:
            if operation == "dump" and not selected_columns:
                raise ValueError("Select at least one column under the chosen table before dumping.")
            if not context.get("target_id") or not context.get("id") or not endpoint or not parameter:
                raise ValueError("Load a SQLi candidate from Findings before using the database explorer.")
            context_finding_id = str(context.get("id", ""))
            if (
                context.get("assessment_verified") != "true"
                or context.get("assessment_session_verified") != "true"
                or not context_finding_id
                or context_finding_id not in self._sqli_assessment_verified_findings
                or not self._sqli_context_matches_request(context)
            ):
                raise ValueError(
                    "Run and complete SQLi assessment for this exact finding, endpoint, and parameter "
                    "in the current workbench session before using the database explorer."
                )
            union_columns = self._verified_union_column_count(context)
            boolean_true_suffix = context.get("boolean_true_suffix", "")
            boolean_false_suffix = context.get("boolean_false_suffix", "")
            boolean_ready = (
                isinstance(boolean_true_suffix, str) and bool(boolean_true_suffix)
                and isinstance(boolean_false_suffix, str) and bool(boolean_false_suffix)
            )
            from swarm.engines.sql.dbms import get_extraction_capabilities

            error_dbms = context.get("error_dbms") or ""
            capabilities = get_extraction_capabilities(context.get("dbms"))
            error_capabilities = get_extraction_capabilities(error_dbms)
            union_catalog_ready = (
                union_columns is not None and capabilities.union_catalog
                and capabilities.metadata_adapter is not None
            )
            boolean_current_ready = boolean_ready and capabilities.boolean_current_database
            boolean_catalog_ready = (
                boolean_ready and capabilities.boolean_catalog
                and capabilities.metadata_adapter is not None
            )
            error_ready = bool(error_dbms) and error_capabilities.error_current_database
            if not union_catalog_ready and not boolean_current_ready and not boolean_catalog_ready and not error_ready:
                raise ValueError(
                    "This finding has no verified extraction channel supported by the selected DBMS adapter."
                )
            catalog_ready = union_catalog_ready or boolean_catalog_ready
            if operation in {"schemas", "tables", "columns"} and not catalog_ready:
                raise ValueError(
                    "The selected DBMS adapter does not provide table/column catalog extraction for this channel."
                )
            if operation == "dump" and not (
                capabilities.dump_adapter is not None
                and (union_catalog_ready or (boolean_ready and capabilities.boolean_dump))
            ):
                raise ValueError(
                    "Dump Data requires a verified DBMS adapter with a bounded dump implementation."
                )
            if self.sqli_method.currentText() != "GET":
                raise ValueError("The database explorer currently requires a discovered GET query parameter.")
            parts = urlsplit(endpoint)
            if parts.scheme not in {"http", "https"} or not parts.netloc:
                raise ValueError("Enter a valid HTTP(S) endpoint.")
            if not any(name == parameter for name, _value in parse_qsl(parts.query, keep_blank_values=True)):
                raise ValueError("The selected GET parameter must be present in the endpoint URL.")
            cookie = validate_cookie_header(self.sqli_cookie.text().strip())
            with self.database.sessions() as session:
                target_record = session.get(Target, context["target_id"])
                authorization = session.scalar(
                    select(AuthorizationGrant).where(
                        AuthorizationGrant.target_id == context["target_id"],
                        AuthorizationGrant.confirmed.is_(True),
                    ).order_by(AuthorizationGrant.created_at.desc())
                )
                if target_record is None or authorization is None:
                    raise ValueError("A confirmed authorization record is required.")
                target = ScannerTarget.from_url(target_record.base_url)
                self._validate_scanner_url(target, endpoint)
                target_url, target_id = target_record.base_url, target_record.id
                project_id, authorization_id = target_record.project_id, authorization.id
        except (ValueError, ScopeViolation) as exc:
            self.sqli_result.setText(f"Database explorer unavailable: {exc}")
            return
        scope = database_name if database_name else "all visible databases"
        if operation == "schemas":
            scope += " (schemas)"
        elif operation == "tables" and schema_name:
            scope += "." + schema_name
        elif operation == "columns":
            scope += "." + schema_name + "." + table_name if schema_name else "." + table_name
        answer = QMessageBox.question(
            self, "Confirm SQLi database enumeration",
            f"Run {operation} enumeration against {scope} at {endpoint}? "
            "SWARM will independently reverify the stored extraction channel. MySQL error-based mode returns only the current database identifier.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        from swarm.gui.scanner_worker import sqli_metadata_process_entry
        from swarm.engines.sql.extraction_context import ExtractionSession
        try:
            extraction_session = ExtractionSession.from_dict(context.get("extraction_session"))
            if not extraction_session.matches(
                target_id=str(target_id), finding_id=context_finding_id,
                target_url=target_url, endpoint=endpoint, parameter=parameter,
            ):
                raise ValueError("Stored SQLi extraction context does not match the selected request.")
            extraction_session_data = extraction_session.to_dict()
            cache_key = (
                str(target_id), context_finding_id,
                extraction_session.endpoint, parameter, extraction_session.dbms,
                operation, database_name, schema_name, table_name,
                tuple(selected_columns),
            )
            cached_metadata = self._sqli_metadata_cache.get(cache_key)
            if cached_metadata is not None:
                self._sqli_explorer_operation = operation
                self._display_sqli_metadata(dict(cached_metadata))
                self.sqli_activity.append(
                    f"EXPLORER · Reused validated in-session metadata cache for {operation}; "
                    "no HTTP requests were sent."
                )
                self.sqli_result.setText(
                    f"SQLi {operation} metadata loaded from the validated in-session cache."
                )
                return
            self._sqli_explorer_cache_key = cache_key
            # The validated profile is authoritative for previously confirmed
            # channel details. Never infer a channel from a DBMS label alone.
            union_columns = extraction_session.union_columns
            boolean_true_suffix = extraction_session.boolean_true_suffix or ""
            boolean_false_suffix = extraction_session.boolean_false_suffix or ""
            error_dbms = extraction_session.error_dbms or ""
            if union_columns is not None:
                reused_channel = f"UNION-based ({union_columns} columns)"
            elif boolean_true_suffix and boolean_false_suffix:
                reused_channel = "Boolean-blind (stored true/false predicates)"
            elif error_dbms:
                reused_channel = "error-based"
            else:
                reused_channel = "none"
            self.sqli_activity.append(
                "EXPLORER · Persisted extraction context accepted; "
                f"DBMS={extraction_session.dbms}; channel={reused_channel}; "
                "target/finding/endpoint/parameter identity=MATCHED."
            )
            self.sqli_activity.append(
                "EXPLORER · Technique rediscovery is skipped; the worker will "
                "revalidate the saved oracle against a fresh baseline."
            )
        except ValueError as exc:
            self.sqli_result.setText(f"Database explorer unavailable: {exc}")
            return
        worker_context = multiprocessing.get_context("spawn")
        self._scan_queue = worker_context.Queue(maxsize=32)
        credential_receiver, credential_sender = worker_context.Pipe(duplex=False)
        self._scan_target, self._scan_target_id = target, target_id
        self._scan_project_id, self._scan_authorization_id = project_id, authorization_id
        self._sqli_assessment_parameter = parameter
        self._sqli_explorer_operation = operation
        self._scan_process = worker_context.Process(
            target=sqli_metadata_process_entry,
            args=(self._scan_queue, self.settings.model_dump(mode="python"), target_url, endpoint, parameter,
                  operation, database_name, table_name, selected_columns, credential_receiver,
                  self._verified_union_column_count(context), self._verified_union_quote_style(context),
                  boolean_true_suffix, boolean_false_suffix, context.get("dbms"), error_dbms, schema_name,
                  extraction_session_data, str(target_id), context_finding_id),
            name="swarm-sqli-database-explorer", daemon=True,
        )
        self.sqli_activity.append(f"EXPLORER · Starting {operation} enumeration for {scope}...")
        if union_columns is None and error_ready and not boolean_ready:
            self.sqli_activity.append(
                "EXPLORER · Channel: MySQL error-based extraction; current database identification only."
            )
        elif union_columns is None and boolean_ready:
            dump_row_limit = 5 if capabilities.dump_adapter == "postgresql" else 10
            self.sqli_activity.append(
                "EXPLORER · Channel: repeatably verified Boolean-blind extraction; "
                f"any data dump is bounded to {dump_row_limit} rows."
            )
        self.sqli_metadata_tree.setEnabled(False)
        for button in (self.sqli_get_databases_button, self.sqli_get_schemas_button, self.sqli_get_tables_button, self.sqli_get_columns_button, self.sqli_dump_button):
            button.setEnabled(False)
        busy_button, busy_label = {
            "databases": (self.sqli_get_databases_button, "Get Databases"),
            "schemas": (self.sqli_get_schemas_button, "Get Schemas"),
            "tables": (self.sqli_get_tables_button, "Get Tables"),
            "columns": (self.sqli_get_columns_button, "Get Columns"),
            "dump": (self.sqli_dump_button, "Get Data"),
        }[operation]
        self._start_sqli_button_loading(busy_button, busy_label)
        try:
            self._scan_process.start()
            credential_receiver.close()
            credential_sender.send(cookie)
            credential_sender.close()
            self.sqli_cookie.clear()
        except Exception as exc:
            try:
                credential_receiver.close()
                credential_sender.close()
            except Exception:
                pass
            self._finish_scan_error(type(exc).__name__)
            return
        self._scan_timer.start()

    def _display_sqli_metadata(self, event: dict) -> None:
        """Update the tree from bounded, validated metadata results."""
        database = event.get("database_name")
        schemas, tables, columns = event.get("schemas"), event.get("tables"), event.get("columns")
        if not isinstance(schemas, list) or len(schemas) > 50 or not isinstance(tables, list) or len(tables) > 100 or not isinstance(columns, list) or len(columns) > 100:
            raise ValueError("Invalid metadata result limits.")
        operation = getattr(self, "_sqli_explorer_operation", "databases")
        if operation != "databases" and (
            not isinstance(database, str) or not database
            or len(database.encode("utf-8")) > 64
            or any(ord(char) < 32 for char in database)
        ):
            raise ValueError("Invalid current database result.")
        if operation == "databases" and database is not None and database != "" and (
            not isinstance(database, str) or len(database.encode("utf-8")) > 64
            or any(ord(char) < 32 for char in database)
        ):
            raise ValueError("Invalid current database result.")
        if operation == "databases":
            self.sqli_metadata_tree.clear()
            for name in schemas:
                if not isinstance(name, str) or not name or len(name) > 128:
                    raise ValueError("Invalid database name.")
                node = QTreeWidgetItem([name, "DATABASE"])
                node.setData(0, Qt.ItemDataRole.UserRole, "database")
                node.setData(0, Qt.ItemDataRole.UserRole + 1, name)
                self.sqli_metadata_tree.addTopLevelItem(node)
            self.sqli_metadata_tree.expandAll()
            self.sqli_result.setText(f"Database discovery complete: {len(schemas)} visible databases.")
        elif operation == "schemas":
            selected, kind, database_name = self._selected_sqli_tree_node()
            if kind != "database" or selected is None:
                raise ValueError("Selected database context changed during schema enumeration.")
            for index in range(selected.childCount() - 1, -1, -1):
                selected.removeChild(selected.child(index))
            for name in schemas:
                if not isinstance(name, str) or not name or len(name) > 128:
                    raise ValueError("Invalid schema name.")
                child = QTreeWidgetItem([name, "SCHEMA"])
                child.setData(0, Qt.ItemDataRole.UserRole, "schema")
                child.setData(0, Qt.ItemDataRole.UserRole + 1, name)
                selected.addChild(child)
            selected.setExpanded(True)
            self.sqli_result.setText(f"Schema discovery complete: {len(schemas)} schemas in {database_name}.")
        elif operation == "tables":
            selected, kind, selected_name = self._selected_sqli_tree_node()
            parent = selected
            if parent is None or kind not in {"database", "schema"}:
                raise ValueError("Selected database/schema context changed during table enumeration.")
            parent_label = selected_name
            for index in range(parent.childCount() - 1, -1, -1):
                parent.removeChild(parent.child(index))
            for name in tables:
                if not isinstance(name, str) or not name or len(name) > 128:
                    raise ValueError("Invalid table name.")
                child = QTreeWidgetItem([name, "TABLE"])
                child.setData(0, Qt.ItemDataRole.UserRole, "table")
                child.setData(0, Qt.ItemDataRole.UserRole + 1, name)
                parent.addChild(child)
            parent.setExpanded(True)
            self.sqli_result.setText(f"Table discovery complete: {len(tables)} tables under {parent_label}.")
        elif operation == "columns":
            selected, kind, table_name = self._selected_sqli_tree_node()
            if kind != "table" or selected is None:
                raise ValueError("Selected table context changed during enumeration.")
            for index in range(selected.childCount() - 1, -1, -1):
                selected.removeChild(selected.child(index))
            self.sqli_metadata_table.setColumnCount(2)
            self.sqli_metadata_table.setHorizontalHeaderLabels(["Column", "Type"])
            self.sqli_metadata_table.setRowCount(len(columns))
            for index, column in enumerate(columns):
                if not isinstance(column, dict) or not isinstance(column.get("name"), str) or not isinstance(column.get("type"), str):
                    raise ValueError("Invalid column metadata.")
                name, data_type = column["name"], column["type"]
                if not name or len(name) > 128 or not data_type or len(data_type) > 128:
                    raise ValueError("Invalid column metadata bounds.")
                child = QTreeWidgetItem([name, data_type])
                child.setData(0, Qt.ItemDataRole.UserRole, "column")
                child.setData(0, Qt.ItemDataRole.UserRole + 1, name)
                child.setFlags(child.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                child.setCheckState(0, Qt.CheckState.Checked)
                selected.addChild(child)
                self.sqli_metadata_table.setItem(index, 0, QTableWidgetItem(name))
                self.sqli_metadata_table.setItem(index, 1, QTableWidgetItem(data_type))
            selected.setExpanded(True)
            self._refresh_sqli_column_selection_preview(selected)
            self.sqli_result.setText(
                f"Column discovery complete: {len(columns)} columns in {table_name}. "
                f"All {len(columns)} columns are initially selected; uncheck any columns you do not want to dump."
            )
        result_count = (
            len(schemas) if operation in {"databases", "schemas"} else
            len(tables) if operation == "tables" else
            len(columns) if operation == "columns" else 0
        )
        result_label = {
            "databases": "databases", "schemas": "schemas",
            "tables": "tables", "columns": "columns",
        }.get(operation, "metadata items")
        self.sqli_activity.append(f"EXPLORER · {operation}: {result_count} {result_label} returned.")
        # Worker results cannot independently grant actions. Cleanup refreshes
        # controls after the worker exits and _scan_process is reset.
        self._update_sqli_explorer_controls()

    def _display_sqli_dump_result(self, event: dict) -> None:
        columns, rows = event.get("columns"), event.get("rows")
        if (
            not isinstance(columns, list)
            or not 1 <= len(columns) <= MAX_GUI_DUMP_COLUMNS
            or not isinstance(rows, list)
            or len(rows) > 50
        ):
            raise ValueError("Invalid bounded dump result: expected 1–100 columns and at most 50 rows.")
        if any(not isinstance(name, str) or not name or len(name) > 128 for name in columns):
            raise ValueError("Invalid dump column names.")
        self.sqli_metadata_table.clear()
        self.sqli_metadata_table.setColumnCount(len(columns))
        self.sqli_metadata_table.setHorizontalHeaderLabels(columns)
        self.sqli_metadata_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            if not isinstance(row, list) or len(row) != len(columns):
                raise ValueError("Invalid dump row shape.")
            for column_index, value in enumerate(row):
                if not isinstance(value, str) or len(value) > MAX_GUI_DUMP_CELL_CHARS:
                    raise ValueError(
                        f"Invalid dump cell size: maximum is {MAX_GUI_DUMP_CELL_CHARS} characters."
                    )
                self.sqli_metadata_table.setItem(row_index, column_index, QTableWidgetItem(value))
        self.sqli_result.setText(f"Dump completed: {len(rows)} rows from {len(columns)} selected columns. Treat this data as sensitive.")
        self.sqli_activity.append(f"DUMP · Retrieved {len(rows)} bounded rows.")

    def _append_sqli_activity(self, text: str) -> None:
        """Keep the activity log bounded while retaining recent probe records."""
        safe = text.replace("\r", " ").replace("\n", " ")[:1000]
        if not safe:
            return
        while self.sqli_activity.document().blockCount() >= 500:
            cursor = self.sqli_activity.textCursor()
            cursor.movePosition(cursor.MoveOperation.Start)
            cursor.select(QTextCursor.SelectionType.BlockUnderCursor)
            cursor.removeSelectedText()
            cursor.deleteChar()
        self.sqli_activity.append(safe)

    def _format_sqli_report_summary(self, report: dict, parameter: str) -> str:
        """Build an explicit completion summary from the bounded worker report."""
        def clean(value: object, limit: int = 80) -> str:
            if not isinstance(value, str):
                return "unknown"
            return " ".join(value.split())[:limit]

        final_status = clean(report.get("final_status"), 16)
        if final_status not in {"confirmed", "inconclusive", "negative", "failed"}:
            final_status = "unknown"
        severity = clean(report.get("severity"), 16)
        if severity not in {"none", "info", "low", "medium", "high", "critical"}:
            severity = "unknown"
        confidence = report.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
            confidence = 0
        dbms = clean(report.get("dbms"))
        dbms_confidence = clean(report.get("dbms_confidence"), 24)
        requests = report.get("requests")
        if isinstance(requests, bool) or not isinstance(requests, int) or not 0 <= requests <= 10000:
            requests = 0
        duration = report.get("duration_ms")
        if isinstance(duration, bool) or not isinstance(duration, int) or not 0 <= duration <= 3600000:
            duration = 0

        groups: dict[str, list[str]] = {
            "confirmed": [], "inconclusive": [], "negative": [], "skipped": [],
        }
        techniques = report.get("techniques")
        if isinstance(techniques, dict):
            for name, item in list(techniques.items())[:32]:
                if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_]{1,32}", name)
                        or not isinstance(item, dict)):
                    continue
                status = item.get("status")
                if status == "failed":
                    groups["negative"].append(name)
                elif status in groups:
                    groups[status].append(name)
        group_text = " · ".join(
            f"{label} [{', '.join(names) if names else 'none'}]"
            for label, names in (
                ("confirmed", groups["confirmed"]),
                ("inconclusive", groups["inconclusive"]),
                ("failed/negative", groups["negative"]),
                ("skipped", groups["skipped"]),
            )
        )

        union = report.get("union")
        union_text = "not confirmed"
        if isinstance(union, dict):
            columns = union.get("column_count")
            visible = union.get("visible_columns")
            quote_style = clean(union.get("quote_style"), 16)
            if (isinstance(columns, int) and not isinstance(columns, bool)
                    and 1 <= columns <= 20 and isinstance(visible, list)
                    and len(visible) <= 20
                    and all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 20 for x in visible)):
                union_text = (
                    f"{columns} columns; visible {visible}; quote style {quote_style}"
                )

        enumeration = report.get("enumeration")
        if isinstance(enumeration, dict):
            if enumeration.get("confirmed") is True:
                details = []
                if isinstance(enumeration.get("version_banner"), str):
                    details.append(f"version {clean(enumeration['version_banner'])}")
                if isinstance(enumeration.get("database_name"), str):
                    details.append(f"database {clean(enumeration['database_name'])}")
                enumeration_text = "confirmed" + (
                    " (" + ", ".join(details) + ")" if details else ""
                )
            elif enumeration.get("attempted") is True:
                enumeration_text = "not confirmed: " + clean(
                    enumeration.get("failure_reason") or "metadata was not returned", 120
                )
            else:
                enumeration_text = "skipped: " + clean(
                    enumeration.get("failure_reason") or "not attempted", 120
                )
        else:
            enumeration_text = "not attempted"

        summary = (
            f"SQLi assessment complete for '{clean(parameter, 128)}': {final_status.upper()} · "
            f"severity {severity} · confidence {confidence} · "
            f"DBMS {dbms} ({dbms_confidence}) · "
            f"{requests} requests · {duration} ms · "
            f"UNION {union_text} · enumeration {enumeration_text} · {group_text}"
        )
        return summary[:1400]

    def _clear_sqli_request(self) -> None:
        if self._scan_process is not None:
            self.sqli_result.setText("Wait for the active SQLi assessment or Explorer operation to finish before clearing the request.")
            return
        if self._request_replay_thread is not None and self._request_replay_thread.isRunning():
            self.sqli_result.setText("Wait for the current manual request to finish before clearing the request.")
            return
        self._sqli_context = None
        self.sqli_url.clear()
        self.sqli_parameter.clear()
        self.sqli_form_page_url.clear()
        self.sqli_headers.clear()
        self.sqli_body.clear()
        self.sqli_cookie.clear()
        self.sqli_activity.clear()
        self.sqli_result.setText("Request cleared.")
        self.sqli_metadata_tree.clear()
        self.sqli_metadata_table.setRowCount(0)
        for button in (self.sqli_get_databases_button, self.sqli_get_schemas_button, self.sqli_get_tables_button, self.sqli_get_columns_button, self.sqli_dump_button):
            button.setEnabled(False)
        if hasattr(self, "_sqli_button_animation_timer"):
            self._stop_sqli_button_loading()
        self.sqli_assess_button.setText("Check SQLi")
        self.sqli_assess_button.setEnabled(True)

    def _send_sqli_request(self) -> None:
        """Replay the edited request off the GUI thread, without persisting its contents."""
        if self._request_replay_thread is not None and self._request_replay_thread.isRunning():
            self.sqli_result.setText("A request is already in progress.")
            return
        if not self._sqli_context or not self._sqli_context.get("target_id"):
            self.sqli_result.setText("Load a discovered endpoint from Findings before sending.")
            return
        try:
            method = self.sqli_method.currentText().upper()
            url = self.sqli_url.text().strip()
            headers = validate_replay_headers(self.sqli_headers.toPlainText())
            cookie = validate_cookie_header(self.sqli_cookie.text().strip())
            body = self.sqli_body.toPlainText()
            with self.database.sessions() as session:
                target_record = session.get(Target, self._sqli_context["target_id"])
                authorization = session.scalar(
                    select(AuthorizationGrant).where(
                        AuthorizationGrant.target_id == self._sqli_context["target_id"],
                        AuthorizationGrant.confirmed.is_(True),
                    ).order_by(AuthorizationGrant.created_at.desc())
                )
                if target_record is None or authorization is None:
                    raise ValueError("A confirmed target authorization record is required.")
                target = ScannerTarget.from_url(target_record.base_url)
            from swarm.engines.scanner.engine import _request_url
            _request_url(target, url)
            if len(body.encode("utf-8")) > min(self.settings.max_response_bytes, 1048576):
                raise ValueError("Request body exceeds the 1 MiB limit.")
            if method in {"GET", "HEAD"} and body:
                raise ValueError(f"{method} requests cannot contain a request body.")
            if method not in {"GET", "POST", "HEAD", "OPTIONS"}:
                raise ValueError("Request Editor currently supports GET, POST, HEAD, and OPTIONS.")
        except (ValueError, ScopeViolation) as exc:
            self.sqli_result.setText(f"Request not sent: {exc}")
            return

        from swarm.gui.request_replay import RequestReplayThread
        self.sqli_send_button.setEnabled(False)
        self.sqli_response_headers.setPlainText("Request running...")
        self.sqli_response_body.clear()
        self.sqli_result.setText(f"Sending {method} request to the selected in-scope endpoint...")
        thread = RequestReplayThread(target, url, self.settings, method, headers, body, cookie)
        self._request_replay_thread = thread
        thread.completed.connect(self._request_replay_completed)
        thread.failed.connect(self._request_replay_failed)
        thread.finished.connect(self._request_replay_finished)
        thread.start()
        self.sqli_cookie.clear()

    def _request_replay_completed(self, result: dict) -> None:
        status = result["status"]
        header_text = "\n".join(
            f"{name}: {value if self.sqli_reveal_headers.isChecked() else _safe_response_header_value(name, value)}"
            for name, value in result["headers"]
        )
        self.sqli_response_headers.setPlainText(
            f"HTTP {status} · {result['duration_ms']} ms\n{result.get('content_type', '')}\n\n{header_text}"
        )
        suffix = "\n\n[Response body truncated at configured size limit.]" if result["truncated"] else ""
        self.sqli_response_body.setPlainText(f"{result['body']}{suffix}")
        self.sqli_response_preview.setHtml(_safe_preview_html(result.get("body", ""), result.get("content_type", "")))
        self.sqli_response_tabs.setCurrentIndex(2 if "html" in result.get("content_type", "").lower() else 1)
        label = f"{result['method']} · HTTP {status} · {result['url']}"
        self._request_history = (self._request_history + [label])[-20:]
        self.sqli_history.clear()
        self.sqli_history.addItems(self._request_history)
        self.sqli_result.setText(f"Manual request completed · HTTP {status}. Response remains in memory only.")
        self.sqli_activity.append(f"MANUAL REQUEST · HTTP {status} · {result['duration_ms']} ms")
        self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())

    def _request_replay_failed(self, error_type: str) -> None:
        safe_type = error_type if re.fullmatch(r"[A-Za-z0-9_]{1,80}", error_type) else "RequestError"
        self.sqli_response_headers.setPlainText(f"Request failed ({safe_type}). No response was saved.")
        self.sqli_response_body.clear()
        self.sqli_response_preview.clear()
        self.sqli_response_tabs.setCurrentIndex(0)
        self.sqli_result.setText(f"Manual request failed ({safe_type}).")

    def _request_replay_finished(self) -> None:
        self.sqli_send_button.setEnabled(True)
        self._request_replay_thread = None

    def _run_sqli_from_workspace(self) -> None:
        method = self.sqli_method.currentText().upper()
        if method != "GET":
            self.sqli_result.setText(
                "GET-only assessment is active in this build. POST inputs remain discovered, "
                "but POST verification is deferred and no POST payloads will be sent."
            )
            return
        if method not in {"GET", "POST"}:
            message = "Select a supported GET or POST request."
            self.sqli_result.setText(message)
            self.sqli_activity.append(f"DIRECT SQLI · {message}")
            return

        entered_url = self.sqli_url.text().strip()
        entered_parameter = self.sqli_parameter.text().strip()
        context = self._sqli_context if isinstance(self._sqli_context, dict) else {}
        context_url = str(context.get("url", "")).strip()
        context_parameter = str(context.get("parameter", "")).strip()
        context_method = str(context.get("method", "GET")).upper()
        context_matches = (
            bool(context.get("target_id"))
            and entered_url == context_url
            and entered_parameter == context_parameter
            and method == context_method
        )
        # A finding context is valid only for the exact request that was loaded.
        # If the operator edits the endpoint, parameter, or method, do not keep
        # using the old finding's target/authorization identity. Route the edited
        # request through the explicit direct-assessment authorization flow.
        if not context_matches:
            self._start_sqli_direct_assessment(method)
            return

        candidate = dict(context)
        candidate["url"] = entered_url
        candidate["parameter"] = entered_parameter
        candidate["method"] = method
        self._start_sqli_candidate_assessment(candidate)

    def _start_sqli_direct_assessment(self, method: str) -> None:
        """Run the SQLi engine on an operator-entered endpoint without crawling."""
        # A just-exited worker may still have its final event queued. Drain it
        # before deciding that the scanner is busy, rather than silently
        # blocking a new direct assessment behind a stale process handle.
        if self._scan_process is not None and not self._scan_process.is_alive():
            self._poll_scan_worker()
        endpoint = self.sqli_url.text().strip()
        parameter = self.sqli_parameter.text().strip()
        if method not in {"GET", "POST"} or not endpoint or not parameter:
            self.sqli_result.setText("Enter an in-scope GET/POST URL and parameter name.")
            return
        if self._scan_process is not None:
            QMessageBox.warning(self, "Scanner busy", "Wait for the current scan to finish before starting a separate SQLi worker.")
            return
        try:
            endpoint_parts = urlsplit(endpoint)
            endpoint_scope = urlunsplit((
                endpoint_parts.scheme, endpoint_parts.netloc, endpoint_parts.path or "/", "", ""
            ))
            scope_text = self.target_input.text().strip() or endpoint_scope
            target = ScannerTarget.from_url(scope_text)
            self._validate_scanner_url(target, endpoint)
            if method == "GET":
                pairs = parse_qsl(urlsplit(endpoint).query, keep_blank_values=True, max_num_fields=256)
                if not any(name == parameter for name, _value in pairs):
                    raise ValueError("For direct GET assessment, include the parameter and a value in the URL, e.g. ?id=1.")
            cookie = validate_cookie_header(self.sqli_cookie.text().strip())
        except (ValueError, ScopeViolation) as exc:
            self.sqli_result.setText(f"Direct SQLi assessment unavailable: {exc}")
            return
        self.sqli_result.setText(
            f"Preparing direct {method} SQLi assessment for parameter '{parameter}' at {endpoint}."
        )
        self.sqli_activity.clear()
        self.sqli_activity.append("DIRECT SQLI · Validating scope and authorization...")
        answer = QMessageBox.question(
            self, "Confirm authorized SQLi assessment",
            f"Assess {method} parameter '{parameter}' at {endpoint}? "
            "SWARM will send bounded verification requests only within the entered target scope.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            with self.database.sessions.begin() as session:
                target_record = session.scalar(select(Target).where(Target.base_url == target.target_url))
                if target_record is None:
                    project = Project(name="Direct SQLi assessment")
                    session.add(project)
                    session.flush()
                    target_record = Target(project_id=project.id, base_url=target.target_url)
                    session.add(target_record)
                    session.flush()
                authorization = session.scalar(
                    select(AuthorizationGrant).where(
                        AuthorizationGrant.target_id == target_record.id,
                        AuthorizationGrant.confirmed.is_(True),
                    ).order_by(AuthorizationGrant.created_at.desc())
                )
                if authorization is None:
                    authorization = AuthorizationGrant(
                        target_id=target_record.id,
                        authorization_note="User explicitly confirmed direct SQLi assessment in the workbench.",
                        confirmed=True,
                    )
                    session.add(authorization)
                target_id = target_record.id
        except Exception as exc:
            self.sqli_result.setText(f"Could not record authorization ({type(exc).__name__}).")
            return
        candidate = {
            "target_id": target_id, "url": endpoint, "parameter": parameter,
            "method": method, "form_page_url": (
                self.sqli_form_page_url.text().strip() or endpoint if method == "POST" else ""
            ),
        }
        self._sqli_context = dict(candidate)
        self.cookie_input.setText(cookie)
        self.sqli_cookie.clear()
        self._start_sqli_candidate_assessment(candidate, authorization_confirmed=True)

    def _build_findings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        title = QLabel("Security findings")
        title.setObjectName("sectionTitle")
        description = QLabel(
            "Possible vulnerabilities are prioritized by severity. Right-click a candidate to review evidence or open its assessment workbench."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(description)

        self.findings_table = QTableWidget(0, 7)
        self.findings_table.setObjectName("findingsTable")
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "Vulnerability", "Endpoint", "Parameter", "Confidence", "Status", "Created"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.findings_table.setColumnWidth(0, 90)
        self.findings_table.setColumnWidth(2, 360)
        self.findings_table.setColumnWidth(3, 120)
        self.findings_table.setColumnWidth(4, 100)
        self.findings_table.setColumnWidth(5, 120)
        self.findings_table.setColumnWidth(6, 150)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.findings_table.customContextMenuRequested.connect(self._show_finding_context_menu)
        layout.addWidget(self.findings_table, 3)

        inventory_note = QLabel(
            "Only possible vulnerabilities are listed here. Discovered inputs remain in the internal scan inventory."
        )
        inventory_note.setObjectName("muted")
        inventory_note.setWordWrap(True)
        layout.addWidget(inventory_note)

        findings_actions = QHBoxLayout()
        self.findings_page_label = QLabel("Page 1")
        self.findings_previous_button = QPushButton("Previous")
        self.findings_next_button = QPushButton("Next")
        self.findings_previous_button.clicked.connect(self._previous_findings_page)
        self.findings_next_button.clicked.connect(self._next_findings_page)
        findings_actions.addWidget(self.findings_page_label)
        findings_actions.addWidget(self.findings_previous_button)
        findings_actions.addWidget(self.findings_next_button)
        findings_actions.addStretch()
        self.clear_findings_button = QPushButton("Clear Findings")
        self.clear_findings_button.setObjectName("dangerButton")
        self.clear_findings_button.clicked.connect(self._clear_findings)
        findings_actions.addWidget(self.clear_findings_button)
        refresh = QPushButton("Refresh findings")
        refresh.clicked.connect(self._refresh_findings)
        findings_actions.addWidget(refresh)
        layout.addLayout(findings_actions)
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
            #dangerButton { background: #6f3038; border: 1px solid #9a4652; color: #ffffff; font-weight: 700; }
            #dangerButton:hover { background: #873945; }
            #statusPanel { background: #171f2b; border: 1px solid #2a3748; border-radius: 6px; padding: 8px 10px; }
            #scanFooter { background: #141d28; border: 1px solid #2a3748; border-radius: 7px; }
            #scanActivity { background: #111923; border: 1px solid #2a3748; border-radius: 6px; padding: 5px; }
            QPushButton#toolTab { background: #182331; border: 1px solid #344255; border-radius: 5px; padding: 6px 8px; }
            QPushButton#toolTab:checked { background: #24527a; border-color: #4b9bd5; }
            QProgressBar { background: #0e141d; border: 1px solid #344255; border-radius: 5px; min-height: 18px; text-align: center; }
            QProgressBar::chunk { background: #2879b8; border-radius: 4px; }
            """
        )

    def _navigation_item_clicked(self, item) -> None:
        """Route sidebar clicks explicitly, including when a tool page is active."""
        row = self.navigation.row(item)
        if row >= 0:
            self._change_page(row)

    def _change_page(self, index: int) -> None:
        page_titles = ["Scanner", "Findings", "SQL Injection Assessment", "Assessment"]
        if 0 <= index < self.pages.count():
            self.pages.setCurrentIndex(index)
            self.page_title.setText(page_titles[index])
            if index == 1:
                self._refresh_findings()
            elif index == 2:
                for name, button in self.tool_buttons.items():
                    button.setChecked(name == "SQLi")

    def _clear_findings(self) -> None:
        """Permanently delete all findings after explicit confirmation."""
        if self._scan_process is not None:
            QMessageBox.warning(
                self, "Scan running",
                "Wait for the active scan to finish or cancel it before clearing findings.",
            )
            return
        answer = QMessageBox.question(
            self,
            "Clear Findings",
            "Permanently delete every finding, including historical findings? This cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            with self.database.sessions.begin() as session:
                # Findings includes both security findings and discovered parameter
                # inventory. Delete endpoint roots so their parameter/source/metadata
                # children are removed by the configured ORM/database cascades.
                session.execute(delete(SecurityFinding))
                session.execute(delete(DiscoveredEndpoint))
        except Exception as exc:
            QMessageBox.critical(
                self, "Unable to clear findings",
                f"Could not delete findings ({type(exc).__name__}).",
            )
            return
        self._findings_page = 0
        self._refresh_findings()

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
        # Findings must show the exact affected URL for manual reproduction.
        # The scanner's request/evidence layer is responsible for secret redaction.
        query = parts.query
        if parameter and not any(
            key == parameter for key, _value in parse_qsl(query, keep_blank_values=True)
        ):
            query = "&".join(part for part in (query, urlencode({parameter: ""})) if part)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))

    FINDINGS_PAGE_SIZE = 40

    def _previous_findings_page(self) -> None:
        if self._findings_page > 0:
            self._findings_page -= 1
            self._refresh_findings()

    def _next_findings_page(self) -> None:
        if (self._findings_page + 1) * self.FINDINGS_PAGE_SIZE < self._findings_total:
            self._findings_page += 1
            self._refresh_findings()

    def _refresh_findings(self) -> None:
        """Load vulnerability findings only; discovery inventory stays out of this view."""
        severity_order = case(
            (SecurityFinding.severity == "critical", 0),
            (SecurityFinding.severity == "high", 1),
            (SecurityFinding.severity == "medium", 2),
            (SecurityFinding.severity == "low", 3),
            (SecurityFinding.severity == "info", 4),
            else_=5,
        )
        with self.database.sessions() as session:
            self._findings_total = session.scalar(select(func.count()).select_from(SecurityFinding)) or 0
            new_count = session.scalar(select(func.count()).select_from(SecurityFinding).where(
                SecurityFinding.status.in_(("new", "awaiting_verification"))
            )) or 0
            offset = self._findings_page * self.FINDINGS_PAGE_SIZE
            records = session.execute(
                select(
                    SecurityFinding.id, SecurityFinding.severity, SecurityFinding.title,
                    SecurityFinding.endpoint, SecurityFinding.parameter, SecurityFinding.confidence,
                    SecurityFinding.status, SecurityFinding.created_at,
                    SecurityFinding.vulnerability_type, Target.base_url,
                ).join(Target, SecurityFinding.target_id == Target.id)
                .order_by(severity_order, SecurityFinding.created_at.desc(), SecurityFinding.id.desc())
                .limit(self.FINDINGS_PAGE_SIZE).offset(offset)
            ).all()
        if self._findings_page and offset >= self._findings_total:
            self._findings_page = max(0, (self._findings_total - 1) // self.FINDINGS_PAGE_SIZE)
            return self._refresh_findings()
        self.findings_table.setUpdatesEnabled(False)
        self.findings_table.setSortingEnabled(False)
        try:
            self.findings_table.clearContents()
            self.findings_table.setRowCount(len(records))
            severity_colors = {
                "critical": ("#7f1d1d", "#ffffff"),
                "high": ("#dc2626", "#ffffff"),
                "medium": ("#f97316", "#111827"),
                "low": ("#eab308", "#111827"),
                "info": ("#2563eb", "#ffffff"),
            }
            for row, record in enumerate(records):
                (finding_id, severity, title, endpoint, parameter, confidence,
                 status, created_at, vulnerability_type, target_url) = record
                status = status or "new"
                full_url = self._finding_url(target_url, endpoint, parameter)
                values = [
                    severity.upper(), title, full_url, parameter, f"{confidence}%",
                    status.replace("_", " ").title(), created_at.strftime("%Y-%m-%d %H:%M"),
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    if column == 0:
                        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                        background, foreground = severity_colors.get(str(severity).lower(), ("#475569", "#ffffff"))
                        item.setBackground(QColor(background))
                        item.setForeground(QColor(foreground))
                    if column == 2:
                        item.setToolTip(str(value))
                    self.findings_table.setItem(row, column, item)
                first = self.findings_table.item(row, 0)
                context = (finding_id, full_url, parameter, vulnerability_type, status)
                for data_role, value in enumerate(context):
                    first.setData(Qt.ItemDataRole.UserRole + data_role, value)
        finally:
            self.findings_table.setUpdatesEnabled(True)
        total_pages = max(1, (self._findings_total + self.FINDINGS_PAGE_SIZE - 1) // self.FINDINGS_PAGE_SIZE)
        self.findings_page_label.setText(
            f"Page {self._findings_page + 1} of {total_pages} · {self._findings_total} vulnerabilities"
        )
        self.findings_previous_button.setEnabled(self._findings_page > 0)
        self.findings_next_button.setEnabled((self._findings_page + 1) < total_pages)
        self.findings_navigation_item.setText(
            f"Findings ({new_count})" if new_count else "Findings"
        )

    def _selected_finding_context(self, row: int) -> dict[str, str] | None:
        item = self.findings_table.item(row, 0)
        if item is None:
            return None
        finding_id = item.data(Qt.ItemDataRole.UserRole)
        if finding_id is None:
            return {
                "id": "",
                "url": str(item.data(Qt.ItemDataRole.UserRole + 1)),
                "parameter": str(item.data(Qt.ItemDataRole.UserRole + 2) or ""),
                "type": "discovered_parameter",
                "status": "candidate",
                "target_id": str(item.data(Qt.ItemDataRole.UserRole + 5) or ""),
                "method": str(item.data(Qt.ItemDataRole.UserRole + 6) or ""),
                "database_name": "",
                "union_columns": "",
                "assessment_verified": "false",
            }
        target_id = ""
        method = "GET"
        form_page_url = ""
        database_name = ""
        union_columns = 0
        union_quote_style = ""
        boolean_true_suffix = ""
        boolean_false_suffix = ""
        assessment_dbms = ""
        assessment_error_dbms = ""
        assessment_verified = False
        extraction_session_data = None
        with self.database.sessions() as session:
            record = session.get(SecurityFinding, finding_id)
            if record is not None:
                target_id = str(record.target_id)
                try:
                    evidence = json.loads(record.evidence_json or "{}")
                except (TypeError, ValueError):
                    evidence = {}
                if isinstance(evidence, dict):
                    if evidence.get("method") in {"GET", "POST"}:
                        method = evidence["method"]
                    candidate_form_page = evidence.get("form_page_url")
                    if isinstance(candidate_form_page, str):
                        form_page_url = candidate_form_page
                    assessment = evidence.get("sqli_assessment")
                    parts = urlsplit(record.endpoint or "")
                    endpoint_identity = urlunsplit((
                        parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""
                    ))
                    if (
                        isinstance(assessment, dict)
                        and assessment.get("verified") is True
                        and assessment.get("method") == method == "GET"
                        and assessment.get("parameter") == record.parameter
                        and assessment.get("endpoint_identity") == endpoint_identity
                    ):
                        assessment_verified = True
                        value = assessment.get("database_name")
                        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_$.-]{1,64}", value):
                            database_name = value
                        columns = assessment.get("union_columns")
                        if isinstance(columns, int) and not isinstance(columns, bool) and 1 <= columns <= 20:
                            union_columns = columns
                        candidate_quote_style = assessment.get("union_quote_style", "")
                        if candidate_quote_style in {"single", "double", "numeric"}:
                            union_quote_style = candidate_quote_style
                        candidate_true_suffix = assessment.get("boolean_true_suffix", "")
                        candidate_false_suffix = assessment.get("boolean_false_suffix", "")
                        candidate_dbms = assessment.get("dbms", "")
                        candidate_error_dbms = assessment.get("error_dbms", "")
                        assessment_error_dbms = candidate_error_dbms if candidate_error_dbms == "mysql" else ""
                        if (
                            isinstance(candidate_true_suffix, str) and isinstance(candidate_false_suffix, str)
                            and 0 < len(candidate_true_suffix) <= 96 and 0 < len(candidate_false_suffix) <= 96
                            and candidate_true_suffix.isascii() and candidate_false_suffix.isascii()
                            and not any(ord(ch) < 0x20 for ch in candidate_true_suffix + candidate_false_suffix)
                        ):
                            assessment_dbms = _normalize_sqli_dbms_key(candidate_dbms)
                            boolean_true_suffix = candidate_true_suffix
                            boolean_false_suffix = candidate_false_suffix
                        stored_session_data = assessment.get("extraction_session")
                        target_record = session.get(Target, record.target_id)
                        if isinstance(stored_session_data, dict) and target_record is not None:
                            try:
                                from swarm.engines.sql.extraction_context import ExtractionSession
                                stored_session = ExtractionSession.from_dict(stored_session_data)
                                if stored_session.matches(
                                    target_id=str(record.target_id),
                                    finding_id=str(record.id),
                                    target_url=target_record.base_url,
                                    endpoint=record.endpoint,
                                    parameter=record.parameter,
                                ):
                                    extraction_session_data = stored_session.to_dict()
                            except ValueError:
                                extraction_session_data = None
        return {
            "id": str(finding_id),
            "url": str(item.data(Qt.ItemDataRole.UserRole + 1)),
            "parameter": str(item.data(Qt.ItemDataRole.UserRole + 2) or ""),
            "type": str(item.data(Qt.ItemDataRole.UserRole + 3) or ""),
            "status": str(item.data(Qt.ItemDataRole.UserRole + 4) or "new"),
            "target_id": target_id,
            "method": method,
            "form_page_url": form_page_url,
            "database_name": database_name,
            "union_columns": str(union_columns) if union_columns else "",
            "union_quote_style": union_quote_style,
            "boolean_true_suffix": boolean_true_suffix,
            "boolean_false_suffix": boolean_false_suffix,
            "error_dbms": assessment_error_dbms,
            "dbms": assessment_dbms,
            "extraction_session": extraction_session_data,
            "assessment_verified": "true" if assessment_verified else "false",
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
        candidate = finding["type"] == "discovered_parameter"
        evidence_action = menu.addAction("View Evidence")
        evidence_action.setEnabled(not candidate)
        false_positive_action = menu.addAction("Mark as False Positive")
        false_positive_action.setEnabled(not candidate)
        menu.addSeparator()
        sqli_action = menu.addAction("Send to SQLi")
        xss_action = menu.addAction("Send to XSS")
        xss_action.setEnabled(not candidate)
        sqli_action.setEnabled(bool(finding.get("url")))
        if finding["status"] == "false_positive":
            false_positive_action.setEnabled(False)
        selected = menu.exec(self.findings_table.viewport().mapToGlobal(position))
        if selected == copy_action:
            QApplication.clipboard().setText(finding["url"])
        elif selected == evidence_action:
            self._open_finding_evidence(finding["id"])
        elif selected == false_positive_action:
            self._mark_false_positive(finding["id"])
        elif selected == sqli_action:
            self._load_sqli_request(finding)
        elif selected == xss_action:
            self._open_assessment_workspace("XSS", finding)


    def _start_sqli_candidate_assessment(
        self, candidate: dict[str, str], *, authorization_confirmed: bool = False
    ) -> None:
        """Assess an observed or directly entered GET parameter or POST form field."""
        if self._scan_process is not None:
            QMessageBox.warning(self, "Scanner busy", "Wait for the current scan to finish.")
            return
        target_id = candidate.get("target_id", "")
        parameter = candidate.get("parameter", "")
        endpoint = candidate.get("url", "")
        method = candidate.get("method", "GET").upper()
        if method == "POST":
            QMessageBox.information(
                self, "POST verification deferred",
                "This build is focused on GET SQLi verification. POST inputs remain inventoried, "
                "but POST payloads are not sent until the GET engine is stable.",
            )
            return
        if not target_id or not parameter or not endpoint or method != "GET":
            QMessageBox.warning(self, "Candidate unavailable", "The selected candidate is incomplete or unsupported.")
            return
        try:
            cookie_header = validate_cookie_header(self.cookie_input.text().strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid session cookie", str(exc))
            return

        observed_url = None
        try:
            with self.database.sessions() as session:
                target_record = session.get(Target, target_id)
                authorization = session.scalar(
                    select(AuthorizationGrant).where(
                        AuthorizationGrant.target_id == target_id,
                        AuthorizationGrant.confirmed.is_(True),
                    ).order_by(AuthorizationGrant.created_at.desc())
                )
                if target_record is None or authorization is None:
                    raise ValueError("No confirmed authorization record exists for this target.")
                target_url = target_record.base_url
                target = ScannerTarget.from_url(target_url)
                parts = urlsplit(endpoint)
                endpoint_identity = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
                self._validate_scanner_url(target, endpoint_identity)

                observations = session.scalars(
                    select(HttpObservation.requested_url).where(
                        HttpObservation.target_id == target_id,
                        HttpObservation.method == "GET",
                    ).order_by(HttpObservation.created_at.desc()).limit(500)
                ).all()
                if method == "GET":
                    for url in observations:
                        observed_parts = urlsplit(url)
                        if urlunsplit((observed_parts.scheme, observed_parts.netloc, observed_parts.path, "", "")) != endpoint_identity:
                            continue
                        try:
                            pairs = parse_qsl(observed_parts.query, keep_blank_values=True, max_num_fields=256)
                        except ValueError:
                            continue
                        value = next((value for name, value in pairs if name == parameter), None)
                        if value is not None and value.isascii() and 0 < len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
                            observed_url = url
                            break
                    if observed_url is None:
                        direct_pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
                        direct_value = next((value for name, value in direct_pairs if name == parameter), None)
                        if direct_value is not None and direct_value.isascii() and 0 < len(direct_value) <= 128:
                            observed_url = endpoint
                        else:
                            raise ValueError(
                                "No supported GET value is available. Include this parameter and a value in the URL."
                            )
                else:
                    # The finding endpoint is the form ACTION, not necessarily the
                    # page containing the form. Re-fetch the recorded source page.
                    # The action endpoint remains separately scope-validated.
                    form_page_url = candidate.get("form_page_url", "") or self.sqli_form_page_url.text().strip()
                    if form_page_url:
                        self._validate_scanner_url(target, form_page_url)
                        observed_url = form_page_url
                    else:
                        observed_url = endpoint_identity
                self._scan_target = target
                self._scan_target_id = target_id
                self._scan_project_id = target_record.project_id
                self._scan_authorization_id = authorization.id
                self._sqli_assessment_parameter = parameter
                self._sqli_explorer_operation = None
        except (ValueError, ScopeViolation) as exc:
            QMessageBox.warning(self, "SQL Injection assessment unavailable", str(exc))
            return
        prompt = (
            f"Run the bounded {method} SQL injection assessment for parameter '{parameter}'? "
            + ("The worker will re-fetch the form, use synthetic values, preserve only safe ephemeral form defaults, "
               "and omit challenge/answer controls." if method == "POST"
               else "This sends one baseline GET and the bounded GET verification probes.")
            + " Only the selected in-scope endpoint is assessed."
        )
        answer = QMessageBox.StandardButton.Yes if authorization_confirmed else QMessageBox.question(
            self, "Start SQL Injection assessment?", prompt,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            self._scan_target = None
            self._scan_target_id = self._scan_project_id = self._scan_authorization_id = None
            self._sqli_assessment_parameter = None
            return

        endpoint_parts = urlsplit(endpoint)
        self._sqli_assessment_finding_id = candidate.get("id") or None
        if self._sqli_assessment_finding_id is not None:
            self._invalidate_sqli_assessment_session(str(self._sqli_assessment_finding_id))
        elif isinstance(self._sqli_context, dict):
            self._sqli_context["assessment_session_verified"] = "false"
            self._update_sqli_explorer_controls()
        self._sqli_assessment_endpoint_identity = urlunsplit((
            endpoint_parts.scheme.lower(), endpoint_parts.netloc.lower(), endpoint_parts.path or "/", "", ""
        ))
        from swarm.gui.scanner_worker import sqli_assessment_process_entry
        context = multiprocessing.get_context("spawn")
        self._scan_queue = context.Queue(maxsize=16)
        credential_receiver, credential_sender = context.Pipe(duplex=False)
        self._scan_process = context.Process(
            target=sqli_assessment_process_entry,
            args=(
                self._scan_queue,
                self.settings.model_dump(mode="python"),
                target_url,
                1,
                credential_receiver,
                observed_url,
                parameter,
                method,
                endpoint_identity if method == "POST" else None,
            ),
            name="swarm-sqli-assessment",
            daemon=True,
        )
        self.sqli_activity.clear()
        self._scan_activity_rows.clear()
        self.sqli_result.setText(
            f"Assessing {method} parameter '{parameter}' at {endpoint}. "
            + ("The POST form will be fetched again; only the selected field is fuzzed with synthetic values."
               if method == "POST" else "Maximum: bounded GET verification probes.")
        )
        self.sqli_activity.append("Starting isolated SQLi assessment worker...")
        self.sqli_result.setText(
            f"Starting direct {method} SQLi assessment for '{parameter}' at {endpoint}..."
        )
        self._start_sqli_button_loading(self.sqli_assess_button, "Check SQLi", cancellable=True)
        try:
            self._scan_process.start()
            credential_receiver.close()
            credential_sender.send(cookie_header)
            credential_sender.close()
            self.cookie_input.clear()
        except Exception as exc:
            try:
                credential_receiver.close()
                credential_sender.close()
            except Exception:
                pass
            self._finish_scan_error(type(exc).__name__)
            return
        self._update_sqli_explorer_controls()
        self._scan_timer.start()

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

    def _open_finding_evidence(self, finding_id: str) -> None:
        """Open sanitized, persisted evidence for a selected finding."""
        from swarm.gui.finding_evidence import FindingEvidenceDialog

        with self.database.sessions() as session:
            finding = session.get(SecurityFinding, finding_id)
            if finding is None:
                QMessageBox.warning(self, "Finding unavailable", "This finding no longer exists.")
                return
            # Detach the scalar fields needed by the read-only dialog before the session closes.
            session.expunge(finding)
        dialog = FindingEvidenceDialog(finding, self)
        dialog.exec()

    def _open_assessment_workspace(self, engine_name: str, finding: dict[str, str]) -> None:
        dialog = AssessmentWorkspaceDialog(engine_name, finding, self)
        dialog.exec()

    def _handle_scan_button(self) -> None:
        """Start a scan or request cancellation of the active worker."""
        if self._scan_process is not None:
            if not self._scan_process.is_alive():
                self._poll_scan_worker()
                if self._scan_process is None:
                    return
            self._cancel_scan_with_confirmation()
            return
        self._start_scan()

    def _cancel_scan_with_confirmation(self) -> None:
        """Ask before terminating the active scanner worker."""
        if self._scan_process is None:
            return
        answer = QMessageBox.question(
            self,
            "Cancel scan?",
            "Are you sure you want to cancel the active scan?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        process = self._scan_process
        self._scan_timer.stop()
        try:
            if process is not None and process.is_alive():
                process.terminate()
                process.join(timeout=2)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=2)
            self._discard_cancelled_scan_records()
        except Exception as exc:
            self._cleanup_scan_worker()
            self.scan_progress.setRange(0, 100)
            self.scan_progress.setValue(0)
            self.scan_progress.setFormat("Cancellation failed")
            self.scan_status.setText(
                f"Cancellation failed ({type(exc).__name__}). Check the worker state before restarting."
            )
            QMessageBox.critical(
                self, "Unable to cancel scan",
                f"Could not fully cancel and clean up the scan ({type(exc).__name__}).",
            )
            return

        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setFormat("Cancelled")
        self.scan_status.setText(
            "Scan cancelled. No partial observations or findings were persisted."
        )
        self._cleanup_scan_worker()

    def _discard_cancelled_scan_records(self) -> None:
        """Remove the empty project/target/authorization created for a cancelled scan."""
        target_id = self._scan_target_id
        project_id = self._scan_project_id
        authorization_id = self._scan_authorization_id
        with self.database.sessions.begin() as session:
            if target_id:
                session.execute(delete(SecurityFinding).where(SecurityFinding.target_id == target_id))
                session.execute(delete(HttpObservation).where(HttpObservation.target_id == target_id))
            if authorization_id:
                session.execute(
                    delete(AuthorizationGrant).where(AuthorizationGrant.id == authorization_id)
                )
            if target_id:
                session.execute(delete(Target).where(Target.id == target_id))
            if project_id:
                session.execute(delete(Project).where(Project.id == project_id))

    def _start_scan(self) -> None:
        if self._scan_process is not None and self._scan_process.is_alive():
            return
        try:
            target = ScannerTarget.from_url(self.target_input.text().strip())
            cookie_header = validate_cookie_header(self.cookie_input.text().strip())
        except (ScopeViolation, ValueError) as exc:
            QMessageBox.warning(self, "Invalid target or session cookie", str(exc))
            return

        # A new scan invalidates every SQLi assessment proof from this app
        # session. Historical evidence remains visible but grants no Explorer access.
        self._invalidate_sqli_assessment_session(clear_all=True)

        # The Authorized Target field plus explicit start action is the user's
        # authorization assertion. The internal grant preserves audit linkage.
        try:
            with self.database.sessions.begin() as session:
                project = Project(name="Website assessment")
                session.add(project)
                session.flush()
                target_record = Target(project_id=project.id, base_url=target.target_url)
                session.add(target_record)
                session.flush()
                authorization = AuthorizationGrant(
                    target_id=target_record.id,
                    authorization_note="User initiated scan for target entered in Authorized Target field.",
                    confirmed=True,
                )
                session.add(authorization)
                session.flush()
                self._scan_project_id = project.id
                self._scan_target_id = target_record.id
                self._scan_authorization_id = authorization.id
        except Exception as exc:
            QMessageBox.critical(self, "Unable to start scan", f"Could not prepare scan ({type(exc).__name__}).")
            return

        from swarm.gui.scanner_worker import scanner_process_entry
        context = multiprocessing.get_context("spawn")
        self._scan_queue = context.Queue(maxsize=64)
        credential_receiver, credential_sender = context.Pipe(duplex=False)
        self._scan_process = context.Process(
            target=scanner_process_entry,
            args=(
                self._scan_queue,
                self.settings.model_dump(mode="python"),
                target.target_url,
                250,
                credential_receiver,
            ),
            name="swarm-website-scanner",
            daemon=True,
        )
        self._scan_target = target
        self.scan_activity.clear()
        self._scan_activity_rows.clear()
        self.start_button.setText("CANCEL")
        self.start_button.setEnabled(True)
        self.target_input.setEnabled(False)
        self.scan_progress.setRange(0, 250)
        self.scan_progress.setValue(0)
        self.scan_progress.setFormat("Discovery: %p%")
        self.scan_status.setText("Starting isolated scanner worker: Worker 1 is crawling and inventorying the authorized target. Worker 2 is waiting.")
        try:
            self._scan_process.start()
            credential_receiver.close()
            credential_sender.send(cookie_header)
            credential_sender.close()
            self.cookie_input.clear()
        except Exception as exc:
            try:
                credential_receiver.close()
                credential_sender.close()
            except Exception:
                pass
            self._finish_scan_error(type(exc).__name__)
            return
        self._update_sqli_explorer_controls()
        self._scan_timer.start()

    def _poll_scan_worker(self) -> None:
        if self._scan_queue is None:
            return
        received = False
        processed_events = 0
        # Bound GUI work per tick so high-volume Worker 2 activity cannot
        # starve paint events, input handling, or sidebar navigation.
        while processed_events < 10:
            try:
                event = self._scan_queue.get_nowait()
            except Exception:
                break
            processed_events += 1
            received = True
            if not isinstance(event, dict):
                continue
            if event.get("type") == "request_started":
                url = event.get("url")
                request_id = event.get("request_id")
                if (isinstance(url, str) and len(url) <= 2048 and self._scan_target is not None
                        and (request_id is None or (
                            isinstance(request_id, int) and not isinstance(request_id, bool)
                            and 1 <= request_id <= 10000
                        ))):
                    try:
                        self._record_scan_request_started(url, request_id=request_id)
                    except ValueError:
                        self._finish_scan_error("InvalidWorkerURL")
                        return
            elif event.get("type") == "request_completed":
                request_id, url, status = (
                    event.get("request_id"), event.get("url"), event.get("status")
                )
                if (isinstance(request_id, int) and not isinstance(request_id, bool)
                        and 1 <= request_id <= 10000 and isinstance(url, str)
                        and len(url) <= 2048 and isinstance(status, int)
                        and not isinstance(status, bool) and 100 <= status <= 599):
                    try:
                        self._record_scan_request_completed(url, status, request_id=request_id)
                    except ValueError:
                        self._finish_scan_error("InvalidWorkerURL")
                        return
            elif event.get("type") == "sqli_dbms":
                name, confidence = event.get("name"), event.get("confidence")
                if isinstance(name, str) and len(name) <= 80 and confidence in {"unknown", "low", "possible", "probable", "identified"}:
                    confidence_text = {
                        "unknown": "unknown · no DBMS-specific error signature; SQLi result is separate",
                        "low": "low confidence",
                        "possible": "possible · one distinct DBMS error signature",
                        "probable": "probable · multiple distinct DBMS error signatures",
                        "identified": "identified",
                    }[confidence]
                    self.sqli_activity.append(f"DBMS fingerprint: {name} ({confidence_text})")
                    
            elif event.get("type") == "assessment_notice":
                message = event.get("message")
                if isinstance(message, str) and len(message) <= 200 and self.sqli_activity.document().blockCount() < 500:
                    self.sqli_activity.append(message)
            elif event.get("type") == "sqli_stage":
                message = event.get("message")
                if isinstance(message, str) and 0 < len(message) <= 160:
                    self.sqli_activity.append(message)
                    
            elif event.get("type") == "sqli_probe":
                technique, repetition, status = event.get("technique"), event.get("repetition"), event.get("status")
                if (technique in {
                        "boolean", "error", "time", "union", "stacked", "inline",
                        "enumeration", "dump",
                    }
                        and isinstance(repetition, int) and not isinstance(repetition, bool)
                        and 0 <= repetition <= 10000
                        and isinstance(status, int) and not isinstance(status, bool)
                        and 100 <= status <= 599):
                    duration = event.get("duration_ms")
                    size = event.get("response_bytes")
                    outcome = event.get("outcome")
                    failure = event.get("failure_reason", "")
                    if isinstance(duration, bool) or not isinstance(duration, int) or not 0 <= duration <= 120000:
                        duration = None
                    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= 20 * 1024 * 1024:
                        size = None
                    if not isinstance(outcome, str) or not re.fullmatch(r"[a-z0-9_]{1,48}", outcome):
                        outcome = "response_recorded"
                    if (not isinstance(failure, str) or len(failure) > 240
                            or any(ord(char) < 0x20 or ord(char) == 0x7f for char in failure)):
                        failure = ""
                    label = "control" if repetition == 0 else str(repetition)
                    parts = [
                        f"{technique.upper()} probe [{label}]",
                        f"HTTP {status}",
                    ]
                    if size is not None:
                        parts.append(f"{size} B")
                    if duration is not None:
                        parts.append(f"{duration} ms")
                    parts.append(outcome)
                    oracle_class = event.get("oracle_class")
                    if oracle_class in {"TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS"}:
                        parts.append(f"oracle={oracle_class}")
                    if failure:
                        parts.append(f"failure: {failure}")
                    detail = " · ".join(parts)
                    request_id = event.get("request_id")
                    if (isinstance(request_id, int) and not isinstance(request_id, bool)
                            and 1 <= request_id <= 10000):
                        detail = f"request #{request_id} · " + detail
                    operation = getattr(self, "_sqli_explorer_operation", None)
                    if operation:
                        self._append_sqli_activity(f"EXPLORER · {detail}")
                        self.sqli_result.setText(
                            f"SQLi {operation} enumeration in progress · {detail}"
                        )
                    else:
                        self._append_sqli_activity(f"TESTING · {detail}")
                        self.sqli_result.setText(f"SQLi assessment in progress · {detail}")
            elif event.get("type") == "sqli_technique_result":
                technique = event.get("technique")
                technique_status = event.get("status")
                requests = event.get("requests")
                failure = event.get("failure_reason", "")
                if (isinstance(technique, str) and re.fullmatch(r"[a-z0-9_]{1,32}", technique)
                        and technique_status in {"confirmed", "inconclusive", "negative", "skipped", "failed"}
                        and isinstance(requests, int) and not isinstance(requests, bool)
                        and 0 <= requests <= 10000):
                    if (not isinstance(failure, str) or len(failure) > 240
                            or any(ord(char) < 0x20 or ord(char) == 0x7f for char in failure)):
                        failure = ""
                    line = (
                        f"TECHNIQUE · {technique.upper()} · {technique_status.upper()} · "
                        f"{requests} request(s)"
                    )
                    if failure:
                        line += f" · {failure}"
                    self._append_sqli_activity(line)
                    
            elif event.get("type") == "sqli_payload_evidence":
                method, parameter = event.get("method"), event.get("parameter")
                payload, condition = event.get("payload"), event.get("condition")
                if (method in {"GET", "POST"} and isinstance(parameter, str)
                        and 0 < len(parameter) <= 128 and isinstance(payload, str)
                        and 0 < len(payload) <= 256 and isinstance(condition, str)
                        and re.fullmatch(r"[a-z0-9_]{1,48}", condition)):
                    # Show the exact submitted parameter value and SQL fragment.
                    # This is activity-only data and is never copied into persisted finding evidence.
                    request_id = event.get("request_id")
                    request_label = (
                        f"request #{request_id} · "
                        if isinstance(request_id, int) and not isinstance(request_id, bool)
                        and 1 <= request_id <= 10000 else ""
                    )
                    line = f"WORKER 2 · {request_label}PAYLOAD · {method} {parameter}={payload!r} [{condition.upper()}]"
                    if self._sqli_assessment_parameter:
                        self._append_sqli_activity(line)
                    elif self.scan_activity.count() < 500:
                        self.scan_activity.addItem(line)
            elif event.get("type") == "sqli_payload":
                method = event.get("method")
                parameter = event.get("parameter")
                payload = event.get("payload")
                condition = event.get("condition")
                repetition = event.get("repetition")
                status = event.get("status")
                if (
                    method == "GET"
                    and isinstance(parameter, str) and 0 < len(parameter) <= 128
                    and isinstance(payload, str) and 0 < len(payload) <= 256
                    and condition in {"true", "false", "error_single_quote", "error_double_quote"}
                    and isinstance(repetition, int) and not isinstance(repetition, bool)
                    and repetition in {1, 2}
                    and isinstance(status, int) and not isinstance(status, bool)
                    and 100 <= status <= 599
                ):
                    self._record_scan_payload(method, parameter, payload, condition, repetition, status)
            elif event.get("type") == "worker_stage":
                worker, state = event.get("worker"), event.get("state")
                if worker in {"discovery", "detection"} and state in {"running", "waiting", "completed", "timed_out"}:
                    if self.scan_activity.count() < 500:
                        self.scan_activity.addItem(f"WORKER {worker.upper()} · {state.upper()}")
                        
                    if worker == "discovery" and state == "running":
                        self.scan_progress.setRange(0, 250)
                        self.scan_progress.setValue(0)
                        self.scan_progress.setFormat("Worker 1 · Crawling target... %p%")
                        self.scan_status.setText("Worker 1 is crawling every reachable in-scope page and inventorying inputs. Worker 2 is waiting.")
                    elif worker == "detection" and state == "waiting":
                        self.scan_status.setText("Worker 2 is waiting. No vulnerability probes will run until Worker 1 completes.")
                    elif worker == "discovery" and state == "completed":
                        pages = event.get("pages", 0)
                        get_inputs = event.get("get_inputs", 0)
                        post_inputs = event.get("post_inputs", 0)
                        if all(isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10000
                               for value in (pages, get_inputs, post_inputs)):
                            self.scan_status.setText(
                                f"Worker 1 complete: {pages} pages crawled, {get_inputs} GET and {post_inputs} POST inputs inventoried. Worker 2 is starting."
                            )
                    elif worker == "detection" and state == "running":
                        total = event.get("total_inputs")
                        if isinstance(total, int) and not isinstance(total, bool) and 0 <= total <= 10000:
                            self.scan_progress.setRange(0, max(1, total))
                            self.scan_progress.setValue(0)
                            self.scan_progress.setFormat("Checking for possible vulnerabilities... %p%")
                            self.scan_status.setText("Worker 1 has completed. Worker 2 is now checking the discovered inputs.")
                    elif worker == "detection" and state == "completed":
                        self.scan_progress.setRange(0, 100)
                        self.scan_progress.setValue(100)
                        self.scan_progress.setFormat("Vulnerability checks complete")
                        self.scan_status.setText("Worker 1 discovery and Worker 2 vulnerability checks are complete.")
            elif event.get("type") == "detection_queued":
                count = event.get("parameter_count")
                if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 256 and self.scan_activity.count() < 500:
                    self.scan_activity.addItem(f"WORKER 2 · Queued {count} observed GET inputs")
            elif event.get("type") == "detection_started":
                parameter = event.get("parameter")
                method = event.get("method")
                if method in {"GET", "POST"} and isinstance(parameter, str) and 0 < len(parameter) <= 128 and self.scan_activity.count() < 500:
                    self.scan_activity.addItem(f"WORKER 2 · Testing {method} parameter {parameter}")
            elif event.get("type") == "detection_probe":
                technique, repetition, status = event.get("technique"), event.get("repetition"), event.get("status")
                request_id = event.get("request_id")
                oracle_class = event.get("oracle_class")
                if (isinstance(technique, str) and re.fullmatch(r"[a-z0-9_]{1,48}", technique)
                        and isinstance(repetition, int) and not isinstance(repetition, bool)
                        and 1 <= repetition <= 10000 and isinstance(status, int)
                        and not isinstance(status, bool) and 100 <= status <= 599
                        and (request_id is None or (
                            isinstance(request_id, int) and not isinstance(request_id, bool)
                            and 1 <= request_id <= 10000
                        ))
                        and (oracle_class is None or (isinstance(oracle_class, str) and oracle_class in {
                            "TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS",
                        }))
                        and self.scan_activity.count() < 500):
                    request_label = f"request #{request_id} · " if request_id is not None else ""
                    oracle_label = f" · oracle={oracle_class}" if oracle_class is not None else ""
                    size = event.get("response_bytes")
                    size_label = f" · {size} B" if isinstance(size, int) and not isinstance(size, bool) and 0 <= size <= 20 * 1024 * 1024 else ""
                    self.scan_activity.addItem(
                        f"WORKER 2 · {request_label}{technique.replace('_', ' ').title()} probe "
                        f"[{repetition}] · HTTP {status}{size_label}{oracle_label}"
                    )
            elif event.get("type") == "detection_progress":
                done, total = event.get("done"), event.get("total")
                if (isinstance(done, int) and not isinstance(done, bool)
                        and isinstance(total, int) and not isinstance(total, bool)
                        and 0 <= done <= total <= 10000):
                    self.scan_progress.setRange(0, max(1, total))
                    self.scan_progress.setValue(done if total else 1)
                    self.scan_progress.setFormat("Checking for possible vulnerabilities... %p%")
                    self.scan_status.setText(f"Worker 2 · Checked {done}/{total} discovered inputs.")
            elif event.get("type") == "detection_candidate":
                title, endpoint, parameter = event.get("title"), event.get("endpoint"), event.get("parameter")
                severity, confidence = event.get("severity"), event.get("confidence")
                if (isinstance(title, str) and len(title) <= 200 and isinstance(endpoint, str)
                        and len(endpoint) <= 2048 and isinstance(parameter, str) and len(parameter) <= 128
                        and severity in {"info", "low", "medium", "high", "critical"}
                        and isinstance(confidence, int) and not isinstance(confidence, bool) and 0 <= confidence <= 100):
                    if self.scan_activity.count() < 500:
                        self.scan_activity.addItem(f"DETECTION CANDIDATE · {severity.upper()} · {title} · {endpoint} · {parameter}")
                        
                    if self._persist_live_detection_candidate(event):
                        self.scan_status.setText("Worker 2 candidate validated and added to Findings.")
                    else:
                        self.scan_status.setText("Worker 2 candidate received but rejected by evidence validation.")
            elif event.get("type") == "detection_finished":
                parameter = event.get("parameter")
                if isinstance(parameter, str) and len(parameter) <= 128 and self.scan_activity.count() < 500:
                    self.scan_activity.addItem(f"WORKER 2 · Completed checks for {parameter}")
            elif event.get("type") == "detection_summary":
                checked = event.get("checked", 0)
                total = event.get("total", 0)
                skipped_budget = event.get("skipped_budget", 0)
                skipped_unsupported = event.get("skipped_unsupported", 0)
                failed = event.get("failed", 0)
                checked_get = event.get("checked_get", 0)
                total_get = event.get("total_get", 0)
                checked_post = event.get("checked_post", 0)
                total_post = event.get("total_post", 0)
                timed_out = event.get("timed_out", 0)
                if all(isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10000
                       for value in (checked, total, skipped_budget, skipped_unsupported, failed,
                                     checked_get, total_get, checked_post, total_post, timed_out)):
                    timeout_note = " Worker 2 reached its 5-minute execution limit; remaining inputs were not tested." if timed_out else ""
                    self.scan_activity.addItem(
                        f"WORKER 2 · GET {checked_get}/{total_get}, "
                        f"POST {checked_post}/{total_post}; "
                        f"{skipped_budget} skipped by safety budget, {skipped_unsupported} unsupported, {failed} failed."
                        f"{timeout_note}"
                    )
            elif event.get("type") == "detection_timeout":
                if self.scan_activity.count() < 500:
                    self.scan_activity.addItem("WORKER 2 · TIME LIMIT · stopping additional probes safely.")
            elif event.get("type") == "detection_skipped":
                reason = event.get("reason")
                if reason in {"unsupported_or_sensitive_input", "active_probe_budget_exhausted", "detection_queue_full", "discovery_input_limit"} and self.scan_activity.count() < 500:
                    self.scan_activity.addItem(f"WORKER 2 · Input skipped ({reason.replace('_', ' ')})")
            elif event.get("type") == "detection_failed":
                error_type = event.get("error_type")
                safe_type = error_type if isinstance(error_type, str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}", error_type) else "DetectionError"
                if self.scan_activity.count() < 500:
                    self.scan_activity.addItem(f"WORKER 2 · Check failed ({safe_type})")
            elif event.get("type") == "candidate":
                method = event.get("method")
                url = event.get("url")
                parameters = event.get("parameters")
                if (
                    isinstance(method, str) and method in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
                    and isinstance(url, str) and len(url) <= 2048
                    and isinstance(parameters, list) and len(parameters) <= 256
                    and all(isinstance(name, str) and len(name) <= 256 for name in parameters)                    and self._scan_target is not None
                ):
                    try:
                        self._record_scan_candidate(method, url, parameters)
                    except ValueError:
                        self._finish_scan_error("InvalidWorkerCandidate")
                        return
            elif event.get("type") == "progress":
                done, status, url = event.get("done"), event.get("status"), event.get("url")
                if (
                    isinstance(done, int) and not isinstance(done, bool) and 0 <= done <= 250
                    and isinstance(status, int) and 100 <= status <= 599
                    and isinstance(url, str) and len(url) <= 2048
                ):
                    try:
                        self._record_scan_request_completed(url, status)
                    except (ValueError, TypeError):
                        self._finish_scan_error("InvalidWorkerURL")
                        return
                    if self._sqli_assessment_parameter:
                        self.sqli_result.setText(f"SQLi assessment request completed · HTTP {status}")
                    else:
                        self.scan_progress.setValue(done)
                        self.scan_status.setText(f"Worker 1 · Crawled {done}/250 pages · HTTP {status}")
            elif event.get("type") == "metadata_result":
                try:
                    self._display_sqli_metadata(event)
                    cache_key = getattr(self, "_sqli_explorer_cache_key", None)
                    if isinstance(cache_key, tuple):
                        # Cache only results that passed the UI's strict metadata
                        # shape and size validation.
                        self._sqli_metadata_cache[cache_key] = dict(event)
                    if getattr(self, "_sqli_explorer_operation", None) == "databases":
                        self.sqli_activity.append(
                            f"EXPLORER · Received {len(event.get('schemas', []))} database/schema names."
                        )
                except ValueError as exc:
                    self._finish_scan_error(f"InvalidMetadataResult: {exc}")
                    return
            elif event.get("type") == "explorer_completed":
                message = event.get("message")
                if isinstance(message, str) and 0 < len(message) <= 240:
                    self.sqli_activity.append(f"EXPLORER · {message}")
                    self.sqli_result.setText(message)
                self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())
                self._cleanup_scan_worker()
                return
            elif event.get("type") == "dump_result":
                try:
                    self._display_sqli_dump_result(event)
                except ValueError as exc:
                    self._finish_scan_error(f"InvalidDumpResult: {exc}")
                    return
            elif event.get("type") == "completed":
                self._persist_scanner_result(event)
                return
            elif event.get("type") == "error":
                error_type = event.get("error_type")
                safe_type = error_type if isinstance(error_type, str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}", error_type) else "WorkerError"
                stage = event.get("stage")
                safe_stage = stage if isinstance(stage, str) and re.fullmatch(r"[a-z_]{1,48}", stage) else "unknown_stage"
                reason = event.get("reason")
                safe_reason = reason if isinstance(reason, str) and len(reason) <= 240 and not any(ord(c) < 0x20 for c in reason) else ""
                detail = f"{safe_type} during {safe_stage}"
                if safe_reason:
                    detail += f": {safe_reason}"
                self._finish_scan_error(detail)
                return

        if received:
            # Scroll once per bounded batch, not once per individual probe.
            if self._sqli_assessment_parameter:
                self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())
            elif self.scan_activity.count():
                self.scan_activity.scrollToBottom()

        if self._scan_process is not None and not self._scan_process.is_alive() and not received:
            self._finish_scan_error("WorkerExitedWithoutResult")

    def _record_scan_request_started(self, url: str, *, request_id: int | None = None) -> None:
        """Add one validated request event; SQLi requests are never coalesced by URL."""
        if self._scan_target is None:
            raise ValueError("No active scan target.")
        self._validate_scanner_url(self._scan_target, url)
        is_sqli = bool(self._sqli_assessment_parameter)
        activity = self.sqli_activity if is_sqli else self.scan_activity
        if is_sqli:
            suffix = f" · request #{request_id}" if request_id is not None else ""
            self._append_sqli_activity(f"REQUEST{suffix}  {url}")
            return
        line = f"WORKER 1 · CRAWLING  {url}"
        if url in self._scan_activity_rows:
            row = self._scan_activity_rows[url]
            if is_sqli:
                block = activity.document().findBlockByNumber(row)
                if block.isValid():
                    cursor = activity.textCursor()
                    cursor.setPosition(block.position())
                    cursor.select(cursor.SelectionType.BlockUnderCursor)
                    cursor.insertText(line)
            else:
                activity.item(row).setText(line)
            return
        if is_sqli:
            activity.append(line)
            row = activity.document().blockCount() - 1
        else:
            row = activity.count()
            activity.addItem(line)
        self._scan_activity_rows[url] = row
        activity.verticalScrollBar().setValue(activity.verticalScrollBar().maximum())

    def _record_scan_payload(
        self, method: str, parameter: str, payload: str, condition: str, repetition: int, status: int
    ) -> None:
        """Display the exact SQLi parameter payload immediately before its request."""
        if (
            method not in {"GET", "POST"}
            or not parameter or len(parameter) > 128
            or not payload or len(payload) > 256
            or any(ord(char) < 0x20 or ord(char) == 0x7f for char in parameter + payload)
            or condition not in {"true", "false", "error_single_quote", "error_double_quote"}
            or isinstance(repetition, bool) or repetition not in {1, 2}
            or isinstance(status, bool) or not isinstance(status, int)
            or not 100 <= status <= 599
        ):
            return
        line = (
            f"SQLI PAYLOAD  {method} {parameter} = {payload!r}  "
            f"[{condition.upper()} #{repetition}]  HTTP {status}"
        )
        if self._sqli_assessment_parameter:
            self._append_sqli_activity(line)
            bar = self.sqli_activity.verticalScrollBar()
            bar.setValue(bar.maximum())
        else:
            self.scan_activity.addItem(line)
            self.scan_activity.scrollToBottom()

    def _record_scan_candidate(self, method: str, url: str, parameters: list[str]) -> None:
        """Show discovered endpoints, including methods intentionally not submitted."""
        if self._scan_target is None:
            raise ValueError("No active scan target.")
        self._validate_scanner_url(self._scan_target, url)
        if url in self._scan_activity_rows:
            return
        # Keep the live widget bounded even when a large site exposes thousands
        # of form/API candidates. The scanner still processes its bounded queue.
        if self.scan_activity.count() >= 1000:
            return
        row = self.scan_activity.count()
        names = ", ".join(parameters[:12])
        suffix = f" · params: {names}" if names else ""
        self.scan_activity.addItem(f"DISCOVERED {method}  {url}{suffix}")
        self._scan_activity_rows[url] = row

    def _record_scan_request_completed(
        self, url: str, status: int, *, request_id: int | None = None
    ) -> None:
        """Record each SQLi response independently; update crawl rows for Worker 1."""
        if self._scan_target is None:
            raise ValueError("No active scan target.")
        self._validate_scanner_url(self._scan_target, url)
        if self._sqli_assessment_parameter:
            suffix = f" · request #{request_id}" if request_id is not None else ""
            self._append_sqli_activity(f"RESPONSE{suffix} · HTTP {status}  {url}")
            return
        row = self._scan_activity_rows.get(url)
        if row is None:
            self._record_scan_request_started(url)
            row = self._scan_activity_rows[url]
        is_sqli = bool(self._sqli_assessment_parameter)
        activity = self.sqli_activity if is_sqli else self.scan_activity
        line = f"HTTP {status}  {url}"
        if is_sqli:
            block = activity.document().findBlockByNumber(row)
            if block.isValid():
                cursor = activity.textCursor()
                cursor.setPosition(block.position())
                cursor.select(cursor.SelectionType.BlockUnderCursor)
                cursor.insertText(line)
        else:
            activity.item(row).setText(line)
        activity.verticalScrollBar().setValue(activity.verticalScrollBar().maximum())

    def _persist_live_detection_candidate(self, event: dict) -> bool:
        """Validate and persist a Worker 2 candidate for immediate workbench handoff."""
        try:
            target = self._scan_target
            if target is None or not self._scan_target_id or not self._scan_authorization_id:
                return False
            endpoint, parameter = event.get("endpoint"), event.get("parameter")
            title, summary = event.get("title"), event.get("summary")
            evidence_json = event.get("evidence_json")
            severity, confidence = event.get("severity"), event.get("confidence")
            self._validate_scanner_url(target, endpoint)
            if (urlsplit(endpoint).query or not isinstance(parameter, str) or not parameter
                    or len(parameter) > 128 or not isinstance(title, str) or not 1 <= len(title) <= 200
                    or not isinstance(summary, str) or not 1 <= len(summary) <= 2000
                    or severity not in {"info", "low", "medium", "high", "critical"}
                    or isinstance(confidence, bool) or not isinstance(confidence, int)
                    or not 0 <= confidence <= 100
                    or not isinstance(evidence_json, str) or len(evidence_json) > 4096):
                return False
            evidence = json.loads(evidence_json)
            if not isinstance(evidence, dict):
                return False
            if evidence.get("method") not in {"GET", "POST"} or evidence.get("payload_values_stored") is not False:
                return False
            if evidence.get("method") == "POST":
                form_page_url = evidence.get("form_page_url")
                if not isinstance(form_page_url, str) or not form_page_url or len(form_page_url) > 2048:
                    return False
                self._validate_scanner_url(target, form_page_url)
            detection_type = evidence.get("detection")
            if detection_type == "active_boolean_differential":
                if evidence.get("repeatable") is not True:
                    return False
                true_hashes = evidence.get("true_normalized_sha256")
                false_hashes = evidence.get("false_normalized_sha256")
                hashes = [evidence.get("baseline_normalized_sha256")]
                if isinstance(true_hashes, list):
                    hashes.extend(true_hashes)
                if isinstance(false_hashes, list):
                    hashes.extend(false_hashes)
                true_statuses = evidence.get("true_statuses")
                false_statuses = evidence.get("false_statuses")
                statuses = true_statuses + false_statuses if isinstance(true_statuses, list) and isinstance(false_statuses, list) else []
                if (not isinstance(true_hashes, list) or len(true_hashes) != 2
                        or not isinstance(false_hashes, list) or len(false_hashes) != 2
                        or not isinstance(true_statuses, list) or len(true_statuses) != 2
                        or not isinstance(false_statuses, list) or len(false_statuses) != 2
                        or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value) for value in hashes)
                        or hashes[1] != hashes[2] or hashes[3] != hashes[4]
                        or true_statuses[0] != true_statuses[1]
                        or false_statuses[0] != false_statuses[1]
                        or (hashes[1] == hashes[3] and true_statuses[0] == false_statuses[0])
                        or any(isinstance(value, bool) or not isinstance(value, int) or not 100 <= value <= 599 for value in statuses)):
                    return False
            elif detection_type == "active_error_signal":
                if evidence.get("repeatable") is not True:
                    return False
                signals = evidence.get("dbms_signals")
                statuses = evidence.get("probe_statuses")
                if (not isinstance(signals, list) or not 1 <= len(signals) <= 8
                        or any(not isinstance(item, dict)
                               or not isinstance(item.get("vendor"), str) or not 1 <= len(item["vendor"]) <= 80
                               or not isinstance(item.get("signature"), str) or not 1 <= len(item["signature"]) <= 160
                               for item in signals)
                        or not isinstance(statuses, list)
                        or len(statuses) not in ({4, 6} if any(
                            item.get("vendor") == "mysql" for item in signals if isinstance(item, dict)
                        ) else {4})
                        or any(isinstance(value, bool) or not isinstance(value, int) or not 100 <= value <= 599 for value in statuses)
                        or evidence.get("technique") not in {"repeatable_quote_error_probe", "mysql_repeatable_error_probe"}
                        or evidence.get("confirmation") != "candidate_requires_independent_verification"):
                    return False
            elif detection_type == "active_time_delay":
                controls = evidence.get("baseline_durations_ms")
                probes = evidence.get("probe_durations_ms")
                if (evidence.get("dbms") != "mysql"
                    or evidence.get("technique") != "time_based_blind"
                    or evidence.get("repeatable") is not True
                    or not isinstance(controls, list) or len(controls) != 2
                    or not isinstance(probes, list) or len(probes) != 2
                    or any(isinstance(value, bool) or not isinstance(value, int)
                           or not 0 <= value <= 120000 for value in controls + probes)
                    or not isinstance(evidence.get("delta_ms"), int)
                    or isinstance(evidence.get("delta_ms"), bool)
                    or evidence["delta_ms"] < 1500):
                    return False
            elif detection_type == "active_union_marker":
                if (evidence.get("technique") != "union_column_probe"
                    or evidence.get("marker_reflected") is not True
                    or evidence.get("payload_values_stored") is not False
                    or isinstance(evidence.get("column_count"), bool)
                    or not isinstance(evidence.get("column_count"), int)
                    or not 1 <= evidence["column_count"] <= 20):
                    return False
            elif detection_type == "mysql_stacked_constant_marker":
                if (evidence.get("technique") != "stacked_read_only_select"
                    or evidence.get("marker_reflected") is not True
                    or evidence.get("read_only") is not True):
                    return False
            elif detection_type == "dbms_version_metadata":
                if (evidence.get("technique") != "version_banner"
                    or evidence.get("dbms") != "mysql"
                    or not isinstance(evidence.get("version_banner"), str)
                    or not 1 <= len(evidence["version_banner"]) <= 160):
                    return False
            elif detection_type == "dbms_database_metadata":
                if not _valid_dbms_database_metadata_evidence(evidence):
                    return False
            else:
                return False
            with self.database.sessions.begin() as session:
                existing_records = session.scalars(select(SecurityFinding).where(
                    SecurityFinding.target_id == self._scan_target_id,
                    SecurityFinding.vulnerability_type == "sql_injection",
                    SecurityFinding.endpoint == endpoint,
                    SecurityFinding.parameter == parameter,
                ).order_by(SecurityFinding.id.desc())).all()
                duplicate = None
                for record in existing_records:
                    try:
                        prior_evidence = json.loads(record.evidence_json or "{}")
                    except (TypeError, ValueError):
                        continue
                    same_signal = (
                        prior_evidence.get("method") == evidence.get("method")
                        and prior_evidence.get("detection") == detection_type
                        and prior_evidence.get("technique") == evidence.get("technique")
                    )
                    if detection_type == "passive_database_error_signal":
                        same_signal = same_signal and (
                            prior_evidence.get("vendor") == evidence.get("vendor")
                            and prior_evidence.get("signature") == evidence.get("signature")
                        )
                    if same_signal:
                        duplicate = record
                        break
                if duplicate is not None:
                    # Refresh detector metadata/evidence without erasing an
                    # operator's confirmed or false-positive disposition.
                    duplicate.title = title
                    duplicate.severity = severity
                    duplicate.confidence = confidence
                    duplicate.summary = summary
                    duplicate.evidence_json = evidence_json
                    if duplicate.status not in {"confirmed", "false_positive"}:
                        duplicate.status = "awaiting_verification"
                else:
                    session.add(SecurityFinding(
                        target_id=self._scan_target_id,
                        authorization_id=self._scan_authorization_id,
                        vulnerability_type="sql_injection",
                        title=title,
                        severity=severity,
                        confidence=confidence,
                        endpoint=endpoint,
                        parameter=parameter,
                        summary=summary,
                        evidence_json=evidence_json,
                        status="awaiting_verification",
                    ))
            self._refresh_findings()
            return True
        except (ValueError, TypeError, json.JSONDecodeError):
            return False

    def _persist_scanner_result(self, payload: dict) -> None:
        try:
            target = self._scan_target
            if target is None or payload.get("target_url") != target.target_url:
                raise ValueError("Worker target mismatch.")
            observations = payload.get("observations")
            findings = payload.get("findings")
            get_parameters = payload.get("get_parameters", [])
            if not isinstance(get_parameters, list) or len(get_parameters) > 10000:
                raise ValueError("Invalid GET parameter inventory.")
            checked_get_parameters = []
            seen_get_parameters = set()
            for candidate in get_parameters:
                if not isinstance(candidate, dict):
                    raise ValueError("Invalid GET parameter candidate.")
                endpoint, parameter, source = candidate.get("endpoint"), candidate.get("parameter"), candidate.get("source")
                self._validate_scanner_url(target, endpoint)
                if (urlsplit(endpoint).query or not isinstance(parameter, str) or not parameter
                        or len(parameter) > 256 or any(ord(c) < 0x20 or ord(c) == 0x7f for c in parameter)
                        or not isinstance(source, str) or source not in {"visited_url", "link", "get_form", "javascript", "parameter_wordlist"}):
                    raise ValueError("Invalid or unredacted GET parameter candidate.")
                key = (endpoint, parameter)
                if key not in seen_get_parameters:
                    seen_get_parameters.add(key)
                    checked_get_parameters.append((endpoint, parameter, source))
            post_parameters = payload.get("post_parameters", [])
            if not isinstance(post_parameters, list) or len(post_parameters) > 10000:
                raise ValueError("Invalid POST parameter inventory.")
            checked_post_parameters = []
            seen_post_parameters = set()
            for candidate in post_parameters:
                if not isinstance(candidate, dict):
                    raise ValueError("Invalid POST parameter candidate.")
                endpoint = candidate.get("endpoint")
                parameter = candidate.get("parameter")
                source = candidate.get("source")
                location = candidate.get("location")
                input_type = candidate.get("input_type", "field")
                self._validate_scanner_url(target, endpoint)
                if (
                    urlsplit(endpoint).query
                    or not isinstance(parameter, str) or not parameter
                    or len(parameter) > 256
                    or any(ord(c) < 0x20 or ord(c) == 0x7f for c in parameter)
                    or source != "form" or location != "body"
                    or not isinstance(input_type, str) or len(input_type) > 32
                    or any(ord(c) < 0x20 or ord(c) == 0x7f for c in input_type)
                ):
                    raise ValueError("Invalid or unredacted POST parameter candidate.")
                key = (endpoint, parameter)
                if key not in seen_post_parameters:
                    seen_post_parameters.add(key)
                    checked_post_parameters.append((endpoint, parameter, input_type))
            if not isinstance(observations, list) or len(observations) > 250:
                raise ValueError("Invalid observation count.")
            if not isinstance(findings, list) or len(findings) > 1500:
                raise ValueError("Invalid finding count.")

            checked_observations = []
            for item in observations:
                if not isinstance(item, dict):
                    raise ValueError("Invalid observation.")
                url = item.get("url")
                self._validate_scanner_url(target, url)
                status, duration = item.get("status_code"), item.get("duration_ms")
                size, digest = item.get("response_bytes"), item.get("body_sha256")
                if (
                    isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599
                    or isinstance(duration, bool) or not isinstance(duration, int) or not 0 <= duration <= 120000
                    or isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= self.settings.max_response_bytes
                    or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                ):
                    raise ValueError("Invalid observation metadata.")
                checked_observations.append((url, status, duration, size, digest))

            checked_findings = []
            for item in findings:
                if not isinstance(item, dict):
                    raise ValueError("Invalid finding.")
                endpoint = item.get("endpoint")
                self._validate_scanner_url(target, endpoint)
                title, severity = item.get("title"), item.get("severity")
                confidence, parameter = item.get("confidence"), item.get("parameter")
                summary = item.get("summary")
                vulnerability_type = item.get("vulnerability_type")
                evidence_json = item.get("evidence_json", "{}")
                if (
                    vulnerability_type not in {"security_misconfiguration", "sql_injection"}
                    or not isinstance(title, str) or not 1 <= len(title) <= 200
                    or severity not in {"info", "low", "medium", "high", "critical"}
                    or isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100
                    or not isinstance(parameter, str) or len(parameter) > 128
                    or not isinstance(summary, str) or not 1 <= len(summary) <= 2000
                    or not isinstance(evidence_json, str) or len(evidence_json) > 4096
                ):
                    raise ValueError("Invalid finding metadata.")
                try:
                    evidence = json.loads(evidence_json)
                except (TypeError, ValueError) as exc:
                    raise ValueError("Invalid finding evidence.") from exc
                if not isinstance(evidence, dict):
                    raise ValueError("Invalid finding evidence.")
                if vulnerability_type == "sql_injection":
                    if not parameter or evidence.get("method") not in {"GET", "POST"}:
                        raise ValueError("Invalid SQL injection evidence.")
                    if evidence.get("method") == "POST":
                        self._validate_scanner_url(target, evidence.get("form_page_url"))
                    if evidence.get("detection") == "passive_database_error_signal":
                        if (
                            evidence.get("vendor") not in {
                                "mysql", "postgresql", "microsoft_sql_server", "oracle",
                                "sqlite", "ibm_db2", "firebird", "sap_maxdb", "sybase_ase",
                                "microsoft_access", "hsqldb", "h2", "apache_derby",
                                "informix", "monetdb", "vertica", "cockroachdb", "tidb",
                                "presto", "trino", "clickhouse", "redshift", "snowflake",
                                "sap_hana", "cubrid", "altibase", "mimer", "crate",
                                "interbase", "frontbase", "ingres", "teradata", "exasol",
                            }
                            or not isinstance(evidence.get("signature"), str)
                            or not re.fullmatch(r"[a-z0-9_]{1,64}", evidence["signature"])
                            or not isinstance(evidence.get("response_body_sha256"), str)
                            or not re.fullmatch(r"[a-f0-9]{64}", evidence["response_body_sha256"])
                        ):
                            raise ValueError("Invalid passive SQL error evidence.")
                        status = "awaiting_verification"
                    elif evidence.get("detection") == "active_error_signal":
                        signals = evidence.get("dbms_signals")
                        valid_vendors = {"mysql", "postgresql", "microsoft_sql_server", "oracle", "sqlite", "ibm_db2", "firebird", "sap_maxdb", "sybase_ase", "microsoft_access", "hsqldb", "h2", "apache_derby", "informix", "monetdb", "vertica", "cockroachdb", "tidb", "presto", "trino", "clickhouse", "redshift", "snowflake", "sap_hana", "cubrid", "altibase", "mimer", "crate", "interbase", "frontbase", "ingres", "teradata", "exasol"}
                        statuses = evidence.get("probe_statuses")
                        technique = evidence.get("technique")
                        expected_status_counts = {4, 6} if isinstance(signals, list) and any(
                            isinstance(signal, dict) and signal.get("vendor") == "mysql"
                            for signal in signals
                        ) else {4}
                        if (
                            technique not in {"repeatable_quote_error_probe", "mysql_repeatable_error_probe"}
                            or evidence.get("repeatable") is not True
                            or evidence.get("payload_values_stored") is not False
                            or not isinstance(signals, list) or not signals or len(signals) > 8
                            or any(not isinstance(signal, dict)
                                   or signal.get("vendor") not in valid_vendors
                                   or not isinstance(signal.get("signature"), str)
                                   or not re.fullmatch(r"[a-z0-9_]{1,64}", signal["signature"])
                                   for signal in signals)
                            or not isinstance(statuses, list)
                            or len(statuses) not in expected_status_counts
                            or any(isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599
                                   for code in statuses)
                            or (evidence.get("method") == "POST"
                                and (not isinstance(evidence.get("form_page_url"), str)
                                     or not evidence["form_page_url"]))
                        ):
                            # A malformed optional error-signal candidate must
                            # not invalidate the complete scan result. Preserve
                            # all independently validated observations/findings.
                            self.scan_activity.addItem(
                                "WORKER 2 · Skipped malformed active SQL error candidate; other results are retained."
                            )
                            continue
                        status = "awaiting_verification"
                    elif evidence.get("detection") == "active_boolean_differential":
                        digest = r"[a-f0-9]{64}"
                        technique = evidence.get("technique")
                        context = evidence.get("context")
                        valid_context = (
                            (technique in {"numeric_boolean_pair", "numeric_and"} and context in (None, "numeric"))
                            or (
                                technique in {
                                    "single_quoted_string_boolean_pair", "double_quoted_string_boolean_pair",
                                    "unquoted_token_boolean_pair", "other_boolean_pair",
                                    "mysql_or_boolean_pair", "mysql_hash_comment",
                                    "mysql_inline_scalar_subquery", "mysql_inline_comment_separator",
                                }
                                and context in {
                                    "single_quoted_string", "double_quoted_string",
                                    "unquoted_token", "other", "numeric",
                                }
                            )
                        )
                        values_not_stored = (
                            evidence.get("payload_values_stored") is False
                            or evidence.get("unmodified_parameter_values_stored") is False
                        )
                        if (
                            not valid_context
                            or evidence.get("repeatable") is not True
                            or not values_not_stored
                            or isinstance(evidence.get("baseline_status"), bool)
                            or not isinstance(evidence.get("baseline_status"), int)
                            or not 100 <= evidence["baseline_status"] <= 599
                            or not isinstance(evidence.get("true_statuses"), list)
                            or len(evidence["true_statuses"]) != 2
                            or not isinstance(evidence.get("false_statuses"), list)
                            or len(evidence["false_statuses"]) != 2
                            or any(isinstance(code, bool) or not isinstance(code, int)
                                   or not 100 <= code <= 599
                                   for code in evidence["true_statuses"] + evidence["false_statuses"])
                            or evidence["true_statuses"][0] != evidence["true_statuses"][1]
                            or evidence["false_statuses"][0] != evidence["false_statuses"][1]
                            or not isinstance(evidence.get("baseline_normalized_sha256"), str)
                            or not re.fullmatch(digest, evidence["baseline_normalized_sha256"])
                            or not isinstance(evidence.get("true_normalized_sha256"), list)
                            or len(evidence["true_normalized_sha256"]) != 2
                            or not isinstance(evidence.get("false_normalized_sha256"), list)
                            or len(evidence["false_normalized_sha256"]) != 2
                            or any(not isinstance(value, str) or not re.fullmatch(digest, value)
                                   for value in evidence["true_normalized_sha256"] + evidence["false_normalized_sha256"])
                            or evidence["true_normalized_sha256"][0] != evidence["true_normalized_sha256"][1]
                            or evidence["false_normalized_sha256"][0] != evidence["false_normalized_sha256"][1]
                            or (evidence["true_normalized_sha256"][0] == evidence["false_normalized_sha256"][0]
                                and evidence["true_statuses"][0] == evidence["false_statuses"][0])
                        ):
                            raise ValueError("Invalid active SQL injection evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    elif evidence.get("detection") == "active_time_delay":
                        vendor = evidence.get("dbms")
                        controls, probes = evidence.get("baseline_durations_ms"), evidence.get("probe_durations_ms")
                        if (vendor not in {"mysql", "postgresql", "microsoft_sql_server", "oracle"}
                            or evidence.get("technique") != "time_based_blind"
                            or evidence.get("repeatable") is not True
                            or evidence.get("payload_values_stored") is not False
                            or evidence.get("threshold_ms") != 1500
                            or not isinstance(controls, list) or len(controls) != 2
                            or not isinstance(probes, list) or len(probes) != 2
                            or any(isinstance(x, bool) or not isinstance(x, int) or not 0 <= x <= 120000 for x in controls + probes)
                            or isinstance(evidence.get("delta_ms"), bool) or not isinstance(evidence.get("delta_ms"), int)
                            or evidence["delta_ms"] < 1500):
                            raise ValueError("Invalid time-based SQLi evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    elif evidence.get("detection") == "active_union_marker":
                        if (evidence.get("technique") != "union_column_probe"
                            or evidence.get("marker_reflected") is not True
                            or evidence.get("payload_values_stored") is not False
                            or isinstance(evidence.get("column_count"), bool)
                            or not isinstance(evidence.get("column_count"), int)
                            or not 1 <= evidence["column_count"] <= 20):
                            raise ValueError("Invalid UNION SQLi evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    elif evidence.get("detection") == "mysql_stacked_constant_marker":
                        if (evidence.get("technique") != "stacked_read_only_select"
                            or evidence.get("marker_reflected") is not True
                            or evidence.get("read_only") is not True
                            or evidence.get("payload_values_stored") is not False):
                            raise ValueError("Invalid read-only stacked SQLi evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    elif evidence.get("detection") == "dbms_version_metadata":
                        if (evidence.get("technique") != "version_banner"
                            or evidence.get("dbms") not in {"mysql", "postgresql", "microsoft_sql_server", "oracle", "sqlite", "ibm_db2"}
                            or not isinstance(evidence.get("version_banner"), str)
                            or not 1 <= len(evidence["version_banner"]) <= 160
                            or evidence.get("payload_values_stored") is not False):
                            raise ValueError("Invalid DBMS metadata evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    elif evidence.get("detection") == "dbms_database_metadata":
                        if not _valid_dbms_database_metadata_evidence(evidence):
                            raise ValueError("Invalid current-database metadata evidence.")
                        status = "confirmed" if self._sqli_assessment_parameter else "awaiting_verification"
                    else:
                        raise ValueError("Unsupported SQL injection evidence type.")
                    item = dict(item)
                    item["_status"] = status
                    item["_evidence_json"] = evidence_json
                else:
                    item = dict(item)
                    item["_status"] = "new"
                    item["_evidence_json"] = json.dumps({
                        "method": "GET",
                        "detection": "response_security_header_presence",
                    })
                checked_findings.append(item)

            with self.database.sessions.begin() as session:
                persisted_target = session.get(Target, self._scan_target_id)
                if persisted_target is None:
                    raise ValueError("Target record no longer exists.")
                if session.get(AuthorizationGrant, self._scan_authorization_id) is None:
                    raise ValueError("Authorization record no longer exists.")
                for url, http_status, duration, size, digest in checked_observations:
                    session.add(HttpObservation(
                        target_id=self._scan_target_id,
                        authorization_id=self._scan_authorization_id,
                        method="GET", requested_url=url, status_code=http_status,
                        duration_ms=duration, response_bytes=size, body_sha256=digest,
                    ))
                seen_sqli_signals: set[tuple] = set()
                for item in checked_findings:
                    finding_status = item["_status"]
                    item_evidence = json.loads(item["_evidence_json"])
                    if item["vulnerability_type"] == "sql_injection":
                        signal_key = (
                            item["endpoint"], item["parameter"],
                            item_evidence.get("method"), item_evidence.get("detection"),
                            item_evidence.get("technique"), item_evidence.get("vendor"),
                            item_evidence.get("signature"),
                        )
                        if signal_key in seen_sqli_signals:
                            continue
                        seen_sqli_signals.add(signal_key)
                    if item["vulnerability_type"] == "security_misconfiguration":
                        existing = list(session.scalars(select(SecurityFinding).where(
                            SecurityFinding.target_id == self._scan_target_id,
                            SecurityFinding.vulnerability_type == "security_misconfiguration",
                            SecurityFinding.title == item["title"],
                            SecurityFinding.parameter == "",
                        ).order_by(SecurityFinding.id)).all())
                        origin_host = urlsplit(item["endpoint"]).netloc.lower()
                        same_origin = [record for record in existing
                                       if urlsplit(record.endpoint).netloc.lower() == origin_host]
                        if same_origin:
                            canonical = next((record for record in same_origin
                                              if record.endpoint == item["endpoint"]), same_origin[0])
                            canonical.endpoint = item["endpoint"]
                            canonical.authorization_id = self._scan_authorization_id
                            canonical.summary = item["summary"]
                            for duplicate_record in same_origin:
                                if duplicate_record.id != canonical.id:
                                    session.delete(duplicate_record)
                            continue
                    duplicate = None
                    if item["vulnerability_type"] == "sql_injection":
                        existing_records = session.scalars(select(SecurityFinding).where(
                            SecurityFinding.target_id == self._scan_target_id,
                            SecurityFinding.vulnerability_type == "sql_injection",
                            SecurityFinding.endpoint == item["endpoint"],
                            SecurityFinding.parameter == item["parameter"],
                        ).order_by(SecurityFinding.id.desc())).all()
                        for record in existing_records:
                            try:
                                prior_evidence = json.loads(record.evidence_json or "{}")
                            except (TypeError, ValueError):
                                continue
                            same_signal = (
                                prior_evidence.get("method") == item_evidence.get("method")
                                and prior_evidence.get("detection") == item_evidence.get("detection")
                                and prior_evidence.get("technique") == item_evidence.get("technique")
                            )
                            if item_evidence.get("detection") == "passive_database_error_signal":
                                same_signal = same_signal and (
                                    prior_evidence.get("vendor") == item_evidence.get("vendor")
                                    and prior_evidence.get("signature") == item_evidence.get("signature")
                                )
                            if same_signal:
                                duplicate = record
                                break
                    else:
                        duplicate = session.scalar(select(SecurityFinding).where(
                            SecurityFinding.target_id == self._scan_target_id,
                            SecurityFinding.vulnerability_type == item["vulnerability_type"],
                            SecurityFinding.endpoint == item["endpoint"],
                            SecurityFinding.parameter == item["parameter"],
                            SecurityFinding.evidence_json == item["_evidence_json"],
                        ))
                    if duplicate is not None:
                        duplicate.title = item["title"]
                        duplicate.severity = item["severity"]
                        duplicate.confidence = item["confidence"]
                        duplicate.summary = item["summary"]
                        duplicate.evidence_json = item["_evidence_json"]
                        if finding_status == "confirmed":
                            duplicate.status = "confirmed"
                        elif duplicate.status not in {"confirmed", "false_positive"}:
                            duplicate.status = finding_status
                        continue
                    session.add(SecurityFinding(
                        target_id=self._scan_target_id,
                        authorization_id=self._scan_authorization_id,
                        vulnerability_type=item["vulnerability_type"],
                        title=item["title"], severity=item["severity"],
                        confidence=item["confidence"], endpoint=item["endpoint"],
                        parameter=item["parameter"], summary=item["summary"],
                        evidence_json=item["_evidence_json"],
                        status=item["_status"],
                    ))
                # Bind successful assessment evidence to the exact finding the operator
                # sent to Worker 2. Sibling findings at the same URL/parameter are not
                # interchangeable: each row must be assessed independently.
                selected_finding_id = self._sqli_assessment_finding_id
                if selected_finding_id and self._sqli_assessment_endpoint_identity:
                    selected_record = session.get(SecurityFinding, selected_finding_id)
                    if (
                        selected_record is not None
                        and str(selected_record.target_id) == str(self._scan_target_id)
                        and selected_record.vulnerability_type == "sql_injection"
                        and selected_record.parameter == self._sqli_assessment_parameter
                    ):
                        confirmed_active_signal = False
                        assessed_database_name = ""
                        assessed_union_columns = 0
                        assessed_union_quote_style = ""
                        assessed_boolean_true_suffix = ""
                        assessed_boolean_false_suffix = ""
                        assessed_error_dbms = ""
                        assessment_report = payload.get("sqli_report")
                        assessed_dbms = (
                            assessment_report.get("dbms", "")
                            if isinstance(assessment_report, dict) else ""
                        )
                        assessed_dbms = _normalize_sqli_dbms_key(assessed_dbms)
                        for assessed_item in checked_findings:
                            if (
                                assessed_item.get("vulnerability_type") != "sql_injection"
                                or assessed_item.get("parameter") != self._sqli_assessment_parameter
                            ):
                                continue
                            assessed_parts = urlsplit(assessed_item.get("endpoint", ""))
                            assessed_identity = urlunsplit((
                                assessed_parts.scheme.lower(), assessed_parts.netloc.lower(),
                                assessed_parts.path or "/", "", ""
                            ))
                            if assessed_identity != self._sqli_assessment_endpoint_identity:
                                continue
                            try:
                                assessed_evidence = json.loads(assessed_item["_evidence_json"])
                            except (TypeError, ValueError, KeyError):
                                continue
                            if not isinstance(assessed_evidence, dict):
                                continue
                            detection = assessed_evidence.get("detection")
                            if (
                                assessed_item.get("_status") == "confirmed"
                                and detection == "active_error_signal"
                                and assessed_dbms == "mysql"
                                and any(
                                    isinstance(signal, dict) and signal.get("vendor") == "mysql"
                                    for signal in assessed_evidence.get("dbms_signals", [])
                                )
                            ):
                                assessed_error_dbms = "mysql"
                            if (
                                assessed_item.get("_status") == "confirmed"
                                and detection in {
                                    "active_boolean_differential", "active_error_signal",
                                    "active_time_delay", "active_union_marker",
                                    "mysql_stacked_constant_marker",
                                }
                            ):
                                confirmed_active_signal = True
                            if detection == "dbms_database_metadata" and _valid_dbms_database_metadata_evidence(
                                assessed_evidence
                            ):
                                assessed_database_name = assessed_evidence["database_name"]
                            if detection == "active_boolean_differential" and assessed_item.get("_status") == "confirmed":
                                true_suffix = assessed_evidence.get("boolean_true_suffix", "")
                                false_suffix = assessed_evidence.get("boolean_false_suffix", "")
                                if (
                                    isinstance(true_suffix, str) and isinstance(false_suffix, str)
                                    and 0 < len(true_suffix) <= 96 and 0 < len(false_suffix) <= 96
                                    and true_suffix.isascii() and false_suffix.isascii()
                                    and not any(ord(ch) < 0x20 for ch in true_suffix + false_suffix)
                                ):
                                    assessed_boolean_true_suffix = true_suffix
                                    assessed_boolean_false_suffix = false_suffix
                            if (
                                detection == "active_union_marker"
                                and assessed_evidence.get("marker_reflected") is True
                                and isinstance(assessed_evidence.get("column_count"), int)
                                and not isinstance(assessed_evidence.get("column_count"), bool)
                                and 1 <= assessed_evidence["column_count"] <= 20
                            ):
                                assessed_union_columns = assessed_evidence["column_count"]
                                quote_style = assessed_evidence.get("quote_style")
                                if quote_style in {"single", "double", "numeric"}:
                                    assessed_union_quote_style = quote_style
                        try:
                            selected_evidence = json.loads(selected_record.evidence_json or "{}")
                        except (TypeError, ValueError):
                            selected_evidence = {}
                        if not isinstance(selected_evidence, dict):
                            selected_evidence = {}
                        selected_evidence["sqli_assessment"] = {
                            "verified": confirmed_active_signal,
                            "method": "GET",
                            "endpoint_identity": self._sqli_assessment_endpoint_identity,
                            "parameter": self._sqli_assessment_parameter,
                            "database_name": assessed_database_name,
                            "union_columns": assessed_union_columns,
                            "union_quote_style": assessed_union_quote_style,
                            "boolean_true_suffix": assessed_boolean_true_suffix,
                            "boolean_false_suffix": assessed_boolean_false_suffix,
                            "error_dbms": assessed_error_dbms,
                            "dbms": assessed_dbms,
                        }
                        persisted_extraction_session = None
                        if confirmed_active_signal and assessed_dbms in {"mysql", "postgresql"}:
                            from swarm.engines.sql.extraction_context import ExtractionSession
                            try:
                                persisted_extraction_session = ExtractionSession(
                                    target_id=str(selected_record.target_id),
                                    finding_id=str(selected_record.id),
                                    target_url=persisted_target.base_url,
                                    endpoint=self.sqli_url.text().strip(),
                                    parameter=self._sqli_assessment_parameter,
                                    dbms=assessed_dbms,
                                    union_columns=assessed_union_columns or None,
                                    union_quote_style=assessed_union_quote_style or None,
                                    boolean_true_suffix=assessed_boolean_true_suffix or None,
                                    boolean_false_suffix=assessed_boolean_false_suffix or None,
                                    error_dbms=assessed_error_dbms or None,
                                ).to_dict()
                            except ValueError:
                                persisted_extraction_session = None
                        if persisted_extraction_session is not None:
                            selected_evidence["sqli_assessment"]["extraction_session"] = persisted_extraction_session
                        selected_record.evidence_json = json.dumps(
                            selected_evidence, separators=(",", ":"), ensure_ascii=True
                        )
                        # Refresh the exact selected-finding snapshot held by the SQLi
                        # workbench. Without this, verified metadata persisted above is
                        # invisible to Get Databases until the finding is loaded again.
                        active_context = getattr(self, "_sqli_context", None)
                        if (
                            isinstance(active_context, dict)
                            and str(active_context.get("id", "")) == str(selected_finding_id)
                            and str(active_context.get("target_id", "")) == str(selected_record.target_id)
                            and active_context.get("parameter") == self._sqli_assessment_parameter
                        ):
                            active_context.update({
                                "assessment_verified": "true" if confirmed_active_signal else "false",
                                # The persisted finding is promoted below. Keep the
                                # workbench snapshot in sync so its strict enablement
                                # gate sees the same confirmed status immediately.
                                "status": (
                                    "confirmed" if confirmed_active_signal
                                    else active_context.get("status", "")
                                ),
                                "database_name": assessed_database_name,
                                "union_columns": (
                                    str(assessed_union_columns) if assessed_union_columns else ""
                                ),
                                "union_quote_style": assessed_union_quote_style,
                                "boolean_true_suffix": assessed_boolean_true_suffix,
                                "boolean_false_suffix": assessed_boolean_false_suffix,
                                "error_dbms": assessed_error_dbms,
                                "dbms": assessed_dbms,
                            })
                            if persisted_extraction_session is not None:
                                active_context["extraction_session"] = persisted_extraction_session
                            else:
                                active_context.pop("extraction_session", None)
                        if confirmed_active_signal and selected_record.status != "false_positive":
                            selected_record.status = "confirmed"

                # The session factory disables autoflush. Do not use ORM relationship
                # collections for deduplication here: newly queued children are not
                # reflected in those collections until a flush/reload and can otherwise
                # violate the endpoint/parameter and endpoint/source unique constraints.
                parameter_keys_by_endpoint: dict[str, set[tuple[str, str]]] = {}
                source_keys_by_endpoint: dict[str, set[str]] = {}
                for endpoint_url, parameter_name, source in checked_get_parameters:
                    endpoint_record = session.scalar(
                        select(DiscoveredEndpoint).where(
                            DiscoveredEndpoint.target_id == self._scan_target_id,
                            DiscoveredEndpoint.method == "GET",
                            DiscoveredEndpoint.url_kind == "absolute",
                            DiscoveredEndpoint.identity_url == endpoint_url,
                        )
                    )
                    if endpoint_record is None:
                        endpoint_record = DiscoveredEndpoint(
                            target_id=self._scan_target_id,
                            method="GET",
                            url=endpoint_url,
                            url_kind="absolute",
                            identity_url=endpoint_url,
                        )
                        session.add(endpoint_record)
                        session.flush()

                    endpoint_id = endpoint_record.id
                    if endpoint_id not in parameter_keys_by_endpoint:
                        parameter_keys_by_endpoint[endpoint_id] = set(
                            session.execute(
                                select(DiscoveredParameter.location, DiscoveredParameter.name)
                                .where(DiscoveredParameter.endpoint_id == endpoint_id)
                            ).all()
                        )
                    parameter_key = ("query", parameter_name)
                    if parameter_key not in parameter_keys_by_endpoint[endpoint_id]:
                        session.add(DiscoveredParameter(
                            endpoint_id=endpoint_id,
                            location="query",
                            name=parameter_name,
                            input_type=source,
                        ))
                        parameter_keys_by_endpoint[endpoint_id].add(parameter_key)

                    # Parameter-wordlist candidates are synthetic query probes,
                    # not one of the endpoint provenance sources allowed by the
                    # discovery schema. Persist the parameter itself, but do not
                    # invent a link/form/JS provenance record for it.
                    normalized_source = {
                        "visited_url": "link",
                        "link": "link",
                        "get_form": "form",
                        "javascript": "javascript",
                    }.get(source)
                    if normalized_source is not None:
                        if endpoint_id not in source_keys_by_endpoint:
                            source_keys_by_endpoint[endpoint_id] = set(
                                session.scalars(
                                    select(DiscoveryEndpointSource.source)
                                    .where(DiscoveryEndpointSource.endpoint_id == endpoint_id)
                                ).all()
                            )
                        if normalized_source not in source_keys_by_endpoint[endpoint_id]:
                            session.add(DiscoveryEndpointSource(
                                endpoint_id=endpoint_id,
                                source=normalized_source,
                            ))
                            source_keys_by_endpoint[endpoint_id].add(normalized_source)

                for endpoint_url, parameter_name, input_type in checked_post_parameters:
                    endpoint_record = session.scalar(
                        select(DiscoveredEndpoint).where(
                            DiscoveredEndpoint.target_id == self._scan_target_id,
                            DiscoveredEndpoint.method == "POST",
                            DiscoveredEndpoint.url_kind == "absolute",
                            DiscoveredEndpoint.identity_url == endpoint_url,
                        )
                    )
                    if endpoint_record is None:
                        endpoint_record = DiscoveredEndpoint(
                            target_id=self._scan_target_id,
                            method="POST",
                            url=endpoint_url,
                            url_kind="absolute",
                            identity_url=endpoint_url,
                        )
                        session.add(endpoint_record)
                        session.flush()

                    endpoint_id = endpoint_record.id
                    if endpoint_id not in parameter_keys_by_endpoint:
                        parameter_keys_by_endpoint[endpoint_id] = set(
                            session.execute(
                                select(DiscoveredParameter.location, DiscoveredParameter.name)
                                .where(DiscoveredParameter.endpoint_id == endpoint_id)
                            ).all()
                        )
                    parameter_key = ("body", parameter_name)
                    if parameter_key not in parameter_keys_by_endpoint[endpoint_id]:
                        session.add(DiscoveredParameter(
                            endpoint_id=endpoint_id,
                            location="body",
                            name=parameter_name,
                            input_type=input_type,
                        ))
                        parameter_keys_by_endpoint[endpoint_id].add(parameter_key)

                    if endpoint_id not in source_keys_by_endpoint:
                        source_keys_by_endpoint[endpoint_id] = set(
                            session.scalars(
                                select(DiscoveryEndpointSource.source)
                                .where(DiscoveryEndpointSource.endpoint_id == endpoint_id)
                            ).all()
                        )
                    if "form" not in source_keys_by_endpoint[endpoint_id]:
                        session.add(DiscoveryEndpointSource(
                            endpoint_id=endpoint_id,
                            source="form",
                        ))
                        source_keys_by_endpoint[endpoint_id].add("form")

            page_count, finding_count = len(checked_observations), len(checked_findings)
            self.scan_status.setText(
                f"Parameter inventory captured: {len(checked_get_parameters)} GET and "
                f"{len(checked_post_parameters)} POST endpoint/parameter pairs. "
                f"{page_count} pages checked; {finding_count} findings recorded."
            )
            for endpoint, parameter, source in checked_get_parameters[:1000]:
                if self.scan_activity.count() < 2000:
                    self.scan_activity.addItem(f"GET PARAM  {endpoint}  · {parameter}  [{source}]")
            for endpoint, parameter, input_type in checked_post_parameters[:1000]:
                if self.scan_activity.count() < 2000:
                    self.scan_activity.addItem(
                        f"POST PARAM  {endpoint}  · {parameter}  [body:{input_type or 'field'}]"
                    )
            skipped = payload.get("skipped_out_of_scope", 0)
            if isinstance(skipped, bool) or not isinstance(skipped, int) or not 0 <= skipped <= 10000:
                skipped = 0
            self.scan_progress.setRange(0, 100)
            self.scan_progress.setValue(100)
            self.scan_progress.setFormat("Scan complete")
            if self._sqli_assessment_parameter:
                report = payload.get("sqli_report")
                if isinstance(report, dict) and report:
                    assessment_summary = self._format_sqli_report_summary(
                        report, self._sqli_assessment_parameter
                    )
                else:
                    sqli_results = [
                        item for item in checked_findings
                        if item.get("vulnerability_type") == "sql_injection"
                        and item.get("parameter") == self._sqli_assessment_parameter
                    ]
                    pending_results = [
                        item for item in sqli_results
                        if item.get("_status") == "awaiting_verification"
                    ]
                    confirmed_results = len(sqli_results) - len(pending_results)
                    if confirmed_results:
                        outcome = f"{confirmed_results} confirmed finding(s)"
                        if pending_results:
                            outcome += f", {len(pending_results)} candidate(s) awaiting verification"
                    elif pending_results:
                        outcome = f"{len(pending_results)} candidate(s) awaiting verification"
                    else:
                        outcome = "no boolean- or error-based SQLi evidence detected by the current probes"
                    assessment_summary = (
                        f"SQLi assessment complete for '{self._sqli_assessment_parameter}': {outcome}."
                    )
                self._append_sqli_activity(f"FINAL SUMMARY · {assessment_summary}")
                self.sqli_result.setText(assessment_summary)
                if isinstance(self._sqli_context, dict) and isinstance(report, dict):
                    report_endpoint = report.get("endpoint")
                    report_parameter = report.get("parameter")
                    report_method = report.get("method", "GET")
                    report_parts = urlsplit(report_endpoint) if isinstance(report_endpoint, str) else None
                    report_identity = (
                        urlunsplit((report_parts.scheme.lower(), report_parts.netloc.lower(), report_parts.path or "/", "", ""))
                        if report_parts is not None else ""
                    )
                    if (
                        report.get("final_status") == "confirmed"
                        and report_method == "GET"
                        and report_parameter == self._sqli_assessment_parameter
                        and report_identity == self._sqli_assessment_endpoint_identity
                        and self._sqli_context.get("parameter") == self._sqli_assessment_parameter
                        and str(self._sqli_context.get("id", "")) == str(self._sqli_assessment_finding_id or "")
                        and str(self._sqli_context.get("target_id", "")) == str(self._scan_target_id or "")
                    ):
                        self._sqli_assessment_verified_findings.add(str(self._sqli_assessment_finding_id))
                        self._sqli_context["assessment_session_verified"] = "true"
                        self._update_sqli_explorer_controls()
                self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())
            else:
                self.scan_status.setText(
                    f"Scan complete. {page_count} pages checked, {finding_count} findings recorded; "
                    f"{len(checked_get_parameters)} GET and {len(checked_post_parameters)} POST parameters "
                    f"discovered; {skipped} out-of-scope links skipped."
                )
            self._refresh_findings()
            self._cleanup_scan_worker()
        except Exception as exc:
            # Surface only the violated constraint identifier/column names.
            # Never display SQL statements, bound values, request data, or secrets.
            if isinstance(exc, ValueError):
                detail = f"result_validation: {str(exc)[:240]}"
            elif isinstance(exc, IntegrityError):
                detail = _safe_integrity_error_detail(exc)
            else:
                detail = f"result_persistence:{type(exc).__name__}"
            self._finish_scan_error(detail)

    @staticmethod
    def _validate_scanner_url(target: ScannerTarget, url: object) -> None:
        if not isinstance(url, str) or len(url) > 2048:
            raise ValueError("Invalid scanner URL.")
        try:
            parts = urlsplit(url)
            port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            raise ValueError("Malformed scanner URL.") from exc
        if (
            parts.scheme != target.scheme or parts.hostname is None
            or parts.hostname.lower() != target.host.lower() or port != target.port
            or parts.username is not None or parts.password is not None or parts.fragment
            or not target.allows_path(parts.path or "/")
        ):
            raise ValueError("Worker returned a URL outside authorized scope.")

    def _finish_scan_error(self, error_type: str) -> None:
        operation = getattr(self, "_sqli_explorer_operation", None)
        if operation:
            message = f"SQLi {operation} enumeration failed: {error_type}"
            self._append_sqli_activity(f"EXPLORER · {message}")
            self.sqli_result.setText(message)
            self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())
            self._cleanup_scan_worker()
            return
        if getattr(self, "_sqli_assessment_parameter", None):
            parameter = self._sqli_assessment_parameter
            message = f"SQLi assessment failed for '{parameter}': {error_type}"
            self._append_sqli_activity(f"FINAL SUMMARY · {message}")
            self.sqli_result.setText(message)
            self.sqli_activity.verticalScrollBar().setValue(self.sqli_activity.verticalScrollBar().maximum())
            self._cleanup_scan_worker()
            return
        self.scan_progress.setRange(0, 100)
        self.scan_progress.setValue(0)
        self.scan_progress.setFormat("Scan failed")
        self.scan_status.setText(f"Scan failed ({error_type}). No result was persisted.")
        self._cleanup_scan_worker()

    def _cleanup_scan_worker(self) -> None:
        self._scan_timer.stop()
        if self._scan_process is not None:
            if self._scan_process.is_alive():
                self._scan_process.terminate()
            self._scan_process.join(timeout=1)
            self._scan_process = None
        if self._scan_queue is not None:
            self._scan_queue.close()
            self._scan_queue = None
        self._scan_target = None
        self._scan_project_id = None
        self._scan_target_id = None
        self._scan_authorization_id = None
        self._sqli_assessment_parameter = None
        self._sqli_assessment_finding_id = None
        self._sqli_assessment_endpoint_identity = None
        self._sqli_explorer_operation = None
        if hasattr(self, "_sqli_button_animation_timer"):
            self._stop_sqli_button_loading()
        self.sqli_assess_button.setText("Check SQLi")
        if hasattr(self, "sqli_get_databases_button"):
            self.sqli_metadata_tree.setEnabled(True)
            self._update_sqli_explorer_controls()
        self.sqli_assess_button.setEnabled(True)
        self.start_button.setText("SWARM IT")
        self.start_button.setEnabled(True)
        self.target_input.setEnabled(True)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API naming
        if self._request_replay_thread is not None and self._request_replay_thread.isRunning():
            QMessageBox.warning(self, "Request running", "Wait for the active request to finish before closing SWARM.")
            event.ignore()
            return
        if self._scan_process is not None and self._scan_process.is_alive():
            QMessageBox.warning(self, "Scan running", "Wait for the active scan to finish before closing SWARM.")
            event.ignore()
            return
        self._cleanup_scan_worker()
        if self._owns_database:
            self.database.close()
        event.accept()