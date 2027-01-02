"""Tests for SWARM's Scanner and findings interface."""

import json
import pytest
import multiprocessing

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QFrame, QLabel, QMessageBox, QSplitter, QTreeWidgetItem

from swarm.config import Settings
from swarm.gui.main_window import AssessmentWorkspaceDialog, MainWindow, _safe_response_header_value, _safe_preview_html, _safe_integrity_error_detail, _valid_dbms_database_metadata_evidence
from swarm.gui.finding_evidence import FindingEvidenceDialog
from swarm.storage.database import Database
from swarm.security.scanner_scope import ScannerTarget
from swarm.storage.models import (
    Base,
    AuthorizationGrant,
    DiscoveredEndpoint,
    DiscoveredParameter,
    DiscoveryEndpointSource,
    HttpObservation,
    Project,
    SecurityFinding,
    Target,
)


@pytest.fixture(scope="session")
def qt_app():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture
def window(tmp_path, qt_app):
    settings = Settings(database_path=tmp_path / "swarm-gui-test.db")
    database = Database(settings)
    instance = MainWindow(settings=settings, database=database)
    yield instance
    instance.close()
    database.close()



def test_sqli_request_activity_keeps_repeated_urls_as_distinct_events(window):
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1:8080/")
    window._sqli_assessment_parameter = "id"
    window._scan_activity_rows.clear()

    url = "http://127.0.0.1:8080/?id=7"
    window._record_scan_request_started(url, request_id=1)
    window._record_scan_request_completed(url, 200, request_id=1)
    window._record_scan_request_started(url, request_id=2)
    window._record_scan_request_completed(url, 500, request_id=2)

    lines = window.sqli_activity.toPlainText().splitlines()
    assert lines == [
        f"REQUEST · request #1  {url}",
        f"RESPONSE · request #1 · HTTP 200  {url}",
        f"REQUEST · request #2  {url}",
        f"RESPONSE · request #2 · HTTP 500  {url}",
    ]


def test_general_scan_request_activity_keeps_list_widget_behavior(window):
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1:8080/")
    window._sqli_assessment_parameter = None
    window._scan_activity_rows.clear()

    url = "http://127.0.0.1:8080/"
    window._record_scan_request_started(url)
    window._record_scan_request_completed(url, 200)

    assert window.scan_activity.count() == 1
    assert window.scan_activity.item(0).text() == "HTTP 200  " + url

def _insert_finding(window):
    with window.database.sessions.begin() as session:
        project = Project(name="GUI test project")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target.id,
            authorization_note="Authorized test fixture",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        finding = SecurityFinding(
            target_id=target.id,
            authorization_id=authorization.id,
            vulnerability_type="sql_injection",
            title="Possible SQL injection",
            severity="high",
            confidence=90,
            endpoint="/search",
            parameter="q",
            summary="Test finding",
            evidence_json="{}",
        )
        session.add(finding)
        session.flush()
        return finding.id


def test_main_window_has_scanner_findings_and_sqli_workspace_without_sidebar_duplicate(window):
    assert window.pages.count() == 4
    assert window.navigation.count() == 2
    assert window.navigation.item(0).text() == "Scanner"
    assert window.navigation.item(1).text() == "Findings"
    assert "SQLi" in window.tool_buttons
    assert "Database Enumeration" not in window.tool_buttons


def test_top_vulnerability_navigation_contains_oswa_modules(window):
    expected = {
        "SQLi", "XSS", "CSRF", "CORS", "Directory Traversal",
        "XXE", "SSTI", "Command Injection", "SSRF", "IDOR",
    }
    assert expected.issubset(set(window.tool_buttons))
    assert window.pages.count() == 4  # Scanner, Findings, SQLi, Coming Soon


def test_scan_activity_copy_button_copies_all_log_rows(window, qt_app):
    window.scan_activity.addItems(["WORKER 1 · CRAWLING https://example.com/", "HTTP 200 https://example.com/"])
    window.copy_scan_activity_button.click()
    assert qt_app.clipboard().text() == (
        "WORKER 1 · CRAWLING https://example.com/\n"
        "HTTP 200 https://example.com/"
    )


def test_sqli_activity_is_selectable_text_without_copy_button(window, qt_app):
    window.sqli_activity.append("TECHNIQUE · BOOLEAN · CONFIRMED")
    window.sqli_activity.append("FINAL SUMMARY · assessment complete")
    assert window.sqli_activity.isReadOnly()
    assert not hasattr(window, "copy_sqli_activity_button")
    cursor = window.sqli_activity.textCursor()
    cursor.select(cursor.SelectionType.Document)
    window.sqli_activity.setTextCursor(cursor)
    qt_app.processEvents()
    assert window.sqli_activity.textCursor().selectedText().replace("\u2029", "\n") == (
        "TECHNIQUE · BOOLEAN · CONFIRMED\nFINAL SUMMARY · assessment complete"
    )


def test_copy_activity_logs_handles_empty_activity(window, qt_app):
    window._copy_activity_logs(window.scan_activity)
    assert qt_app.clipboard().text() == ""


def test_sqli_payload_activity_stays_in_sqli_workspace(window):
    window._sqli_assessment_parameter = "id"
    window._record_scan_payload("GET", "id", "1 AND 1=1", "true", 1, 200)
    assert window.sqli_activity.document().blockCount() == 1
    assert window.scan_activity.count() == 0


def test_error_based_payload_activity_is_not_discarded(window):
    window._sqli_assessment_parameter = "category"
    window._record_scan_payload(
        "GET", "category", "Gifts'", "error_single_quote", 1, 500
    )
    window._record_scan_payload(
        "GET", "category", 'Gifts"', "error_double_quote", 2, 500
    )
    assert window.sqli_activity.document().blockCount() == 2
    assert "ERROR_SINGLE_QUOTE" in window.sqli_activity.toPlainText()
    assert "ERROR_DOUBLE_QUOTE" in window.sqli_activity.toPlainText()
    assert window.scan_activity.count() == 0


def test_medium_finding_loads_matching_discovered_parameter_into_sqli(window):
    with window.database.sessions.begin() as session:
        project = Project(name="SQLi handoff project")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target.id, authorization_note="Authorized fixture", confirmed=True
        )
        session.add(authorization)
        session.flush()
        finding = SecurityFinding(
            target_id=target.id,
            authorization_id=authorization.id,
            vulnerability_type="security_misconfiguration",
            title="Missing security header",
            severity="medium",
            confidence=80,
            endpoint="/search",
            parameter="",
            summary="Header missing",
            evidence_json="{}",
        )
        session.add(finding)
        endpoint = DiscoveredEndpoint(
            target_id=target.id,
            method="GET",
            url="https://example.com/search",
            url_kind="absolute",
            identity_url="https://example.com/search",
        )
        session.add(endpoint)
        session.flush()
        session.add(DiscoveredParameter(
            endpoint_id=endpoint.id, location="query", name="id"
        ))
        session.add(HttpObservation(
            target_id=target.id,
            authorization_id=authorization.id,
            method="GET",
            requested_url="https://example.com/search?id=6",
            status_code=200,
            duration_ms=12,
            response_bytes=64,
            body_sha256="a" * 64,
        ))
        finding_id = finding.id
        target_id = target.id

    window._load_sqli_request({
        "id": finding_id,
        "url": "https://example.com/search",
        "parameter": "",
        "type": "security_misconfiguration",
        "status": "new",
        "target_id": target_id,
        "method": "GET",
    })

    assert window.sqli_parameter.text() == "id"
    assert window.sqli_url.text() == "https://example.com/search?id=6"
    assert not window.sqli_get_databases_button.isEnabled()
    assert window._sqli_context["parameter"] == "id"


def test_sqli_database_explorer_requires_confirmed_finding_and_verified_union_channel(window):
    candidate = {
        "id": "finding-1",
        "url": "https://example.com/item.php?id=7",
        "parameter": "id",
        "type": "sql_injection",
        "status": "awaiting_verification",
        "method": "GET",
        "target_id": "target-1",
        "dbms": "mysql",
    }
    window._load_sqli_request(candidate)
    assert window.sqli_url.text() == "https://example.com/item.php?id=7"
    assert window.sqli_parameter.text() == "id"
    assert not window.sqli_get_databases_button.isEnabled()

    # Confirmation of SQL injection alone does not prove a metadata channel.
    candidate["status"] = "confirmed"
    window._load_sqli_request(candidate)
    assert not window.sqli_get_databases_button.isEnabled()

    # A completed assessment must be bound to this exact finding before
    # either metadata channel can enable Get Databases.
    candidate["union_columns"] = "7"
    window._load_sqli_request(candidate)
    assert not window.sqli_get_databases_button.isEnabled()
    candidate["assessment_verified"] = "true"
    window._load_sqli_request(candidate)
    assert not window.sqli_get_databases_button.isEnabled()
    window._sqli_assessment_verified_findings.add("finding-1")
    window._load_sqli_request(candidate)
    assert window.sqli_get_databases_button.isEnabled()


def test_sqli_explorer_enables_boolean_metadata_but_not_dump(window):
    window._sqli_context = {
        "id": "finding-boolean",
        "type": "sql_injection",
        "status": "confirmed",
        "parameter": "bookisbn",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "dbms": "mysql",
        "boolean_true_suffix": "' AND '1'='1",
        "boolean_false_suffix": "' AND '1'='2",
        "url": "http://127.0.0.1/store/book.php?bookisbn=1",
    }
    window._sqli_assessment_verified_findings.add("finding-boolean")
    window.sqli_url.setText("http://127.0.0.1/store/book.php?bookisbn=1")
    window.sqli_parameter.setText("bookisbn")
    database = QTreeWidgetItem(["store", "DATABASE / SCHEMA"])
    database.setData(0, Qt.ItemDataRole.UserRole, "database")
    database.setData(0, Qt.ItemDataRole.UserRole + 1, "store")
    window.sqli_metadata_tree.addTopLevelItem(database)
    window.sqli_metadata_tree.setCurrentItem(database)
    window._update_sqli_explorer_controls()

    assert window.sqli_get_databases_button.isEnabled()
    assert not window.sqli_get_schemas_button.isEnabled()
    assert window.sqli_get_tables_button.isEnabled()
    assert not window.sqli_dump_button.isEnabled()


def test_postgresql_boolean_channel_enables_current_database_only(window):
    window._sqli_context = {
        "id": "finding-postgresql-boolean",
        "type": "sql_injection",
        "status": "confirmed",
        "parameter": "id",
        "url": "http://127.0.0.1/item.php?id=1",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "dbms": "postgresql",
        "boolean_true_suffix": "' AND '1'='1",
        "boolean_false_suffix": "' AND '1'='2",
    }
    window._sqli_assessment_verified_findings.add("finding-postgresql-boolean")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("id")
    database = QTreeWidgetItem(["store", "DATABASE / SCHEMA"])
    database.setData(0, Qt.ItemDataRole.UserRole, "database")
    database.setData(0, Qt.ItemDataRole.UserRole + 1, "store")
    window.sqli_metadata_tree.addTopLevelItem(database)
    window.sqli_metadata_tree.setCurrentItem(database)

    window._update_sqli_explorer_controls()

    assert window.sqli_get_databases_button.isEnabled()
    assert window.sqli_get_schemas_button.isEnabled()
    assert not window.sqli_get_tables_button.isEnabled()
    assert not window.sqli_get_columns_button.isEnabled()
    assert not window.sqli_dump_button.isEnabled()

    window._sqli_explorer_operation = "schemas"
    window._display_sqli_metadata({
        "database_name": "store", "schemas": ["public", "audit"],
        "tables": [], "columns": [], "evidence": [],
    })
    schema = database.child(0)
    assert schema.data(0, Qt.ItemDataRole.UserRole) == "schema"
    window.sqli_metadata_tree.setCurrentItem(schema)
    assert window.sqli_get_tables_button.isEnabled()
    assert not window.sqli_get_columns_button.isEnabled()

    window._sqli_explorer_operation = "tables"
    window._display_sqli_metadata({
        "database_name": "store", "schemas": [], "tables": ["articles"],
        "columns": [], "evidence": [],
    })
    table = schema.child(0)
    assert table.data(0, Qt.ItemDataRole.UserRole) == "table"
    window.sqli_metadata_tree.setCurrentItem(table)
    assert window.sqli_get_columns_button.isEnabled()
    assert not window.sqli_dump_button.isEnabled()


def test_boolean_metadata_column_results_enable_bounded_dump_data(window):
    window._sqli_context = {
        "id": "finding-boolean-columns", "type": "sql_injection", "status": "confirmed",
        "parameter": "id", "url": "http://127.0.0.1/item.php?id=1",
        "assessment_verified": "true", "assessment_session_verified": "true",
        "dbms": "mysql", "boolean_true_suffix": "' AND '1'='1",
        "boolean_false_suffix": "' AND '1'='2",
    }
    window._sqli_assessment_verified_findings.add("finding-boolean-columns")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("id")
    database = QTreeWidgetItem(["store", "DATABASE / SCHEMA"])
    database.setData(0, Qt.ItemDataRole.UserRole, "database")
    database.setData(0, Qt.ItemDataRole.UserRole + 1, "store")
    window.sqli_metadata_tree.addTopLevelItem(database)
    table = QTreeWidgetItem(["users", "TABLE"])
    table.setData(0, Qt.ItemDataRole.UserRole, "table")
    table.setData(0, Qt.ItemDataRole.UserRole + 1, "users")
    database.addChild(table)
    window.sqli_metadata_tree.setCurrentItem(table)
    window._sqli_explorer_operation = "columns"
    window._display_sqli_metadata({
        "database_name": "store", "schemas": [], "tables": [],
        "columns": [{"name": "username", "type": "varchar(64)"}], "evidence": [],
    })
    assert window.sqli_get_columns_button.isEnabled()
    assert window.sqli_dump_button.isEnabled()


def test_persisted_database_name_never_enables_get_databases_without_channel(window):
    window._sqli_context = {
        "id": "finding-historical-db", "type": "sql_injection", "status": "confirmed",
        "parameter": "id", "url": "http://127.0.0.1/item.php?id=1",
        "assessment_verified": "true", "assessment_session_verified": "true",
        "database_name": "store",
    }
    window._sqli_assessment_verified_findings.add("finding-historical-db")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("id")
    window._update_sqli_explorer_controls()
    assert not window.sqli_get_databases_button.isEnabled()


def test_explorer_gate_requires_exact_request_and_session_proof(window):
    window._sqli_context = {
        "id": "finding-exact", "type": "sql_injection", "status": "confirmed",
        "parameter": "id", "url": "http://127.0.0.1/item.php?id=1",
        "assessment_verified": "true", "assessment_session_verified": "true",
        "union_columns": "3", "dbms": "mysql",
    }
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("id")
    window._update_sqli_explorer_controls()
    assert not window.sqli_get_databases_button.isEnabled()
    window._sqli_assessment_verified_findings.add("finding-exact")
    window._update_sqli_explorer_controls()
    assert window.sqli_get_databases_button.isEnabled()
    # UI edits revoke the button immediately, without waiting for another action.
    window.sqli_url.setText("http://127.0.0.1/other.php?id=1")
    assert not window.sqli_get_databases_button.isEnabled()
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("other")
    assert not window.sqli_get_databases_button.isEnabled()


def test_new_scan_invalidation_revokes_all_session_assessments(window):
    window._sqli_context = {
        "id": "finding-revoked", "type": "sql_injection", "status": "confirmed",
        "parameter": "id", "url": "http://127.0.0.1/item.php?id=1",
        "assessment_verified": "true", "assessment_session_verified": "true",
        "union_columns": "3", "dbms": "mysql",
    }
    window._sqli_assessment_verified_findings.add("finding-revoked")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=1")
    window.sqli_parameter.setText("id")
    window._update_sqli_explorer_controls()
    assert window.sqli_get_databases_button.isEnabled()
    window._invalidate_sqli_assessment_session(clear_all=True)
    assert not window._sqli_assessment_verified_findings
    assert window._sqli_context["assessment_session_verified"] == "false"
    assert not window.sqli_get_databases_button.isEnabled()


@pytest.mark.parametrize("value", [None, "", "0", "21", True, 7.0, "not-a-number"])
def test_sqli_explorer_rejects_invalid_union_channel_evidence(window, value):
    assert window._verified_union_column_count({"union_columns": value}) is None


def test_sqli_explorer_accepts_bounded_verified_union_column_count(window):
    assert window._verified_union_column_count({"union_columns": "20"}) == 20
    assert window._verified_union_column_count({"union_columns": 7}) == 7


def test_supported_dbms_key_normalization_preserves_postgresql():
    from swarm.gui.main_window import _normalize_sqli_dbms_key

    assert _normalize_sqli_dbms_key("PostgreSQL") == "postgresql"
    assert _normalize_sqli_dbms_key("MYSQL") == "mysql"
    assert _normalize_sqli_dbms_key("postgres") == ""
    assert _normalize_sqli_dbms_key(None) == ""


def test_selected_finding_context_reads_union_shape_from_persisted_evidence(window):
    finding_id = _insert_finding(window)
    evidence = {
        "method": "GET",
        "detection": "active_time_delay",
        "technique": "time_based_blind",
        "sqli_assessment": {
            "verified": True,
            "method": "GET",
            "endpoint_identity": "/search",
            "parameter": "q",
            "database_name": "",
            "union_columns": 20,
            "dbms": "PostgreSQL",
            "boolean_true_suffix": "' AND '1'='1",
            "boolean_false_suffix": "' AND '1'='2",
        },
    }
    with window.database.sessions.begin() as session:
        finding = session.get(SecurityFinding, finding_id)
        finding.evidence_json = json.dumps(evidence)
        finding.status = "confirmed"
    window._refresh_findings()

    context = window._selected_finding_context(0)
    assert context is not None
    assert context["union_columns"] == "20"
    assert context["dbms"] == "postgresql"
    assert context["boolean_true_suffix"] == "' AND '1'='1"
    assert context["boolean_false_suffix"] == "' AND '1'='2"


def test_sqli_workbench_has_editable_get_post_request_context(window):
    window._load_sqli_request({
        "url": "https://example.com/search?id=1",
        "parameter": "id",
        "type": "discovered_parameter",
        "method": "POST",
        "target_id": "target-1",
    })
    assert window.pages.currentIndex() == 2
    assert window.sqli_method.currentText() == "POST"
    assert window.sqli_url.text() == "https://example.com/search"
    assert window.sqli_parameter.text() == "id"
    assert not window.sqli_post_fields.isHidden()
    window.sqli_method.setCurrentText("GET")
    assert window.sqli_post_fields.isHidden()


def test_scanner_has_general_authorized_target_and_expected_button(window):
    assert window.target_input.text() == ""
    assert window.target_input.isEnabled()
    assert window.start_button.text() == "SWARM IT"
    assert window.scan_activity.count() == 0
    assert window.scan_progress.parentWidget().objectName() == "scanFooter"
    assert window.cookie_input.echoMode() == window.cookie_input.EchoMode.Normal


def test_scanner_activity_lists_started_urls_and_updates_http_status(window):
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1/app")
    url = "http://127.0.0.1/app/search/"
    window._record_scan_request_started(url)
    assert window.scan_activity.count() == 1
    assert window.scan_activity.item(0).text() == f"WORKER 1 · CRAWLING  {url}"

    window._record_scan_request_completed(url, 200)
    assert window.scan_activity.count() == 1
    assert window.scan_activity.item(0).text() == f"HTTP 200  {url}"


def test_scanner_activity_rejects_out_of_scope_urls(window):
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1/app")
    with pytest.raises(ValueError):
        window._record_scan_request_started("http://127.0.0.1/admin")


def test_navigation_switches_pages_and_updates_header(window):
    window.navigation.setCurrentRow(1)
    assert window.pages.currentIndex() == 1
    assert window.page_title.text() == "Findings"

    window.navigation.setCurrentRow(0)
    assert window.pages.currentIndex() == 0
    assert window.page_title.text() == "Scanner"


def test_findings_table_is_read_only_and_has_status_column(window):
    assert window.findings_table.columnCount() == 7
    assert window.findings_table.rowCount() == 0
    assert not window.findings_table.editTriggers()


def test_finding_url_includes_parameter_without_inventing_value():
    result = MainWindow._finding_url(
        "https://example.com/",
        "/search",
        "q",
    )
    assert result == "https://example.com/search?q="


def test_finding_url_preserves_query_values_for_exact_manual_reproduction():
    result = MainWindow._finding_url(
        "https://example.com/",
        "https://example.com/search?id=1%27%20OR%201%3D1",
        "",
    )
    assert result == "https://example.com/search?id=1%27%20OR%201%3D1"


def test_findings_table_displays_complete_url_without_context_menu(window):
    _insert_finding(window)
    window._refresh_findings()

    assert window.findings_table.horizontalHeaderItem(2).text() == "Endpoint"
    assert window.findings_table.item(0, 2).text() == "https://example.com/search?q="


def test_findings_navigation_shows_new_finding_count(window):
    _insert_finding(window)
    window._refresh_findings()
    assert window.findings_navigation_item.text() == "Findings (1)"


def test_mark_false_positive_persists_status(window):
    finding_id = _insert_finding(window)
    window._mark_false_positive(finding_id)

    with window.database.sessions() as session:
        finding = session.get(SecurityFinding, finding_id)
        assert finding.status == "false_positive"
    assert window.findings_navigation_item.text() == "Findings"


def test_specialized_workspace_receives_selected_finding_context(qt_app):
    finding = {
        "url": "https://example.com/search?q=",
        "parameter": "q",
        "type": "sql_injection",
    }
    dialog = AssessmentWorkspaceDialog("SQL Injection", finding)
    try:
        assert dialog.url_input.text() == finding["url"]
        assert dialog.parameter_input.text() == "q"
        assert dialog.type_input.text() == "sql_injection"
    finally:
        dialog.close()


def test_scanner_starts_isolated_worker_for_local_path_prefix(window, monkeypatch):
    class FakeQueue:
        def close(self):
            pass

    class FakeProcess:
        def __init__(self, *args, **kwargs):
            self.started = False
        def start(self):
            self.started = True
        def is_alive(self):
            return False
        def join(self, timeout=None):
            pass

    class FakePipe:
        def __init__(self):
            self.sent = []
            self.closed = False
        def send(self, value):
            self.sent.append(value)
        def close(self):
            self.closed = True

    class FakeContext:
        def Queue(self, maxsize):
            return FakeQueue()
        def Pipe(self, duplex=False):
            assert duplex is False
            receiver, sender = FakePipe(), FakePipe()
            pipes.append((receiver, sender))
            return receiver, sender
        def Process(self, *args, **kwargs):
            process = FakeProcess(*args, **kwargs)
            created.append(process)
            return process

    created = []
    pipes = []
    monkeypatch.setattr(multiprocessing, "get_context", lambda method: FakeContext())
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    window.target_input.setText("http://127.0.0.1/app")
    window.cookie_input.setText("PHPSESSID=abcdefgh12345678; security=low")
    window._start_scan()
    assert created and created[0].started
    assert pipes[0][1].sent == ["PHPSESSID=abcdefgh12345678; security=low"]
    assert pipes[0][1].closed
    assert window.cookie_input.text() == ""
    assert window.start_button.isEnabled()
    assert window.start_button.text() == "CANCEL"
    assert window.scan_progress.maximum() == 250
    assert "Starting isolated scanner worker" in window.scan_status.text()
    window._cleanup_scan_worker()


def test_clear_findings_deletes_all_findings_but_preserves_targets(window, monkeypatch):
    _insert_finding(window)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
    )

    window._clear_findings()

    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 0
        assert session.query(Project).count() == 1
        assert session.query(Target).count() == 1
    assert window.findings_table.rowCount() == 0


def test_clear_findings_no_keeps_existing_records(window, monkeypatch):
    _insert_finding(window)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *args, **kwargs: QMessageBox.StandardButton.No,
    )

    window._clear_findings()

    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 1


def test_clear_findings_preserves_http_history_and_schema_but_clears_discovery(window, monkeypatch):
    finding_id = _insert_finding(window)
    with window.database.sessions.begin() as session:
        finding = session.get(SecurityFinding, finding_id)
        target = session.get(Target, finding.target_id)
        session.add(HttpObservation(
            target_id=target.id,
            authorization_id=finding.authorization_id,
            method="GET",
            requested_url="https://example.com/search",
            status_code=200,
            duration_ms=10,
            response_bytes=32,
            body_sha256="a" * 64,
        ))
        endpoint = DiscoveredEndpoint(
            target_id=target.id,
            method="GET",
            url="https://example.com/search",
            url_kind="absolute",
            identity_url="https://example.com/search",
        )
        session.add(endpoint)
        session.flush()
        session.add(DiscoveryEndpointSource(endpoint_id=endpoint.id, source="har"))

    with window.database.engine.connect() as connection:
        revision_before = connection.exec_driver_sql(
            "SELECT version_num FROM alembic_version"
        ).scalar_one()
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
    )

    window._clear_findings()

    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 0
        assert session.query(HttpObservation).count() == 1
        assert session.query(DiscoveredEndpoint).count() == 0
        assert session.query(DiscoveryEndpointSource).count() == 0
        assert session.query(Project).count() == 1
        assert session.query(Target).count() == 1
        assert session.query(AuthorizationGrant).count() == 1
    with window.database.engine.connect() as connection:
        revision_after = connection.exec_driver_sql(
            "SELECT version_num FROM alembic_version"
        ).scalar_one()
    assert revision_after == revision_before

def test_cancel_scan_no_keeps_worker_running(window, monkeypatch):
    class RunningProcess:
        def is_alive(self):
            return True

        def terminate(self):
            raise AssertionError("No must not terminate the worker")

    process = RunningProcess()
    window._scan_process = process
    window.start_button.setText("CANCEL")
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *args, **kwargs: QMessageBox.StandardButton.No,
    )

    window._cancel_scan_with_confirmation()

    assert window._scan_process is process
    assert window.start_button.text() == "CANCEL"

    # The fake process intentionally remains alive during the assertion above.
    # Clear the test double before fixture teardown so closeEvent does not open
    # a real modal "scan running" dialog and block the pytest process.
    window._scan_process = None


def test_cancel_scan_yes_stops_worker_and_removes_empty_scan_records(window, monkeypatch):
    class RunningProcess:
        def __init__(self):
            self.alive = True
            self.terminated = False

        def is_alive(self):
            return self.alive

        def terminate(self):
            self.terminated = True
            self.alive = False

        def join(self, timeout=None):
            pass

    with window.database.sessions.begin() as session:
        project = Project(name="Cancelled scan")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url="http://127.0.0.1/app")
        session.add(target)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target.id,
            authorization_note="Authorized cancellation test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target.id
        window._scan_authorization_id = authorization.id

    process = RunningProcess()
    window._scan_process = process
    window.start_button.setText("CANCEL")
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
    )

    window._cancel_scan_with_confirmation()

    assert process.terminated
    assert window._scan_process is None
    assert window.start_button.text() == "SWARM IT"
    assert window.scan_progress.format() == "Cancelled"
    with window.database.sessions() as session:
        assert session.query(Project).count() == 0
        assert session.query(Target).count() == 0
        assert session.query(AuthorizationGrant).count() == 0


def test_scanner_rejects_invalid_target_without_network_request(window, monkeypatch):
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    window.target_input.setText("file:///etc/passwd")
    window._start_scan()
    assert window.scan_status.text() == "Ready. No scan is currently running."
    assert window.scan_progress.value() == 0



def test_scanner_result_is_validated_and_persisted(window):
    from swarm.storage.models import HttpObservation

    with window.database.sessions.begin() as session:
        project = Project(name="Scanner persistence test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized scanner test target",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    digest = "a" * 64
    payload = {
        "type": "completed",
        "target_url": "https://example.com/",
        "skipped_out_of_scope": 1,
        "observations": [{
            "url": "https://example.com/",
            "status_code": 200,
            "duration_ms": 25,
            "response_bytes": 128,
            "body_sha256": digest,
        }],
        "findings": [{
            "vulnerability_type": "security_misconfiguration",
            "title": "Missing Content-Security-Policy header",
            "severity": "medium",
            "confidence": 95,
            "endpoint": "https://example.com/",
            "parameter": "",
            "summary": "The response did not include content-security-policy.",
        }],
        # Multiple parameters share an endpoint and discovery source. This used
        # to queue duplicate child rows because the session has autoflush=False.
        "get_parameters": [
            {"endpoint": "https://example.com/search", "parameter": "q", "source": "visited_url"},
            {"endpoint": "https://example.com/search", "parameter": "page", "source": "visited_url"},
            {"endpoint": "https://example.com/search", "parameter": "sort", "source": "link"},
            # Synthetic parameter-wordlist candidates have no link/form/JS
            # provenance row, but their discovered parameter must be persisted.
            {"endpoint": "https://example.com/", "parameter": "id", "source": "parameter_wordlist"},
        ],
    }
    window._persist_scanner_result(payload)

    with window.database.sessions() as session:
        observations = session.query(HttpObservation).all()
        findings = session.query(SecurityFinding).all()
        assert len(observations) == 1
        assert observations[0].requested_url == "https://example.com/"
        assert len(findings) == 1
        assert findings[0].endpoint == "https://example.com/"
        assert findings[0].status == "new"
        from swarm.storage.models import DiscoveredEndpoint, DiscoveredParameter, DiscoveryEndpointSource
        endpoint = session.query(DiscoveredEndpoint).filter_by(
            target_id=target_id, url="https://example.com/search"
        ).one()
        parameters = session.query(DiscoveredParameter).filter_by(endpoint_id=endpoint.id).all()
        sources = session.query(DiscoveryEndpointSource).filter_by(endpoint_id=endpoint.id).all()
        assert {item.name for item in parameters} == {"q", "page", "sort"}
        assert {item.source for item in sources} == {"link"}
        guessed_endpoint = session.query(DiscoveredEndpoint).filter_by(
            target_id=target_id, url="https://example.com/"
        ).one()
        guessed_parameter = session.query(DiscoveredParameter).filter_by(
            endpoint_id=guessed_endpoint.id, location="query", name="id"
        ).one()
        assert guessed_parameter.name == "id"
        assert session.query(DiscoveryEndpointSource).filter_by(
            endpoint_id=guessed_endpoint.id
        ).count() == 0
    assert window.findings_table.rowCount() == 1
    candidate_rows = [
        window.findings_table.item(row, 1).text()
        for row in range(window.findings_table.rowCount())
    ]
    assert "Discovered GET parameter" not in candidate_rows
    assert window.scan_progress.value() == 100
    assert "1 findings recorded" in window.scan_status.text()


def test_scanner_result_rejects_out_of_scope_worker_url(window):
    window._scan_target = ScannerTarget.from_url("https://example.com/app")
    with pytest.raises(ValueError):
        window._validate_scanner_url(window._scan_target, "https://evil.example/app")



def test_findings_are_paginated_and_render_only_one_page(window):
    for index in range(95):
        with window.database.sessions.begin() as session:
            project = Project(name=f"Project {index}")
            session.add(project)
            session.flush()
            target = Target(project_id=project.id, base_url="https://example.com/")
            session.add(target)
            session.flush()
            authorization = AuthorizationGrant(
                target_id=target.id, authorization_note="Authorized test fixture",
                confirmed=True,
            )
            session.add(authorization)
            session.flush()
            session.add(SecurityFinding(
                target_id=target.id, authorization_id=authorization.id,
                vulnerability_type="security_misconfiguration",
                title=f"Finding {index}", severity="low", confidence=90,
                endpoint=f"/page/{index}", parameter="", summary="Test",
                evidence_json="{}",
            ))
    window._refresh_findings()
    assert window._findings_total == 95
    assert window.findings_table.rowCount() == 40
    assert "Page 1 of 3" in window.findings_page_label.text()
    window._next_findings_page()
    assert window.findings_table.rowCount() == 40
    assert "Page 2 of 3" in window.findings_page_label.text()
    window._next_findings_page()
    assert window.findings_table.rowCount() == 15
    assert "Page 3 of 3" in window.findings_page_label.text()
    window._previous_findings_page()
    assert window.findings_table.rowCount() == 40



def test_scanner_activity_displays_discovered_non_get_endpoint(window):
    window._scan_target = ScannerTarget.from_url("https://example.com/")
    window._record_scan_candidate("POST", "https://example.com/api/submit", ["email", "csrf"])
    assert window.scan_activity.count() == 1
    assert window.scan_activity.item(0).text() == (
        "DISCOVERED POST  https://example.com/api/submit · params: email, csrf"
    )



@pytest.mark.parametrize(
    ("vendor", "signature"),
    [
        ("mysql", "mysql_syntax"),
        ("firebird", "firebird_error"),
        ("h2", "h2_error"),
        ("snowflake", "snowflake_error"),
        ("exasol", "exasol_error"),
    ],
)
def test_sql_signal_is_persisted_as_awaiting_verification(window, vendor, signature):
    with window.database.sessions.begin() as session:
        project = Project(name="SQL signal persistence test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized SQL signal test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    digest = "b" * 64
    evidence = (
        '{"method":"GET","detection":"passive_database_error_signal",'
        f'"vendor":"{vendor}","signature":"{signature}",'
        f'"response_body_sha256":"{digest}"' + "}"
    )
    payload = {
        "type": "completed",
        "target_url": "https://example.com/",
        "skipped_out_of_scope": 0,
        "observations": [{
            "url": "https://example.com/",
            "status_code": 200,
            "duration_ms": 10,
            "response_bytes": 64,
            "body_sha256": digest,
        }],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": f"Database error signal ({vendor})",
            "severity": "low",
            "confidence": 55,
            "endpoint": "https://example.com/search",
            "parameter": "q",
            "summary": "Unconfirmed passive database error signal.",
            "evidence_json": evidence,
        }],
    }
    window._persist_scanner_result(payload)
    # A repeated scan must deduplicate/update the existing candidate without
    # confusing the HTTP response status (200) with the finding lifecycle status.
    window._persist_scanner_result(payload)

    with window.database.sessions() as session:
        finding = session.query(SecurityFinding).one()
        assert finding.vulnerability_type == "sql_injection"
        assert finding.status == "awaiting_verification"
        assert finding.parameter == "q"
        assert finding.evidence_json == evidence


def test_sql_signal_rejects_untrusted_evidence_from_worker(window):
    with window.database.sessions.begin() as session:
        project = Project(name="Invalid SQL signal test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized invalid SQL signal test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    payload = {
        "type": "completed",
        "target_url": "https://example.com/",
        "observations": [],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": "Fake SQL finding",
            "severity": "critical",
            "confidence": 99,
            "endpoint": "https://example.com/search",
            "parameter": "q",
            "summary": "Invalid evidence must be rejected.",
            "evidence_json": '{"detection":"confirmed_exploit"}',
        }],
    }
    window._persist_scanner_result(payload)
    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 0
    assert "Scan failed" in window.scan_progress.format()


def test_post_parameter_candidates_are_persisted_but_hidden_from_findings(window):
    from swarm.storage.models import DiscoveredEndpoint, DiscoveredParameter, DiscoveryEndpointSource

    with window.database.sessions.begin() as session:
        project = Project(name="POST inventory persistence test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized POST inventory test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    window._persist_scanner_result({
        "type": "completed",
        "target_url": "https://example.com/",
        "observations": [],
        "findings": [],
        "post_parameters": [
            {"endpoint": "https://example.com/login", "parameter": "username",
             "source": "form", "location": "body", "input_type": "text"},
            {"endpoint": "https://example.com/login", "parameter": "password",
             "source": "form", "location": "body", "input_type": "password"},
            {"endpoint": "https://example.com/login", "parameter": "csrf_token",
             "source": "form", "location": "body", "input_type": "hidden"},
        ],
    })

    with window.database.sessions() as session:
        endpoint = session.query(DiscoveredEndpoint).filter_by(
            target_id=target_id, method="POST", url="https://example.com/login"
        ).one()
        parameters = session.query(DiscoveredParameter).filter_by(endpoint_id=endpoint.id).all()
        sources = session.query(DiscoveryEndpointSource).filter_by(endpoint_id=endpoint.id).all()
        assert {item.name for item in parameters} == {"username", "password", "csrf_token"}
        assert {item.location for item in parameters} == {"body"}
        assert {item.source for item in sources} == {"form"}

    assert window.findings_table.rowCount() == 0


def test_active_boolean_sql_evidence_is_persisted_as_awaiting_verification(window):
    with window.database.sessions.begin() as session:
        project = Project(name="Active SQLi persistence test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized active SQLi persistence test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    digest = "c" * 64
    evidence = json.dumps({
        "method": "GET",
        "detection": "active_boolean_differential",
        "technique": "numeric_boolean_pair",
        "baseline_status": 200,
        "true_statuses": [200, 200],
        "false_statuses": [200, 200],
        "baseline_normalized_sha256": digest,
        "true_normalized_sha256": [digest, digest],
        "false_normalized_sha256": ["d" * 64, "d" * 64],
        "repeatable": True,
        "unmodified_parameter_values_stored": False,
    }, separators=(",", ":"))
    window._persist_scanner_result({
        "type": "completed",
        "target_url": "https://example.com/",
        "observations": [],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": "Boolean-based SQL injection (GET)",
            "severity": "high",
            "confidence": 90,
            "endpoint": "https://example.com/item",
            "parameter": "id",
            "summary": "Repeatable boolean differential.",
            "evidence_json": evidence,
        }],
    })

    with window.database.sessions() as session:
        finding = session.query(SecurityFinding).one()
        assert finding.status == "awaiting_verification"
        assert finding.vulnerability_type == "sql_injection"
        assert finding.evidence_json == evidence


def test_active_boolean_sql_evidence_rejects_nonrepeatable_worker_payload(window):
    with window.database.sessions.begin() as session:
        project = Project(name="Invalid active SQLi evidence test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="https://example.com/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized evidence validation test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("https://example.com/")
    digest = "e" * 64
    evidence = json.dumps({
        "method": "GET",
        "detection": "active_boolean_differential",
        "technique": "numeric_boolean_pair",
        "baseline_status": 200,
        "true_statuses": [200, 200],
        "false_statuses": [200, 200],
        "baseline_normalized_sha256": digest,
        "true_normalized_sha256": [digest, digest],
        "false_normalized_sha256": ["f" * 64, "f" * 64],
        "repeatable": False,
        "unmodified_parameter_values_stored": False,
    })
    window._persist_scanner_result({
        "type": "completed",
        "target_url": "https://example.com/",
        "observations": [],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": "Forged SQLi",
            "severity": "critical",
            "confidence": 100,
            "endpoint": "https://example.com/item",
            "parameter": "id",
            "summary": "Must not persist.",
            "evidence_json": evidence,
        }],
    })
    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 0



def test_sqli_workbench_exposes_click_driven_database_explorer(window):
    assert window.sqli_get_databases_button.text() == "Get Databases"
    assert window.sqli_get_tables_button.text() == "Get Tables"
    assert window.sqli_get_columns_button.text() == "Get Columns"
    assert window.sqli_dump_button.text() == "Dump Data"
    assert window.sqli_metadata_tree.headerItem().text(0) == "Database / Schema / Table / Column"
    assert window.sqli_metadata_tree.minimumHeight() >= 160
    assert window.findChild(QFrame, "sqliActionsPanel") is not None
    assert window.findChild(QSplitter, "sqliVerticalWorkspaceSplitter") is not None
    assert window.findChild(QSplitter, "sqliVerticalWorkspaceSplitter").handleWidth() == 7
    assert window.findChild(QSplitter, "sqliVerticalWorkspaceSplitter").count() == 3
    assert not window.sqli_get_databases_button.isEnabled()


def test_sqli_database_explorer_builds_database_table_and_column_tree(window):
    window._sqli_context = {
        "id": "finding-1", "type": "sql_injection",
        "status": "confirmed", "parameter": "id",
        # This fixture represents a finding with a repeatably verified UNION
        # result shape; confirmation alone must not enable metadata actions.
        "union_columns": "3",
        "dbms": "mysql",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "url": "http://127.0.0.1/item.php?id=7",
    }
    window._sqli_assessment_verified_findings.add("finding-1")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=7")
    window.sqli_parameter.setText("id")
    window._sqli_explorer_operation = "databases"
    window._display_sqli_metadata({
        "database_name": "",
        "schemas": ["information_schema", "mutillidae"],
        "tables": [], "columns": [], "evidence": [],
    })
    assert window.sqli_metadata_tree.topLevelItemCount() == 2
    database = window.sqli_metadata_tree.topLevelItem(1)
    assert database.text(0) == "mutillidae"
    window.sqli_metadata_tree.setCurrentItem(database)
    assert window.sqli_get_tables_button.isEnabled()
    window._sqli_explorer_operation = "tables"
    window._display_sqli_metadata({
        "database_name": "mutillidae", "schemas": [],
        "tables": ["accounts", "users"], "columns": [], "evidence": [],
    })
    assert database.childCount() == 2
    table = database.child(0)
    assert table.text(0) == "accounts"
    window.sqli_metadata_tree.setCurrentItem(table)
    assert window.sqli_get_columns_button.isEnabled()
    window._sqli_explorer_operation = "columns"
    window._display_sqli_metadata({
        "database_name": "mutillidae", "schemas": [], "tables": [],
        "columns": [{"name": "id", "type": "int"}, {"name": "username", "type": "varchar(64)"}],
        "evidence": [],
    })
    assert table.childCount() == 2
    assert table.child(0).text(0) == "id"
    assert table.child(0).checkState(0) == Qt.CheckState.Checked
    assert window.sqli_dump_button.isEnabled()
    assert window.sqli_metadata_table.rowCount() == 2


def test_sqli_column_selection_updates_dump_preview_and_selected_columns(window):
    window._sqli_context = {
        "id": "finding-selection",
        "type": "sql_injection",
        "status": "confirmed",
        "parameter": "id",
        "union_columns": "3",
        "dbms": "mysql",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "url": "http://127.0.0.1/item.php?id=7",
    }
    window._sqli_assessment_verified_findings.add("finding-selection")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=7")
    window.sqli_parameter.setText("id")
    window._sqli_explorer_operation = "columns"
    database = QTreeWidgetItem(["mutillidae", "DATABASE / SCHEMA"])
    database.setData(0, Qt.ItemDataRole.UserRole, "database")
    database.setData(0, Qt.ItemDataRole.UserRole + 1, "mutillidae")
    window.sqli_metadata_tree.addTopLevelItem(database)
    table = QTreeWidgetItem(["accounts", "TABLE"])
    table.setData(0, Qt.ItemDataRole.UserRole, "table")
    table.setData(0, Qt.ItemDataRole.UserRole + 1, "accounts")
    database.addChild(table)
    window.sqli_metadata_tree.setCurrentItem(table)

    window._display_sqli_metadata({
        "database_name": "mutillidae",
        "schemas": [],
        "tables": [],
        "columns": [
            {"name": "id", "type": "int"},
            {"name": "username", "type": "varchar(64)"},
            {"name": "password", "type": "varchar(255)"},
        ],
        "evidence": [],
    })
    assert window.sqli_metadata_table.rowCount() == 3

    table.child(0).setCheckState(0, Qt.CheckState.Unchecked)

    assert window._selected_sqli_columns(table) == ("username", "password")
    assert window.sqli_metadata_table.rowCount() == 2
    assert window.sqli_metadata_table.item(0, 0).text() == "username"
    assert window.sqli_metadata_table.item(1, 0).text() == "password"
    assert window.sqli_metadata_table.rowCount() == 2
    assert window.sqli_dump_button.isEnabled()
    assert "2 of 3 columns selected" in window.sqli_result.text()


def test_sqli_dump_button_allows_all_enumerated_columns(window):
    window._sqli_context = {
        "id": "finding-selection",
        "type": "sql_injection",
        "status": "confirmed",
        "parameter": "id",
        "union_columns": "3",
        "dbms": "mysql",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "url": "http://127.0.0.1/item.php?id=7",
    }
    window._sqli_assessment_verified_findings.add("finding-selection")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=7")
    window.sqli_parameter.setText("id")
    window._sqli_explorer_operation = "columns"
    database = QTreeWidgetItem(["mutillidae", "DATABASE / SCHEMA"])
    database.setData(0, Qt.ItemDataRole.UserRole, "database")
    database.setData(0, Qt.ItemDataRole.UserRole + 1, "mutillidae")
    window.sqli_metadata_tree.addTopLevelItem(database)
    table = QTreeWidgetItem(["accounts", "TABLE"])
    table.setData(0, Qt.ItemDataRole.UserRole, "table")
    table.setData(0, Qt.ItemDataRole.UserRole + 1, "accounts")
    database.addChild(table)
    window.sqli_metadata_tree.setCurrentItem(table)
    window._display_sqli_metadata({
        "database_name": "mutillidae",
        "schemas": [],
        "tables": [],
        "columns": [{"name": f"column_{index}", "type": "varchar(32)"} for index in range(6)],
        "evidence": [],
    })

    assert window._selected_sqli_columns(table) == tuple(f"column_{index}" for index in range(6))
    assert window.sqli_dump_button.isEnabled()


def test_sqli_page_uses_compact_two_column_layout_and_educational_warning(window):
    assert window.sqli_assess_button.text() == "Check SQLi"
    assert window.sqli_dump_button.text() == "Dump Data"
    assert window.sqli_url.maximumHeight() <= 30
    assert window.sqli_parameter.maximumHeight() <= 30
    assert window.sqli_cookie.maximumHeight() <= 30
    assert window.findChild(QSplitter, "sqliWorkspaceSplitter") is not None
    assert window.findChild(QSplitter, "sqliVerticalWorkspaceSplitter") is not None
    assert window.findChild(QLabel, "warningPanel") is not None
    assert not hasattr(window, "sqli_selected_columns_label")
    assert window.sqli_history is not None


def test_sqli_busy_button_uses_cancel_label_and_red_style(window):
    window._start_sqli_button_loading(window.sqli_assess_button, "Check SQLi", cancellable=True)
    assert window.sqli_assess_button.text() == "Cancel"
    assert "background-color: #b42318" in window.sqli_assess_button.styleSheet()
    assert not window.sqli_busy_indicator.isHidden()
    window._stop_sqli_button_loading()
    assert window.sqli_assess_button.text() == "Check SQLi"
    assert window.sqli_busy_indicator.isHidden()


def test_sqli_explorer_busy_button_shows_loading_animation(window):
    window._start_sqli_button_loading(window.sqli_get_databases_button, "Get Databases")
    assert not window.sqli_get_databases_button.isEnabled()
    assert window.sqli_get_databases_button.text().startswith(("◐", "◓", "◑", "◒"))
    window._stop_sqli_button_loading()
    assert window.sqli_get_databases_button.text() == "Get Databases"


def test_sqli_dump_result_is_rendered_as_data_grid(window):
    window._display_sqli_dump_result({
        "columns": ["id", "username"],
        "rows": [["1", "admin"], ["2", "alice"]],
    })
    assert window.sqli_metadata_table.rowCount() == 2
    assert window.sqli_metadata_table.columnCount() == 2
    assert window.sqli_metadata_table.item(0, 1).text() == "admin"
    assert "Treat this data as sensitive" in window.sqli_result.text()


def test_sqli_dump_result_accepts_eight_columns_and_large_text_cells(window):
    columns = [f"column_{index}" for index in range(8)]
    large_text = "news-content-" * 500
    rows = [[f"value_{index}" for index in range(7)] + [large_text]]

    window._display_sqli_dump_result({"columns": columns, "rows": rows})

    assert window.sqli_metadata_table.columnCount() == 8
    assert window.sqli_metadata_table.rowCount() == 1
    assert window.sqli_metadata_table.item(0, 7).text() == large_text


def test_sqli_dump_result_accepts_one_hundred_selected_columns(window):
    columns = [f"column_{index}" for index in range(100)]
    row = [f"value_{index}" for index in range(100)]

    window._display_sqli_dump_result({"columns": columns, "rows": [row]})

    assert window.sqli_metadata_table.columnCount() == 100
    assert window.sqli_metadata_table.item(0, 99).text() == "value_99"


def test_sqli_dump_result_rejects_more_than_one_hundred_columns(window):
    with pytest.raises(ValueError, match="1–100 columns"):
        window._display_sqli_dump_result({
            "columns": [f"column_{index}" for index in range(101)],
            "rows": [],
        })


def test_sqli_metadata_result_rejects_unbounded_or_malformed_names(window):
    with pytest.raises(ValueError, match="Invalid database name"):
        window._sqli_explorer_operation = "databases"
        window._display_sqli_metadata({
            "database_name": "mutillidae", "schemas": ["x" * 129],
            "tables": [], "columns": [], "evidence": [],
        })

def test_sqli_response_preview_has_headers_body_and_visual_preview_tabs(window):
    assert window.sqli_response_tabs.count() == 3
    assert [window.sqli_response_tabs.tabText(i) for i in range(3)] == ["Headers", "Body", "Preview"]
    assert window.sqli_response_headers.isReadOnly()
    assert window.sqli_response_body.isReadOnly()
    assert window.sqli_response_preview.isReadOnly()


def test_sqli_workbench_displays_persisted_current_database_metadata(window):
    window._load_sqli_request({
        "id": "finding-metadata",
        "url": "http://127.0.0.1/mutillidae/index.php?id=1",
        "parameter": "id",
        "type": "sql_injection",
        "status": "confirmed",
        "target_id": "target-1",
        "method": "GET",
        "database_name": "mutillidae",
        "union_columns": "",
        "assessment_verified": "true",
    })
    assert "current database 'mutillidae'" in window.sqli_result.text()
    assert "fresh matching assessment in this workbench session" in window.sqli_result.text()
    assert not window.sqli_get_databases_button.isEnabled()

    window._start_sqli_explorer("databases")
    assert window.sqli_metadata_tree.topLevelItemCount() == 0
    assert window._scan_process is None


def test_sqli_database_button_requires_assessment_of_the_selected_finding(window):
    target_id = None
    with window.database.sessions.begin() as session:
        project = Project(name="Assessment binding project")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url="http://127.0.0.1/")
        session.add(target)
        session.flush()
        target_id = target.id
        authorization = AuthorizationGrant(
            target_id=target.id, authorization_note="Authorized test fixture", confirmed=True
        )
        session.add(authorization)
        session.flush()
        first = SecurityFinding(
            target_id=target.id, authorization_id=authorization.id,
            vulnerability_type="sql_injection", title="Time-based blind SQLi",
            severity="high", confidence=85,
            endpoint="http://127.0.0.1/store/bookPerPub.php?pubid=",
            parameter="pubid", summary="First finding",
            evidence_json=json.dumps({"method": "GET", "detection": "active_time_delay"}),
            status="confirmed",
        )
        second = SecurityFinding(
            target_id=target.id, authorization_id=authorization.id,
            vulnerability_type="sql_injection", title="Possible DBMS-specific error SQLi",
            severity="high", confidence=75,
            endpoint="http://127.0.0.1/store/bookPerPub.php?pubid=",
            parameter="pubid", summary="Second finding",
            evidence_json=json.dumps({"method": "GET", "detection": "active_error_signal"}),
            status="awaiting_verification",
        )
        metadata = SecurityFinding(
            target_id=target.id, authorization_id=authorization.id,
            vulnerability_type="sql_injection", title="Current database metadata exposed",
            severity="info", confidence=80,
            endpoint="http://127.0.0.1/store/bookPerPub.php?pubid=",
            parameter="pubid", summary="Validated database metadata",
            evidence_json=json.dumps({
                "method": "GET", "detection": "dbms_database_metadata",
                "technique": "boolean_blind_metadata", "dbms": "mysql",
                "database_name": "store", "payload_values_stored": False,
            }),
            status="confirmed",
        )
        session.add_all([first, second, metadata])
        session.flush()
        first_id, second_id = first.id, second.id

    window._refresh_findings()

    def row_for(finding_id):
        for row in range(window.findings_table.rowCount()):
            item = window.findings_table.item(row, 0)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == finding_id:
                return row
        raise AssertionError("Finding row not present")

    first_context = window._selected_finding_context(row_for(first_id))
    second_context = window._selected_finding_context(row_for(second_id))
    assert first_context["database_name"] == ""
    assert first_context["assessment_verified"] == "false"
    assert second_context["database_name"] == ""
    assert second_context["assessment_verified"] == "false"

    with window.database.sessions.begin() as session:
        first = session.get(SecurityFinding, first_id)
        evidence = json.loads(first.evidence_json)
        evidence["sqli_assessment"] = {
            "verified": True,
            "method": "GET",
            "endpoint_identity": "http://127.0.0.1/store/bookPerPub.php",
            "parameter": "pubid",
            "database_name": "store",
            "union_columns": 0,
        }
        first.evidence_json = json.dumps(evidence)

    window._refresh_findings()
    first_context = window._selected_finding_context(row_for(first_id))
    second_context = window._selected_finding_context(row_for(second_id))
    assert first_context["assessment_verified"] == "true"
    assert first_context["database_name"] == "store"
    assert second_context["assessment_verified"] == "false"
    assert second_context["database_name"] == ""

    window._load_sqli_request(second_context)
    assert not window.sqli_get_databases_button.isEnabled()
    window._load_sqli_request(first_context)
    assert not window.sqli_get_databases_button.isEnabled()
    window._sqli_assessment_verified_findings.add(str(first_id))
    window._load_sqli_request(first_context)
    # The finding has a persisted current-database name but no UNION/Boolean
    # extraction channel, so session verification alone cannot enable Explorer.
    assert not window.sqli_get_databases_button.isEnabled()


def test_sqli_workbench_allows_direct_assessment_without_findings(window, monkeypatch):
    window.target_input.setText("https://example.com/mutillidae/")
    window.sqli_method.setCurrentText("GET")
    window.sqli_url.setText("https://example.com/mutillidae/index.php?username=guest")
    window.sqli_parameter.setText("username")
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    captured = {}
    def start(candidate, *, authorization_confirmed=False):
        captured["candidate"] = candidate
        captured["confirmed"] = authorization_confirmed
    monkeypatch.setattr(window, "_start_sqli_candidate_assessment", start)
    window._run_sqli_from_workspace()
    assert captured["candidate"]["method"] == "GET"
    assert captured["candidate"]["parameter"] == "username"
    assert captured["candidate"]["url"].endswith("?username=guest")
    assert captured["confirmed"] is True
    with window.database.sessions() as session:
        target = session.scalar(select(Target).where(Target.base_url == "https://example.com/mutillidae"))
        assert target is not None
        assert session.scalar(select(AuthorizationGrant).where(
            AuthorizationGrant.target_id == target.id, AuthorizationGrant.confirmed.is_(True)
        )) is not None


def test_sqli_workbench_routes_edited_request_away_from_stale_finding_context(window, monkeypatch):
    window._sqli_context = {
        "id": "old-finding",
        "target_id": "old-target",
        "url": "https://example.com/old.php?item=7",
        "parameter": "item",
        "method": "GET",
    }
    window.sqli_method.setCurrentText("GET")
    window.sqli_url.setText("http://127.0.0.1:8080/?id=1")
    window.sqli_parameter.setText("id")
    captured = {}
    monkeypatch.setattr(
        window, "_start_sqli_direct_assessment",
        lambda method: captured.update(method=method),
    )
    monkeypatch.setattr(
        window, "_start_sqli_candidate_assessment",
        lambda candidate, **kwargs: captured.update(candidate=candidate),
    )

    window._run_sqli_from_workspace()

    assert captured == {"method": "GET"}


def test_sqli_workbench_defers_post_assessment_with_clear_message(window, monkeypatch):
    window.target_input.setText("https://example.com/mutillidae/")
    window.sqli_method.setCurrentText("POST")
    window.sqli_url.setText("https://example.com/mutillidae/index.php")
    window.sqli_parameter.setText("username")
    captured = {}
    monkeypatch.setattr(
        window, "_start_sqli_candidate_assessment",
        lambda candidate, *, authorization_confirmed=False: captured.update(candidate=candidate),
    )
    window._run_sqli_from_workspace()
    assert captured == {}
    assert "GET-only assessment is active" in window.sqli_result.text()
    assert "POST verification is deferred" in window.sqli_result.text()



def test_post_candidate_assessment_is_deferred_before_database_or_network_work(window, monkeypatch):
    notices = []
    monkeypatch.setattr(
        QMessageBox, "information",
        lambda *args, **kwargs: notices.append((args, kwargs)),
    )
    window._start_sqli_candidate_assessment({
        "target_id": "not-used",
        "url": "https://example.com/search.php",
        "parameter": "username",
        "method": "POST",
    })
    assert notices
    assert "POST verification deferred" in notices[0][0][1]
    assert window._scan_process is None


def test_sensitive_response_headers_can_be_revealed_in_memory(window):
    assert window.sqli_reveal_headers.isChecked()
    window._request_replay_completed({
        "status": 200, "duration_ms": 12, "content_type": "text/plain",
        "headers": [("set-cookie", "PHPSESSID=visible-session; path=/"),
                    ("content-type", "text/plain")],
        "body": "ok", "truncated": False, "method": "GET",
        "url": "https://example.com/",
    })
    assert "PHPSESSID=visible-session" in window.sqli_response_headers.toPlainText()
    window.sqli_reveal_headers.setChecked(False)
    window._request_replay_completed({
        "status": 200, "duration_ms": 12, "content_type": "text/plain",
        "headers": [("set-cookie", "PHPSESSID=visible-session; path=/")],
        "body": "ok", "truncated": False, "method": "GET",
        "url": "https://example.com/",
    })
    assert "PHPSESSID=<redacted>" in window.sqli_response_headers.toPlainText()

def test_safe_html_preview_removes_active_content_and_remote_resources():
    rendered = _safe_preview_html(
        '<h1>Mutillidae</h1><script>alert(1)</script>'
        '<img src="https://attacker.invalid/pixel" onerror="alert(2)" alt="logo">'
        '<form action="https://attacker.invalid"><input value="secret"></form>'
        '<p style="background:url(https://attacker.invalid/x)">Welcome</p>',
        "text/html",
    )
    assert "Mutillidae" in rendered and "Welcome" in rendered
    assert "alert(" not in rendered
    assert "attacker.invalid" not in rendered
    assert "secret" not in rendered
    assert "onerror" not in rendered


def test_safe_html_preview_keeps_safe_inline_styles_and_page_structure():
    rendered = _safe_preview_html(
        '<style>.menu { color: blue; }</style><nav class="menu"><a href="https://outside.invalid">Home</a></nav>'
        '<h2>Login</h2><form><input type="text" value="do-not-show"></form>',
        "text/html",
    )
    assert ".menu" in rendered
    assert "Home" in rendered and "Login" in rendered
    assert "outside.invalid" not in rendered
    assert "do-not-show" not in rendered


def test_findings_sidebar_navigation_works_from_sqli_page(window):
    window._select_vulnerability_tool("SQLi")
    assert window.pages.currentIndex() == 2
    window._navigation_item_clicked(window.navigation.item(1))
    assert window.pages.currentIndex() == 1
    assert window.page_title.text() == "Findings"


def test_persisted_post_sqli_finding_preserves_method_in_workbench(window):
    finding_id = _insert_finding(window)
    with window.database.sessions.begin() as session:
        record = session.get(SecurityFinding, finding_id)
        record.evidence_json = json.dumps({
            "method": "POST", "detection": "active_error_signal",
            "form_page_url": "http://127.0.0.1/mutillidae/search.php",
        })
    window._refresh_findings()
    context = window._selected_finding_context(0)
    assert context is not None
    assert context["method"] == "POST"
    assert context["form_page_url"] == "http://127.0.0.1/mutillidae/search.php"
    window._load_sqli_request(context)
    assert window.sqli_method.currentText() == "POST"
    assert "?" not in window.sqli_url.text()



def test_path_scoped_scan_result_persists_origin_header_findings(window):
    with window.database.sessions.begin() as session:
        project = Project(name="Path scope result test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="http://127.0.0.1/mutillidae/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized local Mutillidae test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        target_id = target_record.id
        authorization_id = authorization.id

    target = ScannerTarget.from_url("http://127.0.0.1/mutillidae/")
    window._scan_target = target
    window._scan_target_id = target_id
    window._scan_project_id = None
    window._scan_authorization_id = authorization_id
    window._persist_scanner_result({
        "target_url": target.target_url,
        "observations": [{
            "url": "http://127.0.0.1/mutillidae/index.php",
            "status_code": 200, "duration_ms": 10, "response_bytes": 20,
            "body_sha256": "a" * 64,
        }],
        "get_parameters": [], "post_parameters": [],
        "findings": [{
            "vulnerability_type": "security_misconfiguration",
            "title": "Missing Content-Security-Policy header",
            "severity": "medium", "confidence": 95,
            "endpoint": target.target_url, "parameter": "",
            "summary": "The authorized application origin did not include the header.",
            "evidence_json": "{}",
        }],
        "skipped_out_of_scope": 0,
    })
    with window.database.sessions() as session:
        finding = session.query(SecurityFinding).one()
        assert finding.endpoint == target.target_url

def test_worker_event_poll_is_bounded_to_keep_navigation_responsive(window):
    import queue
    events = queue.Queue()
    for index in range(100):
        events.put({"type": "unrecognized_test_event", "index": index})
    window._scan_queue = events
    window._scan_process = None
    window._poll_scan_worker()
    assert events.qsize() == 90
    window._scan_queue = None


def test_worker_two_candidate_is_persisted_before_scan_completion(window):
    with window.database.sessions.begin() as session:
        project = Project(name="Live detection candidate test")
        session.add(project)
        session.flush()
        target_record = Target(project_id=project.id, base_url="http://127.0.0.1/")
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id, authorization_note="Authorized live candidate test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1/")
    evidence = json.dumps({
        "method": "GET", "detection": "active_boolean_differential",
        "technique": "numeric_boolean_pair", "context": "numeric",
        "baseline_status": 200, "true_statuses": [200, 200],
        "false_statuses": [200, 200],
        "baseline_normalized_sha256": "a" * 64,
        "true_normalized_sha256": ["c" * 64, "c" * 64],
        "false_normalized_sha256": ["b" * 64, "b" * 64],
        "repeatable": True, "payload_values_stored": False,
    })
    event = {
        "endpoint": "http://127.0.0.1/item", "parameter": "id",
        "title": "Possible SQL injection (GET, numeric)",
        "severity": "medium", "confidence": 65,
        "summary": "Initial candidate metadata before a refreshed detector result.",
        "evidence_json": evidence,
    }
    assert window._persist_live_detection_candidate(event)
    refreshed_event = {
        **event,
        "title": "Boolean-based SQL injection (GET, numeric)",
        "severity": "high", "confidence": 90,
        "summary": "Repeatable true/false differential.",
    }
    assert window._persist_live_detection_candidate(refreshed_event)
    with window.database.sessions() as session:
        finding = session.query(SecurityFinding).one()
        assert finding.status == "awaiting_verification"
        assert finding.parameter == "id"
        assert finding.severity == "high"
        assert finding.title == "Boolean-based SQL injection (GET, numeric)"
    assert window.findings_table.rowCount() == 1
    assert window.findings_table.item(0, 0).text() == "HIGH"
    assert window.findings_table.item(0, 5).text() == "Awaiting Verification"
    assert window.findings_table.item(0, 0).background().color().name() == "#dc2626"
    error_evidence = json.dumps({
        "method": "POST", "detection": "active_error_signal",
        "technique": "mysql_repeatable_error_probe",
        "dbms_signals": [{"vendor": "mysql", "signature": "mysql_xpath_error"}],
        "baseline_dbms_signals": [], "probe_statuses": [200, 200, 200, 200, 200, 200],
        "repeatable": True, "payload_values_stored": False,
        "form_page_url": "http://127.0.0.1/search.php",
        "confirmation": "candidate_requires_independent_verification",
    })
    error_event = {
        "endpoint": "http://127.0.0.1/item", "parameter": "id",
        "title": "Possible error-based SQL injection (mysql)",
        "severity": "high", "confidence": 65,
        "summary": "A repeatable DBMS error signature appeared after quote probes.",
        "evidence_json": error_evidence,
    }
    assert window._persist_live_detection_candidate(error_event)
    with window.database.sessions() as session:
        assert session.query(SecurityFinding).count() == 2



def test_response_headers_redact_session_and_authorization_values():
    assert _safe_response_header_value(
        "set-cookie", "PHPSESSID=secret-session-value; path=/; SameSite=Lax"
    ) == "PHPSESSID=<redacted>; path=/; SameSite=Lax"
    assert _safe_response_header_value("authorization", "Bearer secret-token") == "<redacted>"
    assert _safe_response_header_value("content-type", "text/html; charset=UTF-8") == "text/html; charset=UTF-8"



def test_integrity_error_diagnostic_reports_only_safe_constraint_details():
    exc = IntegrityError(
        "INSERT INTO discovered_parameters ...",
        {"name": "sensitive-user-value"},
        Exception(
            "UNIQUE constraint failed: discovered_parameters.endpoint_id, "
            "discovered_parameters.location, discovered_parameters.name"
        ),
    )
    detail = _safe_integrity_error_detail(exc)
    assert detail == (
        "result_persistence:IntegrityError (UNIQUE constraint failed: "
        "discovered_parameters.endpoint_id, discovered_parameters.location, "
        "discovered_parameters.name)"
    )
    assert "sensitive-user-value" not in detail
    assert "INSERT" not in detail



@pytest.mark.parametrize(
    ("method", "technique", "endpoint", "form_page"),
    [
        ("GET", "repeatable_quote_error_probe",
         "http://127.0.0.1/mutillidae/item.php", None),
        ("POST", "mysql_repeatable_error_probe",
         "http://127.0.0.1/mutillidae/search.php",
         "http://127.0.0.1/mutillidae/search.php"),
    ],
)
def test_scan_result_accepts_mysql_error_evidence_with_three_repeat_pairs(
    window, method, technique, endpoint, form_page,
):
    with window.database.sessions.begin() as session:
        project = Project(name="MySQL active error evidence test")
        session.add(project)
        session.flush()
        target_record = Target(
            project_id=project.id,
            base_url="http://127.0.0.1/mutillidae/",
        )
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized local SQLi validation test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id

    window._scan_target = ScannerTarget.from_url("http://127.0.0.1/mutillidae/")
    evidence = {
        "method": method,
        "detection": "active_error_signal",
        "technique": technique,
        "dbms_signals": [{"vendor": "mysql", "signature": "mysql_xpath_error"}],
        "baseline_dbms_signals": [],
        "probe_statuses": [200, 200, 200, 200] if method == "GET" else [200, 200, 200, 200, 200, 200],
        "repeatable": True,
        "payload_values_stored": False,
    }
    if form_page:
        evidence["form_page_url"] = form_page
        evidence["confirmation"] = "candidate_requires_independent_verification"
    window._persist_scanner_result({
        "target_url": window._scan_target.target_url,
        "observations": [{
            "url": "http://127.0.0.1/mutillidae/index.php",
            "status_code": 200, "duration_ms": 10, "response_bytes": 20,
            "body_sha256": "a" * 64,
        }],
        "get_parameters": [], "post_parameters": [],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": "Possible MySQL error-based SQL injection",
            "severity": "high", "confidence": 75,
            "endpoint": endpoint, "parameter": "id",
            "summary": "A repeatable MySQL error signature appeared after controlled probes.",
            "evidence_json": json.dumps(evidence),
        }],
        "skipped_out_of_scope": 0,
    })
    with window.database.sessions() as session:
        finding = session.query(SecurityFinding).one()
        assert finding.status == "awaiting_verification"
        assert finding.vulnerability_type == "sql_injection"


def test_sqli_assessment_completion_shows_explicit_report_summary_and_accepts_seven_column_union(window):
    with window.database.sessions.begin() as session:
        project = Project(name="SQLi report summary test")
        session.add(project)
        session.flush()
        target_record = Target(
            project_id=project.id, base_url="http://127.0.0.1/store/",
        )
        session.add(target_record)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target_record.id,
            authorization_note="Authorized local fixture SQLi test",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        window._scan_project_id = project.id
        window._scan_target_id = target_record.id
        window._scan_authorization_id = authorization.id
        selected_finding = SecurityFinding(
            target_id=target_record.id,
            authorization_id=authorization.id,
            vulnerability_type="sql_injection",
            title="Time-based blind SQLi",
            severity="high",
            confidence=85,
            endpoint="http://127.0.0.1/store/book.php?bookisbn=",
            parameter="bookisbn",
            summary="Finding selected for manual assessment",
            evidence_json=json.dumps({"method": "GET", "detection": "active_time_delay"}),
            status="confirmed",
        )
        session.add(selected_finding)
        session.flush()
        selected_finding_id = selected_finding.id
        window._sqli_assessment_finding_id = selected_finding_id
        window._sqli_assessment_endpoint_identity = "http://127.0.0.1/store/book.php"

    window._sqli_context = {
        "id": str(selected_finding_id),
        "target_id": str(target_record.id),
        "type": "sql_injection",
        "status": "awaiting_verification",
        "parameter": "bookisbn",
        "assessment_verified": "false",
        "database_name": "",
        "union_columns": "",
    }
    window._scan_target = ScannerTarget.from_url("http://127.0.0.1/store/")
    window._sqli_assessment_parameter = "bookisbn"
    digest = "a" * 64
    evidence = json.dumps({
        "method": "GET",
        "detection": "active_union_marker",
        "technique": "union_column_probe",
        "column_count": 7,
        "visible_columns": [1, 2, 3, 4, 5, 6],
        "quote_style": "single",
        "marker_reflected": True,
        "payload_values_stored": False,
    }, separators=(",", ":"))
    report = {
        "method": "GET",
        "endpoint": "http://127.0.0.1/store/book.php",
        "parameter": "bookisbn",
        "context": "unquoted_token",
        "dbms": "mysql",
        "dbms_confidence": "probable",
        "techniques_run": [
            "boolean", "error", "time", "union", "stacked", "inline", "enumeration",
        ],
        "techniques": {
            "boolean": {"status": "confirmed", "requests": 8, "failure_reason": ""},
            "error": {"status": "confirmed", "requests": 4, "failure_reason": ""},
            "time": {"status": "confirmed", "requests": 4, "failure_reason": ""},
            "union": {"status": "confirmed", "requests": 8, "failure_reason": ""},
            "stacked": {"status": "negative", "requests": 1,
                        "failure_reason": "A read-only stacked marker was not returned."},
            "inline": {"status": "skipped", "requests": 0,
                       "failure_reason": "Skipped: inline variants unavailable."},
            "enumeration": {"status": "confirmed", "requests": 4, "failure_reason": ""},
        },
        "requests": 29,
        "duration_ms": 7764,
        "union": {
            "column_count": 7,
            "visible_columns": [1, 2, 3, 4, 5, 6],
            "quote_style": "single",
        },
        "enumeration": {
            "attempted": True,
            "confirmed": True,
            "version_banner": "8.0.21-0ubuntu0.20.04.3",
            "database_name": "store",
            "failure_reason": "",
        },
        "final_status": "confirmed",
        "confidence": 90,
        "severity": "high",
    }
    metadata_evidence = json.dumps({
        "method": "GET",
        "detection": "dbms_database_metadata",
        "technique": "current_database",
        "dbms": "mysql",
        "database_name": "store",
        "metadata_marker": "hex_delimited_result",
        "payload_values_stored": False,
    }, separators=(",", ":"))
    window._persist_scanner_result({
        "type": "completed",
        "target_url": "http://127.0.0.1/store",
        "skipped_out_of_scope": 0,
        "sqli_report": report,
        "observations": [{
            "url": "http://127.0.0.1/store/book.php?bookisbn=978-1-44937-075-6",
            "status_code": 200, "duration_ms": 42,
            "response_bytes": 3949, "body_sha256": digest,
        }],
        "get_parameters": [],
        "post_parameters": [],
        "findings": [{
            "vulnerability_type": "sql_injection",
            "title": "UNION SQL injection (7 columns)",
            "severity": "high",
            "confidence": 90,
            "endpoint": "http://127.0.0.1/store/book.php",
            "parameter": "bookisbn",
            "summary": "A repeatable canary was returned through rendered UNION columns.",
            "evidence_json": evidence,
        }, {
            "vulnerability_type": "sql_injection",
            "title": "Current database metadata exposed (mysql)",
            "severity": "info",
            "confidence": 80,
            "endpoint": "http://127.0.0.1/store/book.php",
            "parameter": "bookisbn",
            "summary": "Validated current database identifier.",
            "evidence_json": metadata_evidence,
        }],
    })

    with window.database.sessions() as session:
        selected = session.get(SecurityFinding, selected_finding_id)
        assessment_evidence = json.loads(selected.evidence_json)["sqli_assessment"]
        assert selected.status == "confirmed"
        assert assessment_evidence["verified"] is True
        assert assessment_evidence["database_name"] == "store"
        assert assessment_evidence["union_columns"] == 7

    assert window._sqli_context["assessment_verified"] == "true"
    assert window._sqli_context["status"] == "confirmed"
    assert window._sqli_context["database_name"] == "store"
    assert window._sqli_context["union_columns"] == "7"

    summary = window.sqli_result.text()
    for expected in (
        "CONFIRMED", "severity high", "confidence 90",
        "DBMS mysql (probable)", "29 requests", "7764 ms",
        "UNION 7 columns; visible [1, 2, 3, 4, 5, 6]; quote style single",
        "enumeration confirmed (version 8.0.21-0ubuntu0.20.04.3, database store)",
        "confirmed [boolean, error, time, union, enumeration]",
        "failed/negative [stacked]", "skipped [inline]",
    ):
        assert expected in summary
    activity_text = window.sqli_activity.toPlainText()
    assert "FINAL SUMMARY" in activity_text
    assert window._sqli_assessment_parameter is None
    assert window._sqli_explorer_operation is None


def test_sqli_activity_renders_rich_probe_technique_and_explorer_progress(window):
    import queue

    events = queue.Queue()
    window._sqli_assessment_parameter = "bookisbn"
    window._scan_queue = events
    window._scan_process = None
    events.put({
        "type": "sqli_probe", "technique": "union", "repetition": 7,
        "status": 200, "duration_ms": 321, "response_bytes": 3949,
        "outcome": "response_captured_with_reflection", "failure_reason": "",
    })
    events.put({
        "type": "sqli_probe", "technique": "union", "repetition": 8,
        "status": 500, "duration_ms": 12, "response_bytes": 81,
        "outcome": "http_error", "failure_reason": "HTTP status 500",
    })
    events.put({
        "type": "sqli_technique_result", "technique": "stacked",
        "status": "negative", "requests": 1,
        "failure_reason": "A read-only stacked marker was not returned.",
    })
    window._poll_scan_worker()
    texts = window.sqli_activity.toPlainText().splitlines()
    assert "UNION probe [7]" in texts[0]
    assert "HTTP 200" in texts[0] and "3949 B" in texts[0]
    assert "321 ms" in texts[0] and "response_captured_with_reflection" in texts[0]
    assert "UNION probe [8]" in texts[1] and "HTTP status 500" in texts[1]
    assert "TECHNIQUE · STACKED · NEGATIVE · 1 request(s)" in texts[2]
    assert "A read-only stacked marker was not returned." in texts[2]

    window._sqli_explorer_operation = "databases"
    events.put({
        "type": "sqli_probe", "technique": "enumeration", "repetition": 0,
        "status": 200, "duration_ms": 15, "response_bytes": 500,
        "outcome": "response_captured", "failure_reason": "",
    })
    window._poll_scan_worker()
    window._scan_queue = None
    explorer_text = window.sqli_activity.toPlainText().splitlines()[-1]
    assert explorer_text.startswith("EXPLORER ·")
    assert "ENUMERATION probe [control]" in explorer_text
    assert "SQLi databases enumeration in progress" in window.sqli_result.text()


def test_sqli_finish_scan_error_is_explicit_and_resets_explorer_state(window):
    window._sqli_assessment_parameter = "id"
    window._finish_scan_error("HTTPError")
    assert "SQLi assessment failed for 'id': HTTPError" in window.sqli_result.text()
    activity = window.sqli_activity.toPlainText()
    assert "FINAL SUMMARY" in activity
    assert window._sqli_assessment_parameter is None

    window._sqli_assessment_parameter = "id"
    window._sqli_explorer_operation = "databases"
    window._finish_scan_error("ValueError")
    assert "SQLi databases enumeration failed: ValueError" in window.sqli_result.text()
    assert window._sqli_explorer_operation is None
    assert window._sqli_assessment_parameter is None



@pytest.mark.parametrize(
    "technique,marker",
    [
        ("current_database", "hex_delimited_result"),
        ("boolean_blind_metadata", None),
        ("error_based_metadata", None),
    ],
)
def test_mysql_database_metadata_evidence_accepts_verified_extraction_channels(technique, marker):
    evidence = {
        "detection": "dbms_database_metadata",
        "technique": technique,
        "dbms": "mysql",
        "database_name": "swarm_test",
        "payload_values_stored": False,
    }
    if marker is not None:
        evidence["metadata_marker"] = marker
    assert _valid_dbms_database_metadata_evidence(evidence)


@pytest.mark.parametrize(
    "evidence",
    [
        {"detection": "dbms_database_metadata", "technique": "boolean_blind_metadata",
         "dbms": "mysql", "database_name": "swarm_test", "payload_values_stored": True},
        {"detection": "dbms_database_metadata", "technique": "error_based_metadata",
         "dbms": "mysql", "database_name": "swarm_test", "payload_values_stored": False,
         "metadata_marker": "hex_delimited_result"},
        {"detection": "dbms_database_metadata", "technique": "current_database",
         "dbms": "mysql", "database_name": "bad/name", "payload_values_stored": False,
         "metadata_marker": "hex_delimited_result"},
        {"detection": "dbms_database_metadata", "technique": "current_database",
         "dbms": "mysql", "database_name": "x" * 65, "payload_values_stored": False,
         "metadata_marker": "hex_delimited_result"},
        {"detection": "dbms_database_metadata", "technique": "current_database",
         "dbms": "postgresql", "database_name": "swarm_test", "payload_values_stored": False,
         "metadata_marker": "hex_delimited_result"},
    ],
)
def test_database_metadata_evidence_rejects_malformed_or_unsupported_channel(evidence):
    assert not _valid_dbms_database_metadata_evidence(evidence)


def test_database_metadata_evidence_accepts_other_dbms_named_marker():
    evidence = {
        "detection": "dbms_database_metadata",
        "technique": "current_database",
        "dbms": "postgresql",
        "database_name": "swarm_test",
        "metadata_marker": "named_result_marker",
        "payload_values_stored": False,
    }
    assert _valid_dbms_database_metadata_evidence(evidence)


def test_postgresql_boolean_database_metadata_evidence_accepts_decoded_identifier():
    evidence = {
        "detection": "dbms_database_metadata",
        "technique": "boolean_blind_metadata",
        "dbms": "postgresql",
        "database_name": "swarm_test",
        "payload_values_stored": False,
    }
    assert _valid_dbms_database_metadata_evidence(evidence)


def test_postgresql_boolean_database_metadata_rejects_marker_or_invalid_identifier():
    base = {
        "detection": "dbms_database_metadata",
        "technique": "boolean_blind_metadata",
        "dbms": "postgresql",
        "database_name": "swarm_test",
        "payload_values_stored": False,
    }
    assert not _valid_dbms_database_metadata_evidence({**base, "metadata_marker": "named_result_marker"})
    assert not _valid_dbms_database_metadata_evidence({**base, "database_name": "bad/name"})



def test_sqli_explorer_enables_dump_after_boolean_mysql_columns_are_selected(window):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QTreeWidgetItem

    endpoint = "http://127.0.0.1/store/item.php?id=7"
    window._sqli_context = {
        "id": "finding-boolean-dump",
        "type": "sql_injection",
        "status": "confirmed",
        "target_id": "target-1",
        "url": endpoint,
        "parameter": "id",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "dbms": "mysql",
        "boolean_true_suffix": " AND 1=1",
        "boolean_false_suffix": " AND 1=2",
    }
    window._sqli_assessment_verified_findings.add("finding-boolean-dump")
    window.sqli_url.setText(endpoint)
    window.sqli_parameter.setText("id")
    window.sqli_method.setCurrentText("GET")

    table = QTreeWidgetItem(["users", "TABLE"])
    table.setData(0, Qt.ItemDataRole.UserRole, "table")
    table.setData(0, Qt.ItemDataRole.UserRole + 1, "users")
    column = QTreeWidgetItem(["username", "varchar"])
    column.setData(0, Qt.ItemDataRole.UserRole, "column")
    column.setData(0, Qt.ItemDataRole.UserRole + 1, "username")
    column.setFlags(column.flags() | Qt.ItemFlag.ItemIsUserCheckable)
    column.setCheckState(0, Qt.CheckState.Checked)
    table.addChild(column)
    window.sqli_metadata_tree.addTopLevelItem(table)
    window.sqli_metadata_tree.setCurrentItem(table)

    window._update_sqli_explorer_controls()
    assert window.sqli_dump_button.isEnabled()



def test_mysql_error_channel_enables_database_identification_only(window):
    window._sqli_context = {
        "id": "finding-error-channel",
        "type": "sql_injection",
        "status": "confirmed",
        "parameter": "id",
        "url": "http://127.0.0.1/item.php?id=7",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "error_dbms": "mysql",
        "dbms": "mysql",
    }
    window._sqli_assessment_verified_findings.add("finding-error-channel")
    window.sqli_url.setText("http://127.0.0.1/item.php?id=7")
    window.sqli_parameter.setText("id")
    window._update_sqli_explorer_controls()

    assert window.sqli_get_databases_button.isEnabled()
    assert not window.sqli_get_tables_button.isEnabled()
    assert not window.sqli_get_columns_button.isEnabled()
    assert not window.sqli_dump_button.isEnabled()


def test_sqli_explorer_reuses_validated_in_session_metadata_cache(window, monkeypatch):
    from swarm.engines.sql.extraction_context import ExtractionSession

    endpoint = "http://127.0.0.1:8080/?id=1"
    with window.database.sessions.begin() as session:
        project = Project(name="Cache reuse project")
        session.add(project)
        session.flush()
        target = Target(project_id=project.id, base_url="http://127.0.0.1:8080/")
        session.add(target)
        session.flush()
        authorization = AuthorizationGrant(
            target_id=target.id,
            authorization_note="Authorized test fixture",
            confirmed=True,
        )
        session.add(authorization)
        session.flush()
        finding = SecurityFinding(
            target_id=target.id,
            authorization_id=authorization.id,
            vulnerability_type="sql_injection",
            title="Boolean SQL injection",
            severity="high",
            confidence=90,
            endpoint=endpoint,
            parameter="id",
            summary="Cache reuse finding",
            evidence_json=json.dumps({"method": "GET"}),
            status="confirmed",
        )
        session.add(finding)
        session.flush()
        target_id, finding_id = str(target.id), str(finding.id)

    extraction_session = ExtractionSession(
        target_id=target_id,
        finding_id=finding_id,
        target_url="http://127.0.0.1:8080/",
        endpoint=endpoint,
        parameter="id",
        dbms="postgresql",
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
    )
    window._sqli_context = {
        "id": finding_id,
        "target_id": target_id,
        "type": "sql_injection",
        "status": "confirmed",
        "url": endpoint,
        "parameter": "id",
        "method": "GET",
        "dbms": "postgresql",
        "assessment_verified": "true",
        "assessment_session_verified": "true",
        "boolean_true_suffix": "' AND '1'='1",
        "boolean_false_suffix": "' AND '1'='2",
        "extraction_session": extraction_session.to_dict(),
    }
    window._sqli_assessment_verified_findings.add(finding_id)
    window.sqli_method.setCurrentText("GET")
    window.sqli_url.setText(endpoint)
    window.sqli_parameter.setText("id")
    window._sqli_metadata_cache[(
        target_id, finding_id, "http://127.0.0.1:8080/", "id", "postgresql",
        "databases", "", "", "", (),
    )] = {
        "type": "metadata_result",
        "operation": "databases",
        "database_name": "",
        "schemas": ["swarm_lab"],
        "tables": [],
        "columns": [],
        "evidence": [],
    }
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)

    def fail_worker_start(*args, **kwargs):
        raise AssertionError("Cached SQLi metadata must not start another worker.")

    monkeypatch.setattr(
        "swarm.gui.main_window.multiprocessing.get_context", fail_worker_start
    )

    window._start_sqli_explorer("databases")

    assert window._scan_process is None
    assert window.sqli_metadata_tree.topLevelItemCount() == 1
    assert window.sqli_metadata_tree.topLevelItem(0).text(0) == "swarm_lab"
    assert "Reused validated in-session metadata cache for databases" in window.sqli_activity.toPlainText()
