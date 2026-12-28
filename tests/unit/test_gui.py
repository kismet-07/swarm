"""Tests for the first usable SWARM desktop workflow."""

import pytest
from PySide6.QtWidgets import QApplication, QLineEdit, QMessageBox

from swarm.config import Settings
from swarm.gui.main_window import MainWindow
from swarm.storage.database import Database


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


def test_main_window_has_dashboard_sqli_and_findings_pages(window):
    assert window.pages.count() == 3
    assert window.navigation.count() == 3
    assert window.navigation.item(0).text() == "Dashboard"
    assert window.navigation.item(1).text() == "SQLi Lab"
    assert window.navigation.item(2).text() == "Findings"


def test_sqli_form_is_fixed_to_local_dvwa_and_hides_cookie(window):
    assert window.target_input.text() == "http://127.0.0.1/dvwa"
    assert window.target_input.isReadOnly()
    assert window.cookie_input.echoMode() == QLineEdit.EchoMode.Password
    assert not window.authorization_check.isChecked()


def test_dashboard_loads_existing_database_counts(window):
    assert window.metric_projects.value_label.text() == "0"
    assert window.metric_targets.value_label.text() == "0"
    assert window.metric_findings.value_label.text() == "0"


def test_navigation_switches_pages_and_updates_header(window):
    window.navigation.setCurrentRow(1)
    assert window.pages.currentIndex() == 1
    assert window.page_title.text() == "SQLi Lab"

    window.navigation.setCurrentRow(2)
    assert window.pages.currentIndex() == 2
    assert window.page_title.text() == "Findings"


def test_findings_table_is_read_only_and_has_expected_columns(window):
    assert window.findings_table.columnCount() == 6
    assert window.findings_table.rowCount() == 0
    assert not window.findings_table.editTriggers()



def test_sqli_preflight_requires_explicit_authorization(window, monkeypatch):
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    window.authorization_note.setPlainText(
        "Owned local DVWA instance for controlled testing"
    )
    window.cookie_input.setText(
        "PHPSESSID=abcdefgh12345678; security=low"
    )

    window._start_assessment()

    assert window._worker_process is None
    with window.database.sessions() as session:
        assert session.query(__import__("swarm.storage.models", fromlist=["Project"]).Project).count() == 0


def test_sqli_preflight_rejects_invalid_cookie_before_creating_authorization(
    window, monkeypatch
):
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    window.authorization_note.setPlainText(
        "Owned local DVWA instance for controlled testing"
    )
    window.authorization_check.setChecked(True)
    window.cookie_input.setText("PHPSESSID=invalid; security=high")

    window._start_assessment()

    assert window._worker_process is None
    with window.database.sessions() as session:
        assert session.query(
            __import__("swarm.storage.models", fromlist=["Project"]).Project
        ).count() == 0
