"""Unit tests for SWARM application metadata and window."""

import pytest
from PySide6.QtWidgets import QApplication

from swarm import __app_name__, __version__
from swarm.app import MainWindow
from swarm.config import Settings
from swarm.storage.database import Database


@pytest.fixture(scope="session")
def qt_app():
    """Provide one QApplication instance for the test session."""
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


def test_application_name() -> None:
    assert __app_name__ == "SWARM"


def test_application_version() -> None:
    assert __version__ == "0.1.0"


def test_main_window_initialization(qt_app: QApplication, tmp_path) -> None:
    settings = Settings(database_path=tmp_path / "swarm-app-test.db")
    database = Database(settings)
    window = MainWindow(settings=settings, database=database)
    try:
        assert window.windowTitle() == "Security Workflow and Assessment Research Management v0.1.0"
        assert window.minimumWidth() == 1040
        assert window.minimumHeight() == 680
        assert window.centralWidget() is not None
    finally:
        window.close()
        database.close()
