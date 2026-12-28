"""Unit tests for SWARM application metadata and window."""

import pytest
from PySide6.QtWidgets import QApplication

from swarm import __app_name__, __version__
from swarm.app import MainWindow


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


def test_main_window_initialization(qt_app: QApplication) -> None:
    window = MainWindow()
    try:
        assert window.windowTitle() == "SWARM v0.1.0"
        assert window.minimumWidth() == 900
        assert window.minimumHeight() == 600
        assert window.centralWidget() is not None
    finally:
        window.close()
