"""SWARM desktop application entry point."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from swarm import __app_name__, __version__
from swarm.gui.main_window import MainWindow


def main() -> int:
    """Run the SWARM desktop application."""
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)

    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setOrganizationName("SWARM")

    window = MainWindow()
    window.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
