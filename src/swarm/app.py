"""SWARM desktop application entry point."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import (
    QApplication,
    QLabel,
    QMainWindow,
    QVBoxLayout,
    QWidget,
)

from swarm import __app_name__, __version__


class MainWindow(QMainWindow):
    """Minimal application shell for the SWARM desktop client."""

    def __init__(self) -> None:
        super().__init__()

        self.setWindowTitle(f"{__app_name__} v{__version__}")
        self.setMinimumSize(900, 600)
        self.resize(1200, 750)

        central = QWidget(self)
        layout = QVBoxLayout(central)

        title = QLabel(__app_name__)
        title.setObjectName("applicationTitle")

        subtitle = QLabel(
            "Independent Modular Security Assessment Platform"
        )

        status = QLabel("Application initialized. No scans running.")
        status.setObjectName("applicationStatus")

        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addStretch()
        layout.addWidget(status)

        self.setCentralWidget(central)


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
