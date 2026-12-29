"""Read-only finding evidence viewer for reproducible assessment details."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)


class FindingEvidenceDialog(QDialog):
    """Render sanitized finding evidence without modifying stored records."""

    COLUMNS = (
        ("test", "Test"),
        ("payload", "Payload"),
        ("endpoint", "Endpoint"),
        ("method", "Method"),
        ("parameter", "Parameter"),
        ("parameter_location", "Location"),
        ("request_url", "Request URL"),
        ("status_code", "HTTP"),
        ("duration_ms", "Duration ms"),
        ("response_bytes", "Response bytes"),
        ("result_rows", "Result rows"),
        ("body_sha256", "Body SHA-256"),
    )

    def __init__(self, finding, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"SWARM - Finding Evidence: {finding.title}")
        self.setMinimumSize(1100, 620)
        layout = QVBoxLayout(self)

        heading = QLabel(finding.title)
        heading.setWordWrap(True)
        heading.setObjectName("sectionTitle")
        summary = QLabel(finding.summary)
        summary.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(summary)

        try:
            evidence: Any = json.loads(finding.evidence_json)
        except (TypeError, json.JSONDecodeError):
            evidence = {"unparsed_evidence": str(finding.evidence_json)}

        if isinstance(evidence, list) and all(isinstance(item, dict) for item in evidence):
            self.evidence_table = QTableWidget(len(evidence), len(self.COLUMNS))
            self.evidence_table.setHorizontalHeaderLabels(
                [label for _key, label in self.COLUMNS]
            )
            self.evidence_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.evidence_table.setWordWrap(True)
            for row, record in enumerate(evidence):
                for column, (key, _label) in enumerate(self.COLUMNS):
                    value = record.get(key, "")
                    self.evidence_table.setItem(
                        row, column, QTableWidgetItem(str(value))
                    )
            self.evidence_table.resizeColumnsToContents()
            layout.addWidget(self.evidence_table, 1)
            self.raw_evidence = None
        else:
            self.evidence_table = None
            self.raw_evidence = QPlainTextEdit()
            self.raw_evidence.setReadOnly(True)
            self.raw_evidence.setPlainText(
                json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False)
            )
            layout.addWidget(self.raw_evidence, 1)
