"""Conservative, passive SQL error-signal analysis.

This module never sends requests or constructs SQL input. It analyzes response
text already collected by an authorized scanner and emits *signals*, not
confirmed SQL injection findings. Callers must correlate signals with an
input parameter and independent evidence before creating a finding.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable


@dataclass(frozen=True, slots=True)
class SqlErrorSignal:
    """A bounded database-error indicator extracted from an observed response."""

    vendor: str
    signature: str
    confidence: int
    matched_text: str


@dataclass(frozen=True, slots=True)
class SqlErrorAnalysis:
    """Passive analysis result; never equivalent to a confirmed vulnerability."""

    signals: tuple[SqlErrorSignal, ...]

    @property
    def suspicious(self) -> bool:
        return bool(self.signals)


# Patterns intentionally target explicit database error wording. Generic words
# such as "syntax error" are excluded because they create excessive false positives.
_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("mysql", "mysql_syntax", re.compile(r"You have an error in your SQL syntax", re.I)),
    ("mysql", "mysql_native_driver", re.compile(r"mysql_(?:fetch|query|num_rows|result)\s*\(", re.I)),
    ("postgresql", "postgres_error", re.compile(r"PostgreSQL.*ERROR|ERROR:\s+syntax error at or near", re.I)),
    ("microsoft_sql_server", "mssql_native", re.compile(r"\b(?:SQL Server|ODBC SQL Server Driver)\b.*\b(?:error|exception)\b", re.I | re.S)),
    ("oracle", "oracle_error", re.compile(r"\bORA-\d{5}\b", re.I)),
    ("sqlite", "sqlite_error", re.compile(r"SQLite(?:3)?::Exception|sqlite3?\.OperationalError", re.I)),
    ("ibm_db2", "db2_error", re.compile(r"\bSQL\d{4}[A-Z]\b", re.I)),
)

_MAX_BODY_CHARS = 2_000_000
_MAX_MATCH_CHARS = 240


def analyze_sql_error_signals(
    response_text: str,
    *,
    max_body_chars: int = _MAX_BODY_CHARS,
) -> SqlErrorAnalysis:
    """Return explicit database error indicators from a bounded response body.

    The result is only a triage signal. It does not prove user-controlled input
    reached a database query, and it must not be persisted as a confirmed SQLi
    finding without separate differential verification.
    """
    if not isinstance(response_text, str):
        raise TypeError("response_text must be a string")
    if isinstance(max_body_chars, bool) or not isinstance(max_body_chars, int):
        raise TypeError("max_body_chars must be an integer")
    if not 1 <= max_body_chars <= _MAX_BODY_CHARS:
        raise ValueError(f"max_body_chars must be between 1 and {_MAX_BODY_CHARS}")

    sample = response_text[:max_body_chars]
    found: list[SqlErrorSignal] = []
    seen: set[tuple[str, str]] = set()
    for vendor, signature, pattern in _SIGNATURES:
        match = pattern.search(sample)
        identity = (vendor, signature)
        if match and identity not in seen:
            seen.add(identity)
            excerpt = " ".join(match.group(0).split())[:_MAX_MATCH_CHARS]
            found.append(
                SqlErrorSignal(
                    vendor=vendor,
                    signature=signature,
                    confidence=55,
                    matched_text=excerpt,
                )
            )
    return SqlErrorAnalysis(signals=tuple(found))


def merge_sql_error_signals(
    analyses: Iterable[SqlErrorAnalysis],
) -> tuple[SqlErrorSignal, ...]:
    """Deduplicate signals across observations without increasing confidence."""
    merged: dict[tuple[str, str], SqlErrorSignal] = {}
    for analysis in analyses:
        if not isinstance(analysis, SqlErrorAnalysis):
            raise TypeError("analyses must contain SqlErrorAnalysis values")
        for signal in analysis.signals:
            merged.setdefault((signal.vendor, signal.signature), signal)
    return tuple(merged.values())
