"""Validated, identity-bound SQLi extraction context for Explorer reuse.

The profile contains only verified technique metadata. It never stores request
headers, cookies, credentials, raw parameter values, or extracted application data.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


SCHEMA_VERSION = 1
SUPPORTED_DBMS = frozenset({"mysql", "postgresql"})
_VALID_QUOTE_STYLES = frozenset({"single", "double", "numeric"})


def endpoint_identity(value: str) -> str:
    """Return an origin/path identity without query values or fragments."""
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Invalid SQLi extraction endpoint.")
    parts = urlsplit(value)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("SQLi extraction endpoint must be HTTP(S).")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credentials are not permitted in extraction endpoint URLs.")
    host = parts.hostname.lower()
    port = parts.port
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))


@dataclass(frozen=True, slots=True)
class ExtractionSession:
    """Verified SQLi channel profile bound to one finding and request identity."""

    target_id: str
    finding_id: str
    target_url: str
    endpoint: str
    parameter: str
    dbms: str
    union_columns: int | None = None
    union_quote_style: str | None = None
    boolean_true_suffix: str | None = None
    boolean_false_suffix: str | None = None
    error_dbms: str | None = None

    def __post_init__(self) -> None:
        for name in ("target_id", "finding_id", "parameter"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > 256:
                raise ValueError(f"Invalid extraction session {name}.")
            if any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
                raise ValueError(f"Invalid extraction session {name}.")
        if self.dbms not in SUPPORTED_DBMS:
            raise ValueError("Extraction session DBMS has no supported adapter.")
        if self.union_columns is not None:
            if isinstance(self.union_columns, bool) or not isinstance(self.union_columns, int) or not 1 <= self.union_columns <= 20:
                raise ValueError("Invalid verified UNION column count.")
            if self.union_quote_style not in _VALID_QUOTE_STYLES:
                raise ValueError("Invalid verified UNION quote style.")
        elif self.union_quote_style not in (None, ""):
            raise ValueError("UNION quote style requires a verified column count.")
        boolean_values = (self.boolean_true_suffix, self.boolean_false_suffix)
        if any(value is not None for value in boolean_values):
            if not all(isinstance(value, str) and 0 < len(value) <= 96 and value.isascii()
                       and not any(ord(char) < 0x20 or ord(char) == 0x7f for char in value)
                       for value in boolean_values):
                raise ValueError("Invalid verified Boolean predicate pair.")
        if self.error_dbms not in (None, "", "mysql"):
            raise ValueError("Unsupported verified error extraction DBMS.")
        if self.error_dbms and self.dbms != "mysql":
            raise ValueError("Error extraction DBMS does not match the selected adapter.")
        object.__setattr__(self, "target_url", endpoint_identity(self.target_url))
        object.__setattr__(self, "endpoint", endpoint_identity(self.endpoint))

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "target_id": self.target_id,
            "finding_id": self.finding_id,
            "target_url": self.target_url,
            "endpoint": endpoint_identity(self.endpoint),
            "endpoint_identity": endpoint_identity(self.endpoint),
            "parameter": self.parameter,
            "dbms": self.dbms,
            "union_columns": self.union_columns,
            "union_quote_style": self.union_quote_style,
            "boolean_true_suffix": self.boolean_true_suffix,
            "boolean_false_suffix": self.boolean_false_suffix,
            "error_dbms": self.error_dbms,
        }

    @classmethod
    def from_dict(cls, value: object) -> "ExtractionSession":
        if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("Unsupported or malformed SQLi extraction session.")
        session = cls(
            target_id=value.get("target_id"),
            finding_id=value.get("finding_id"),
            target_url=value.get("target_url"),
            endpoint=value.get("endpoint"),
            parameter=value.get("parameter"),
            dbms=value.get("dbms"),
            union_columns=value.get("union_columns"),
            union_quote_style=value.get("union_quote_style"),
            boolean_true_suffix=value.get("boolean_true_suffix"),
            boolean_false_suffix=value.get("boolean_false_suffix"),
            error_dbms=value.get("error_dbms"),
        )
        if value.get("endpoint_identity") != endpoint_identity(session.endpoint):
            raise ValueError("SQLi extraction endpoint identity mismatch.")
        return session

    def matches(self, *, target_id: str, finding_id: str, target_url: str,
                endpoint: str, parameter: str) -> bool:
        try:
            return (
                self.target_id == str(target_id)
                and self.finding_id == str(finding_id)
                and endpoint_identity(self.target_url) == endpoint_identity(target_url)
                and endpoint_identity(self.endpoint) == endpoint_identity(endpoint)
                and self.parameter == parameter
            )
        except (TypeError, ValueError):
            return False
