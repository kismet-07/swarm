"""PostgreSQL-specific SQL expression and result codec primitives.

The adapter owns PostgreSQL syntax and lossless scalar encoding. It does not
perform HTTP requests, choose extraction channels, or authorize Explorer
operations; those responsibilities remain in the shared SQLi engine and GUI.
"""
from __future__ import annotations

import re

_MAX_TEXT_BYTES = 65_536
_MAX_METADATA_ITEMS = 100
_MAX_METADATA_TOKEN_CHARS = 1024
_MAX_IDENTIFIER_BYTES = 63
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})*$")


def quote_identifier(identifier: str) -> str:
    """Quote one PostgreSQL identifier, rejecting invalid/oversized names."""
    if not isinstance(identifier, str) or not identifier:
        raise ValueError("PostgreSQL identifier must be a non-empty string.")
    try:
        encoded = identifier.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("PostgreSQL identifier is not valid UTF-8.") from exc
    if len(encoded) > _MAX_IDENTIFIER_BYTES:
        raise ValueError("PostgreSQL identifier exceeds the 63-byte limit.")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in identifier):
        raise ValueError("PostgreSQL identifier contains a control character.")
    return '"' + identifier.replace('"', '""') + '"'


def quote_literal(value: str) -> str:
    """Quote a text literal using SQL-standard doubled single quotes."""
    if not isinstance(value, str):
        raise TypeError("PostgreSQL literal must be a string.")
    if "\x00" in value:
        raise ValueError("PostgreSQL text literals cannot contain NUL.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("PostgreSQL literal is not valid UTF-8.") from exc
    return "E'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def _expression(value: str) -> str:
    """Accept only bounded, single-expression fragments supplied by this adapter."""
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError("PostgreSQL SQL expression is invalid.")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("PostgreSQL SQL expression contains control characters.")
    if ";" in value or "--" in value or "/*" in value or "*/" in value:
        raise ValueError("PostgreSQL SQL expression must be a single comment-free expression.")
    return value


def encode_text_expression(expression: str) -> str:
    """Build a NULL-aware UTF-8 hex token expression for a trusted SQL expression.

    N represents SQL NULL. V followed by zero or more hex digits represents a
    non-NULL text value, so an empty string is represented by V, not N.
    """
    expr = _expression(expression)
    return (
        f"CASE WHEN ({expr}) IS NULL THEN 'N' "
        f"ELSE 'V' || encode(convert_to(CAST(({expr}) AS text), 'UTF8'), 'hex') END"
    )


def encode_bytea_expression(expression: str) -> str:
    """Build a NULL-aware hex token expression for a PostgreSQL BYTEA expression."""
    expr = _expression(expression)
    return (
        f"CASE WHEN ({expr}) IS NULL THEN 'N' "
        f"ELSE 'V' || encode(({expr}), 'hex') END"
    )


def decode_text_token(token: str, *, max_bytes: int = _MAX_TEXT_BYTES) -> str | None:
    """Decode one strict N/V-hex token, preserving NULL versus empty text."""
    if not isinstance(token, str):
        raise TypeError("PostgreSQL result token must be a string.")
    if (isinstance(max_bytes, bool) or not isinstance(max_bytes, int)
            or not 0 <= max_bytes <= _MAX_TEXT_BYTES):
        raise ValueError("PostgreSQL text result limit is invalid.")
    if token == "N":
        return None
    if not token.startswith("V"):
        raise ValueError("PostgreSQL text result token has an invalid prefix.")
    payload = token[1:]
    if not _HEX.fullmatch(payload):
        raise ValueError("PostgreSQL text result token contains malformed hex.")
    if len(payload) // 2 > max_bytes:
        raise ValueError("PostgreSQL text result exceeds the configured byte limit.")
    try:
        return bytes.fromhex(payload).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("PostgreSQL text result is not valid UTF-8.") from exc


def decode_bytea_token(token: str, *, max_bytes: int = _MAX_TEXT_BYTES) -> bytes | None:
    """Decode one strict N/V-hex BYTEA token without text coercion."""
    if not isinstance(token, str):
        raise TypeError("PostgreSQL BYTEA result token must be a string.")
    if (isinstance(max_bytes, bool) or not isinstance(max_bytes, int)
            or not 0 <= max_bytes <= _MAX_TEXT_BYTES):
        raise ValueError("PostgreSQL BYTEA result limit is invalid.")
    if token == "N":
        return None
    if not token.startswith("V"):
        raise ValueError("PostgreSQL BYTEA result token has an invalid prefix.")
    payload = token[1:]
    if not _HEX.fullmatch(payload):
        raise ValueError("PostgreSQL BYTEA result token contains malformed hex.")
    if len(payload) // 2 > max_bytes:
        raise ValueError("PostgreSQL BYTEA result exceeds the configured byte limit.")
    return bytes.fromhex(payload)


def database_list_expression(limit: int = 50) -> str:
    """Return a bounded, hex-delimited expression for connectable databases."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("PostgreSQL database limit must be between 1 and 50.")
    return (
        "COALESCE((SELECT string_agg(encode(convert_to(datname, 'UTF8'), 'hex'), ',' "
        "ORDER BY datname) FROM (SELECT datname FROM pg_catalog.pg_database "
        "WHERE datistemplate IS FALSE AND datallowconn IS TRUE AND has_database_privilege(datname, 'CONNECT') "
        f"ORDER BY datname LIMIT {limit}) AS swarm_rows), '')"
    )


def schema_list_expression(limit: int = 50) -> str:
    """Return bounded user-visible schemas, excluding PostgreSQL system schemas."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("PostgreSQL schema limit must be between 1 and 50.")
    return (
        "COALESCE((SELECT string_agg(encode(convert_to(schema_name, 'UTF8'), 'hex'), ',' "
        "ORDER BY schema_name) FROM (SELECT schema_name FROM information_schema.schemata "
        "WHERE schema_name NOT IN ('information_schema', 'pg_catalog') "
        "AND schema_name NOT LIKE 'pg_toast%' AND schema_name NOT LIKE 'pg_temp_%' "
        f"ORDER BY schema_name LIMIT {limit}) AS swarm_rows), '')"
    )


def table_list_expression(schema_name: str, limit: int = 100) -> str:
    """Return bounded table/view names for one explicitly selected schema."""
    schema = quote_literal(schema_name)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("PostgreSQL table limit must be between 1 and 100.")
    return (
        "COALESCE((SELECT string_agg(encode(convert_to(table_name, 'UTF8'), 'hex'), ',' "
        "ORDER BY table_name) FROM (SELECT table_name FROM information_schema.tables "
        f"WHERE table_schema = {schema} AND table_schema NOT IN ('information_schema', 'pg_catalog') "
        "AND table_schema NOT LIKE 'pg_toast%' AND table_schema NOT LIKE 'pg_temp_%' "
        f"AND table_type IN ('BASE TABLE', 'VIEW') "
        f"ORDER BY table_name LIMIT {limit}) AS swarm_rows), '')"
    )


def column_list_expression(schema_name: str, table_name: str, limit: int = 100) -> str:
    """Return ordered hex-encoded column-name/type pairs for one selected table."""
    schema = quote_literal(schema_name)
    table = quote_literal(table_name)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("PostgreSQL column limit must be between 1 and 100.")
    return (
        "COALESCE((SELECT string_agg("
        "encode(convert_to(column_name, 'UTF8'), 'hex') || ':' || "
        "encode(convert_to(data_type, 'UTF8'), 'hex'), ',' ORDER BY ordinal_position) "
        "FROM (SELECT column_name, data_type, ordinal_position "
        "FROM information_schema.columns "
        f"WHERE table_schema = {schema} AND table_name = {table} "
        "AND table_schema NOT IN ('information_schema', 'pg_catalog') "
        "AND table_schema NOT LIKE 'pg_toast%' AND table_schema NOT LIKE 'pg_temp_%' "
        f"ORDER BY ordinal_position LIMIT {limit}) AS swarm_rows), '')"
    )


def decode_hex_list(raw: str, limit: int) -> tuple[str, ...]:
    """Strictly decode comma-delimited hex metadata without dropping bad entries."""
    if not isinstance(raw, str):
        raise TypeError("PostgreSQL metadata result must be a string.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_METADATA_ITEMS:
        raise ValueError("PostgreSQL metadata result limit is invalid.")
    if raw == "":
        return ()
    tokens = raw.split(",")
    if len(tokens) > limit:
        raise ValueError("PostgreSQL metadata result exceeded its item limit.")
    values: list[str] = []
    for token in tokens:
        if not token or len(token) > _MAX_METADATA_TOKEN_CHARS or not _HEX.fullmatch(token):
            raise ValueError("PostgreSQL metadata result contained a malformed hex item.")
        try:
            value = bytes.fromhex(token).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("PostgreSQL metadata item is not valid UTF-8.") from exc
        if not value:
            raise ValueError("PostgreSQL metadata item cannot be empty.")
        values.append(value)
    return tuple(values)


def decode_column_list(raw: str, limit: int = 100) -> tuple[tuple[str, str], ...]:
    """Decode ordered column-name/type pairs; reject malformed or ambiguous entries."""
    if not isinstance(raw, str):
        raise TypeError("PostgreSQL column result must be a string.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("PostgreSQL column result limit is invalid.")
    if raw == "":
        return ()
    tokens = raw.split(",")
    if len(tokens) > limit:
        raise ValueError("PostgreSQL column result exceeded its item limit.")
    columns: list[tuple[str, str]] = []
    for token in tokens:
        if token.count(":") != 1:
            raise ValueError("PostgreSQL column result contained an invalid pair.")
        name_hex, type_hex = token.split(":", 1)
        if (not name_hex or not type_hex or len(name_hex) > 126
                or len(type_hex) > _MAX_METADATA_TOKEN_CHARS
                or not _HEX.fullmatch(name_hex) or not _HEX.fullmatch(type_hex)):
            raise ValueError("PostgreSQL column result contained malformed hex.")
        try:
            name = bytes.fromhex(name_hex).decode("utf-8")
            data_type = bytes.fromhex(type_hex).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("PostgreSQL column metadata is not valid UTF-8.") from exc
        if not name or not data_type or len(name.encode("utf-8")) > _MAX_IDENTIFIER_BYTES:
            raise ValueError("PostgreSQL column metadata contained an invalid identifier or type.")
        columns.append((name, data_type))
    return tuple(columns)


class PostgreSQLAdapter:
    """Small DBMS adapter facade for PostgreSQL syntax and scalar codecs."""

    key = "postgresql"
    display_name = "PostgreSQL"

    encode_text_expression = staticmethod(encode_text_expression)
    encode_bytea_expression = staticmethod(encode_bytea_expression)
    decode_text_token = staticmethod(decode_text_token)
    decode_bytea_token = staticmethod(decode_bytea_token)
    database_list_expression = staticmethod(database_list_expression)
    schema_list_expression = staticmethod(schema_list_expression)
    table_list_expression = staticmethod(table_list_expression)
    column_list_expression = staticmethod(column_list_expression)
    decode_hex_list = staticmethod(decode_hex_list)
    decode_column_list = staticmethod(decode_column_list)
    quote_identifier = staticmethod(quote_identifier)
    quote_literal = staticmethod(quote_literal)


POSTGRESQL_ADAPTER = PostgreSQLAdapter()
