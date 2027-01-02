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
    """Return a bounded, compact length-prefixed expression for connectable databases."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("PostgreSQL database limit must be between 1 and 50.")
    return (
        "array_to_string(ARRAY(SELECT to_hex(64+length(datname))||"
        "encode(convert_to(datname,'UTF8'),'hex') FROM pg_database "
        "WHERE datallowconn AND NOT datistemplate "
        "AND has_database_privilege(datname,'CONNECT') "
        f"LIMIT {limit}),'')"
    )


def schema_list_expression(limit: int = 50) -> str:
    """Return bounded user-visible schemas, excluding PostgreSQL system schemas."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("PostgreSQL schema limit must be between 1 and 50.")
    return (
        "array_to_string(ARRAY(SELECT to_hex(64+length(nspname))||"
        "encode(convert_to(nspname,'UTF8'),'hex') FROM pg_namespace "
        "WHERE nspname<>'information_schema' AND left(nspname,3)<>'pg_' "
        f"LIMIT {limit}),'')"
    )


def table_list_expression(schema_name: str, limit: int = 100) -> str:
    """Return bounded table names for one explicitly selected PostgreSQL schema."""
    schema = quote_literal(schema_name)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("PostgreSQL table limit must be between 1 and 100.")
    # pg_tables is substantially shorter than a joined pg_class query. Keep
    # generated Boolean predicates below the 256-byte limit used by older
    # versions of the isolated PostgreSQL lab as well as the current 512 limit.
    return (
        "array_to_string(ARRAY(SELECT to_hex(64+length(tablename))||"
        "encode(convert_to(tablename,'UTF8'),'hex') FROM pg_tables "
        f"WHERE schemaname={schema} LIMIT {limit}),'')"
    )

def column_list_expression(schema_name: str, table_name: str, limit: int = 100) -> str:
    """Return ordered hex-encoded column names and PostgreSQL type names."""
    relation = quote_literal(
        quote_identifier(schema_name) + "." + quote_identifier(table_name)
    )
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("PostgreSQL column limit must be between 1 and 100.")
    # Compact catalog expression: attnum > 0 excludes system columns; the
    # explicit dropped-column check preserves correct visible ordinal order.
    return (
        "(SELECT string_agg(encode(convert_to(attname,'UTF8'),'hex')||':'||"
        "atttypid::regtype,',' ORDER BY attnum) FROM pg_attribute "
        f"WHERE attrelid={relation}::regclass AND attnum>0 AND NOT attisdropped)"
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


def decode_length_prefixed_hex_list(raw: str, limit: int) -> tuple[str, ...]:
    """Decode concatenated two-hex-digit character-length-prefixed UTF-8 names."""
    if not isinstance(raw, str):
        raise TypeError("PostgreSQL metadata result must be a string.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_METADATA_ITEMS:
        raise ValueError("PostgreSQL metadata result limit is invalid.")
    if raw == "":
        return ()
    if not re.fullmatch(r"[0-9a-fA-F]+", raw):
        raise ValueError("PostgreSQL metadata result contained malformed length-prefixed hex.")
    values: list[str] = []
    offset = 0
    while offset < len(raw):
        if len(values) >= limit or offset + 2 > len(raw):
            raise ValueError("PostgreSQL metadata result exceeded its item limit or was truncated.")
        length_token = raw[offset:offset + 2]
        encoded_length = int(length_token, 16)
        if not 0x41 <= encoded_length <= 0x7F:
            raise ValueError("PostgreSQL metadata item has an invalid encoded character length.")
        character_length = encoded_length - 64
        offset += 2
        if not 1 <= character_length <= _MAX_IDENTIFIER_BYTES:
            raise ValueError("PostgreSQL metadata item has an invalid encoded character length.")
        # PostgreSQL length(text) counts Unicode characters, while the
        # following payload is UTF-8 hex. Consume complete UTF-8 code points
        # until the declared character count has been reached.
        decoded = bytearray()
        characters_read = 0
        while characters_read < character_length:
            if offset + 2 > len(raw):
                raise ValueError("PostgreSQL metadata result contained a truncated item.")
            first_byte = int(raw[offset:offset + 2], 16)
            byte_count = (
                1 if first_byte < 0x80 else
                2 if 0xC2 <= first_byte <= 0xDF else
                3 if 0xE0 <= first_byte <= 0xEF else
                4 if 0xF0 <= first_byte <= 0xF4 else 0
            )
            if not byte_count or offset + byte_count * 2 > len(raw):
                raise ValueError("PostgreSQL metadata item is not valid UTF-8.")
            chunk = bytes.fromhex(raw[offset:offset + byte_count * 2])
            try:
                chunk.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("PostgreSQL metadata item is not valid UTF-8.") from exc
            decoded.extend(chunk)
            offset += byte_count * 2
            characters_read += 1
        value = decoded.decode("utf-8")
        if not value:
            raise ValueError("PostgreSQL metadata item cannot be empty.")
        if len(value.encode("utf-8")) > _MAX_IDENTIFIER_BYTES:
            raise ValueError("PostgreSQL metadata item exceeds the PostgreSQL identifier byte limit.")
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
                or not _HEX.fullmatch(name_hex)
                or not re.fullmatch(r'[A-Za-z0-9_ .\[\]"()+-]+', type_hex)):
            raise ValueError("PostgreSQL column result contained malformed metadata.")
        try:
            name = bytes.fromhex(name_hex).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("PostgreSQL column name is not valid UTF-8.") from exc
        data_type = type_hex
        if not name or not data_type or len(name.encode("utf-8")) > _MAX_IDENTIFIER_BYTES:
            raise ValueError("PostgreSQL column metadata contained an invalid identifier or type.")
        columns.append((name, data_type))
    return tuple(columns)


def dump_cell_expression(schema_name: str, table_name: str, column_name: str, offset: int) -> str:
    """Return one NULL-aware, lossless text/BYTEA token from a bounded table row."""
    relation = quote_identifier(schema_name) + "." + quote_identifier(table_name)
    column = quote_identifier(column_name)
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset < 5:
        raise ValueError("PostgreSQL dump row offset must be between 0 and 4.")
    # ctid is used only to enumerate a bounded snapshot in physical row order;
    # no write operation is performed. BYTEA stays byte-exact, other types use
    # their PostgreSQL text representation, and NULL is distinct from empty.
    return (
        "(SELECT CASE WHEN " + column + " IS NULL THEN 'N' "
        "WHEN pg_typeof(" + column + ")::text='bytea' THEN "
        "'B'||substr(" + column + "::text,3) ELSE 'V'||encode(convert_to("
        + column + "::text,'UTF8'),'hex') END FROM " + relation
        + " ORDER BY ctid LIMIT 1 OFFSET " + str(offset) + ")"
    )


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
    decode_length_prefixed_hex_list = staticmethod(decode_length_prefixed_hex_list)
    decode_column_list = staticmethod(decode_column_list)
    dump_cell_expression = staticmethod(dump_cell_expression)
    quote_identifier = staticmethod(quote_identifier)
    quote_literal = staticmethod(quote_literal)


POSTGRESQL_ADAPTER = PostgreSQLAdapter()
