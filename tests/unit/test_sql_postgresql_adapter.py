import pytest

from swarm.engines.sql.adapters.postgresql import (
    column_list_expression,
    database_list_expression,
    decode_bytea_token,
    decode_column_list,
    decode_hex_list,
    decode_text_token,
    encode_bytea_expression,
    encode_text_expression,
    quote_identifier,
    quote_literal,
    schema_list_expression,
    table_list_expression,
)


def test_text_token_preserves_null_empty_and_unicode():
    assert decode_text_token("N") is None
    assert decode_text_token("V") == ""
    assert decode_text_token("V" + "4365627520c2b720e697a5e69cace8aa9e") == "Cebu · 日本語"


def test_bytea_token_preserves_null_empty_and_arbitrary_bytes():
    assert decode_bytea_token("N") is None
    assert decode_bytea_token("V") == b""
    assert decode_bytea_token("V0001027f80feff") == bytes.fromhex("0001027f80feff")


@pytest.mark.parametrize("token", ["", "X00", "V0", "VGG", "V0g"])
def test_scalar_decoders_reject_malformed_tokens(token):
    with pytest.raises(ValueError):
        decode_text_token(token)
    with pytest.raises(ValueError):
        decode_bytea_token(token)


def test_scalar_decoders_enforce_byte_limits():
    with pytest.raises(ValueError, match="byte limit"):
        decode_text_token("V" + "41" * 3, max_bytes=2)
    with pytest.raises(ValueError, match="byte limit"):
        decode_bytea_token("V" + "41" * 3, max_bytes=2)


def test_text_and_bytea_expression_encoders_are_null_aware():
    text_expr = encode_text_expression("body")
    binary_expr = encode_bytea_expression("payload")
    assert "IS NULL THEN 'N'" in text_expr
    assert "convert_to(CAST((body) AS text), 'UTF8')" in text_expr
    assert "encode((payload), 'hex')" in binary_expr


def test_expression_encoder_rejects_statement_or_comment_injection():
    for value in ("body; SELECT 1", "body -- comment", "body /* comment */"):
        with pytest.raises(ValueError):
            encode_text_expression(value)


def test_identifier_and_literal_quoting():
    assert quote_identifier('odd"name') == '"odd""name"'
    assert quote_literal("owner's schema") == "E'owner''s schema'"
    with pytest.raises(ValueError):
        quote_identifier("x" * 64)
    with pytest.raises(ValueError):
        quote_literal("bad\x00value")


def test_metadata_expressions_are_bounded_and_escape_selected_schema():
    database_expression = database_list_expression(10)
    assert "FROM pg_database" in database_expression
    assert "has_database_privilege(datname,'CONNECT')" in database_expression
    assert "LIMIT 10" in database_expression
    assert "FROM pg_namespace" in schema_list_expression()
    expression = table_list_expression("owner's schema")
    assert "owner''s schema" in expression
    assert "FROM pg_tables" in expression
    assert "schemaname=E'owner''s schema'" in expression
    assert "LIMIT 100" in expression
    columns = column_list_expression("public", "articles")
    assert "pg_attribute" in columns
    assert "attisdropped" in columns
    assert "attnum" in columns
    assert "::regclass" in columns
    predicate = (
        "1' AND (ASCII(SUBSTRING((" + columns + "),1,1))>109)-- "
    )
    assert len(predicate.encode("ascii")) <= 256
    with pytest.raises(ValueError):
        database_list_expression(51)
    with pytest.raises(ValueError):
        table_list_expression("public", 101)


def test_postgresql_table_catalog_predicates_fit_legacy_lab_input_bound():
    expression = table_list_expression("reporting", 25)
    length_predicate = (
        "1' AND (LENGTH((" + expression + "))>=0)-- "
    )
    character_predicate = (
        "1' AND (ASCII(SUBSTRING((" + expression
        + "),1,1))>109)-- "
    )
    assert len(length_predicate.encode("ascii")) <= 256
    assert len(character_predicate.encode("ascii")) <= 256

def test_postgresql_schema_catalog_predicate_fits_legacy_lab_input_bound():
    expression = schema_list_expression(20)
    predicate = (
        "1' AND (ASCII(SUBSTRING((" + expression
        + "),1,1))>109)-- "
    )
    assert len(predicate.encode("ascii")) <= 256


def test_postgresql_database_catalog_predicate_fits_legacy_lab_input_bound():
    expression = database_list_expression(10)
    predicate = (
        "1' AND (ASCII(SUBSTRING((" + expression
        + "),1,1))>109)-- "
    )
    # Older local lab images rejected id values longer than 256 bytes.
    # Keep the first Boolean scalar predicate within that compatibility bound.
    assert len(predicate.encode("ascii")) <= 256



def test_catalog_lists_use_delimiters_and_fit_legacy_payload_bounds():
    database = database_list_expression(10)
    schema = schema_list_expression(20)
    table = table_list_expression("x" * 63, 25)

    assert "encode(convert_to(datname,'UTF8'),'hex')" in database
    assert "encode(convert_to(nspname,'UTF8'),'hex')" in schema
    assert "encode(convert_to(tablename,'UTF8'),'hex')" in table
    assert "ORDER BY 1" in database
    assert "ORDER BY 1" in schema
    assert "ORDER BY 1" in table

    for expression in (database, schema, table):
        predicate = (
            "1' AND (ASCII(SUBSTRING((" + expression + "),1,1))>109)-- "
        )
        assert len(predicate.encode("ascii")) <= 256


def test_hex_metadata_decoding_preserves_duplicates_and_unicode():
    encoded = "616c706861,616c706861,e697a5e69cace8aa9e"
    assert decode_hex_list(encoded, 3) == ("alpha", "alpha", "日本語")
    with pytest.raises(ValueError):
        decode_hex_list("61,zz", 2)
    with pytest.raises(ValueError):
        decode_hex_list("61,,62", 3)



def test_dump_cell_expression_is_bounded_and_quotes_selected_identifiers():
    from swarm.engines.sql.adapters.postgresql import dump_cell_expression

    expression = dump_cell_expression("public", "lab_accounts", "display_name", 2)
    assert '"public"."lab_accounts"' in expression
    assert '"display_name"' in expression
    assert "ORDER BY ctid LIMIT 1 OFFSET 2" in expression
    assert "pg_typeof" in expression
    # pg_typeof() returns regtype. Comparing it directly with an untyped
    # 'bytea' literal makes PostgreSQL resolve the comparison against oid and
    # fail with: invalid input syntax for type oid: "bytea".
    assert "pg_typeof(\"display_name\")::text='bytea'" in expression
    assert "pg_typeof(\"display_name\")='bytea'" not in expression
    assert "THEN 'N'" in expression
    assert "THEN 'B'||substr(" in expression
    assert "::text,3)" in expression
    assert "convert_to(" in expression
    assert "encode(convert_to(" in expression
    # Expression size is not the HTTP input size: URL encoding and Boolean
    # predicate wrapping happen in the shared extractor. Validate the SQL
    # structure here; end-to-end request limits belong to extractor tests.


def test_dump_cell_expression_rejects_invalid_offset_and_identifiers():
    from swarm.engines.sql.adapters.postgresql import dump_cell_expression

    with pytest.raises(ValueError):
        dump_cell_expression("public", "lab_accounts", "id", 5)
    with pytest.raises(ValueError):
        dump_cell_expression("public", "lab_accounts", "id", True)
    with pytest.raises(ValueError):
        dump_cell_expression("public", "lab_accounts", "bad\x00name", 0)


def test_column_metadata_decoding_is_strict_and_ordered():
    encoded = "6964:bigint,7469746c65:text"
    assert decode_column_list(encoded) == (("id", "bigint"), ("title", "text"))
    with pytest.raises(ValueError):
        decode_column_list("6964:626967696e74:bad")
    with pytest.raises(ValueError):
        decode_column_list("zz:74657874")


def test_postgresql_dump_capability_is_registered_without_changing_mysql():
    from swarm.engines.sql.dbms import get_extraction_capabilities

    postgres = get_extraction_capabilities("postgresql")
    mysql = get_extraction_capabilities("mysql")
    assert postgres.boolean_dump is True
    assert postgres.dump_adapter == "postgresql"
    assert mysql.boolean_dump is True
    assert mysql.dump_adapter == "mysql"

