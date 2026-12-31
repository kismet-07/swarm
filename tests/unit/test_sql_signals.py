"""Tests for conservative passive SQL error-signal analysis."""
import pytest

from swarm.engines.sql.signals import (
    SqlErrorAnalysis,
    analyze_sql_error_signals,
    merge_sql_error_signals,
)


@pytest.mark.parametrize(
    ("body", "vendor"),
    [
        ("You have an error in your SQL syntax near 'x'", "mysql"),
        ("PostgreSQL ERROR: syntax error at or near \"x\"", "postgresql"),
        ("ORA-00933: SQL command not properly ended", "oracle"),
        ("sqlite3.OperationalError: malformed database schema", "sqlite"),
        ("SQLSTATE 42000: ODBC SQL Server Driver error", "microsoft_sql_server"),
    ],
)
def test_detects_explicit_vendor_error_signals(body, vendor):
    result = analyze_sql_error_signals(body)
    assert result.suspicious
    assert any(item.vendor == vendor for item in result.signals)
    assert all(item.confidence < 70 for item in result.signals)


def test_generic_syntax_error_is_not_enough():
    assert not analyze_sql_error_signals("Syntax error in configuration file").suspicious


def test_analysis_is_bounded():
    body = ("x" * 100) + " ORA-00933"
    assert not analyze_sql_error_signals(body, max_body_chars=50).suspicious
    assert analyze_sql_error_signals(body, max_body_chars=200).suspicious


@pytest.mark.parametrize("value", [True, 0, -1, 2_000_001, "100"])
def test_rejects_invalid_body_limit(value):
    with pytest.raises((TypeError, ValueError)):
        analyze_sql_error_signals("body", max_body_chars=value)


def test_rejects_non_string_body():
    with pytest.raises(TypeError):
        analyze_sql_error_signals(b"ORA-00933")  # type: ignore[arg-type]


def test_merge_deduplicates_without_confidence_inflation():
    first = analyze_sql_error_signals("ORA-00933")
    second = analyze_sql_error_signals("ORA-00933")
    merged = merge_sql_error_signals((first, second))
    assert len(merged) == 1
    assert merged[0].confidence == 55


def test_merge_rejects_invalid_items():
    with pytest.raises(TypeError):
        merge_sql_error_signals((None,))  # type: ignore[arg-type]


def test_result_is_immutable_and_empty_by_default():
    assert SqlErrorAnalysis(signals=()).suspicious is False


def test_detects_extended_dbms_error_signatures():
    samples = [
        ("Dynamic SQL Error SQLCODE = -104", "firebird"),
        ("org.h2.jdbc.JdbcSQLSyntaxError: invalid SQL", "h2"),
        ("org.hsqldb.jdbc.JDBCException: invalid SQL", "hsqldb"),
        ("DB::Exception: Syntax error", "clickhouse"),
        ("TrinoException: invalid query", "trino"),
        ("SQL compilation error: invalid expression", "snowflake"),
    ]
    for body, vendor in samples:
        assert any(x.vendor == vendor for x in analyze_sql_error_signals(body).signals)



def test_mysql_xpath_error_signature_is_detected():
    analysis = analyze_sql_error_signals("XPATH syntax error: SWARM_ERR_7F3A91")
    assert any(
        signal.vendor == "mysql" and signal.signature == "mysql_xpath_error"
        for signal in analysis.signals
    )
