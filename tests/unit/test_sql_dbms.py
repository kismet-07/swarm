from swarm.engines.sql.dbms import fingerprint_from_signals, get_dbms_profiles
from swarm.engines.sql.signals import analyze_sql_error_signals


def test_core_profiles_are_active():
    profiles = {x.key: x for x in get_dbms_profiles()}
    for key in ("mysql", "postgresql", "microsoft_sql_server", "oracle", "sqlite", "ibm_db2"):
        assert profiles[key].support_level == "active"
        assert set(profiles[key].implemented_techniques) >= {"boolean", "error", "union", "enumeration"}
    assert {"inline", "stacked"} <= set(profiles["mysql"].implemented_techniques)


def test_extended_profiles_are_fingerprint_only():
    profiles = {x.key: x for x in get_dbms_profiles()}
    for key in ("firebird", "h2", "hsqldb", "clickhouse", "trino", "snowflake"):
        assert profiles[key].support_level == "fingerprint_only"
        assert profiles[key].implemented_techniques == ()


def test_fingerprint_confidence_is_conservative():
    assert fingerprint_from_signals(()).confidence == "unknown"
    result = fingerprint_from_signals(analyze_sql_error_signals("ORA-00933").signals)
    assert result.display_name == "Oracle Database"
    assert result.confidence == "possible"


def test_multiple_vendors_are_ambiguous():
    signals = analyze_sql_error_signals("ORA-00933").signals + analyze_sql_error_signals("You have an error in your SQL syntax").signals
    result = fingerprint_from_signals(signals)
    assert result.display_name == "Ambiguous DBMS"
    assert result.confidence == "low"
