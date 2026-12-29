import hashlib
import pytest
from swarm.engines.scanner.engine import ScannerObservation
from swarm.engines.sql.engine import assess_get_parameter, classify_parameter_context


def response(url, body=b"baseline", duration=20, status=200):
    return ScannerObservation(url, status, duration, len(body), hashlib.sha256(body).hexdigest(),
                              "text/html", (), body)


@pytest.mark.parametrize(("value", "context"), [
    ("12", "numeric"), ("hello-world", "unquoted_token"),
    ('"hello"', "double_quoted_string"), ("'hello'", "single_quoted_string"),
    ("a b", "other"),
])
def test_parameter_contexts(value, context):
    assert classify_parameter_context("q", value).context == context


def test_sensitive_parameters_rejected():
    with pytest.raises(ValueError):
        classify_parameter_context("session_token", "abc")


def test_time_based_detection_requires_two_slow_repetitions():
    url = "https://example.test/item?id=7"
    seen = []
    def request(candidate):
        seen.append(candidate)
        return response(candidate, duration=2200 if "SLEEP" in candidate else 20)
    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert any('"detection":"active_time_delay"' in x.evidence_json for x in result.findings)
    assert sum("SLEEP" in x for x in seen) == 2


def test_time_based_detection_rejects_jitter_below_threshold():
    url = "https://example.test/item?id=7"
    def request(candidate):
        return response(candidate, duration=900 if "SLEEP" in candidate else 100)
    result = assess_get_parameter(url, "id", response(url, duration=100), request, dbms="mysql")
    assert not any('"detection":"active_time_delay"' in x.evidence_json for x in result.findings)


def test_union_marker_reflection_detected_without_row_extraction():
    url = "https://example.test/item?id=7"
    def request(candidate):
        return response(candidate, b"SWARM_UNION_7F3A91") if "SWARM_UNION_7F3A91" in candidate else response(candidate)
    result = assess_get_parameter(url, "id", response(url), request)
    assert any('"detection":"active_union_marker"' in x.evidence_json for x in result.findings)


def test_union_column_search_is_bounded():
    url = "https://example.test/item?id=7"
    seen = []
    result = assess_get_parameter(url, "id", response(url), lambda candidate: (seen.append(candidate) or response(candidate)))
    assert sum("UNION+ALL+SELECT" in x for x in seen) == 5
    assert "union" in result.techniques_run and "enumeration" in result.techniques_run


def test_version_enumeration_only_emits_dbms_banner():
    url = "https://example.test/item?id=7"
    def request(candidate):
        if "SWARM_VERSION" in candidate:
            return response(candidate, b"SWARM_VERSION:MySQL 8.4")
        return response(candidate)
    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    finding = next(x for x in result.findings if '"detection":"dbms_version_metadata"' in x.evidence_json)
    assert "MySQL 8.4" in finding.evidence_json


def test_unquoted_token_gets_quoted_string_variant():
    url = "https://example.test/item?q=alice"
    from swarm.engines.sql.engine import _boolean_pairs
    context = classify_parameter_context("q", "alice")
    assert any(name == "single_quoted_string_boolean_pair" for name, _, _ in _boolean_pairs(context, "mysql"))

def test_current_database_metadata_is_limited_to_dbms_name():
    url = "https://example.test/item?id=7"
    def request(candidate):
        if "SWARM_DATABASE" in candidate:
            return response(candidate, b"SWARM_DATABASE:bugbounty_lab")
        if "SWARM_UNION" in candidate:
            return response(candidate, b"SWARM_UNION_7F3A91")
        return response(candidate)
    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert any('"detection":"dbms_database_metadata"' in x.evidence_json for x in result.findings)
    assert "bugbounty_lab" in next(x.evidence_json for x in result.findings if '"detection":"dbms_database_metadata"' in x.evidence_json)



@pytest.mark.parametrize(("dbms", "technique"), [
    ("mysql", "mysql_integer_predicate"),
    ("postgresql", "postgres_integer_predicate"),
    ("microsoft_sql_server", "mssql_integer_predicate"),
    ("oracle", "oracle_integer_predicate"),
    ("sqlite", "sqlite_integer_predicate"),
    ("ibm_db2", "db2_integer_predicate"),
])
def test_dbms_specific_boolean_predicate_variants(dbms, technique):
    from swarm.engines.sql.engine import _boolean_pairs
    context = classify_parameter_context("id", "7")
    pairs = _boolean_pairs(context, dbms)
    assert any(name == technique for name, _true, _false in pairs)
    selected = next(pair for pair in pairs if pair[0] == technique)
    assert selected[1] != selected[2]
    assert "1" in selected[1] and "2" in selected[2]
