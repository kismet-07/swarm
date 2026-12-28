"""Validation tests for body-free SQLi worker results."""

import pytest

from swarm.core.dvwa_assessment import result_from_worker_payload
from swarm.security.local_lab import LocalLabScope


def _payload(*, vulnerable=True):
    scope = LocalLabScope.from_target_url("http://127.0.0.1/dvwa")
    values = (
        ("baseline", "1", 1),
        ("boolean_true", "1' AND '1'='1", 1),
        ("boolean_false", "1' AND '1'='2", 0),
    )
    observations = []
    for name, value, rows in values:
        observations.append(
            {
                "test_name": name,
                "payload": value,
                "requested_url": scope.request_url(value),
                "status_code": 200,
                "duration_ms": 25,
                "response_bytes": 1024,
                "body_sha256": "a" * 64,
                "result_rows": rows,
            }
        )
    return {
        "vulnerable": vulnerable,
        "confidence": 0.95 if vulnerable else 0.0,
        "summary": "Fixed test summary.",
        "observations": observations,
    }


def test_worker_payload_reconstructs_body_free_result():
    result = result_from_worker_payload(_payload())

    assert result.vulnerable is True
    assert result.confidence == 0.95
    assert len(result.observations) == 3
    assert [item.payload for item in result.observations] == [
        "1", "1' AND '1'='1", "1' AND '1'='2"
    ]
    assert all(item.response.body == b"" for item in result.observations)


def test_worker_payload_rejects_changed_request_url():
    payload = _payload()
    payload["observations"][0]["requested_url"] = (
        "http://127.0.0.1:80/dvwa/vulnerabilities/sqli/?id=other"
    )

    with pytest.raises(ValueError, match="invalid observation metadata"):
        result_from_worker_payload(payload)


def test_worker_payload_rejects_modified_payload():
    payload = _payload()
    payload["observations"][1]["payload"] = "1 OR 1=1"

    with pytest.raises(ValueError, match="invalid observation metadata"):
        result_from_worker_payload(payload)


def test_worker_payload_rejects_inconsistent_vulnerability_claim():
    payload = _payload(vulnerable=False)

    with pytest.raises(ValueError, match="does not match its observations"):
        result_from_worker_payload(payload)


def test_worker_payload_rejects_extra_observations():
    payload = _payload()
    payload["observations"].append(payload["observations"][0])

    with pytest.raises(ValueError, match="exactly three"):
        result_from_worker_payload(payload)
