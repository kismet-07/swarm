import hashlib

import httpx

from swarm.config import Settings
from swarm.engines.http.client import HttpAssessmentClient
from swarm.security.scope import TargetScope


def test_http_probe_records_metadata_without_retaining_body(monkeypatch) -> None:
    class FakeResponse:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def iter_raw(self):
            yield b"lab-ok"

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False
            assert kwargs["trust_env"] is False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def stream(self, method, url, headers):
            assert method == "GET"
            assert url == "http://192.168.56.101:8080/"
            assert headers["Accept-Encoding"] == "identity"
            return FakeResponse()

    monkeypatch.setattr(httpx, "Client", FakeClient)
    result = HttpAssessmentClient(Settings()).probe(
        TargetScope.from_target_url("http://192.168.56.101:8080/")
    )
    assert result.status_code == 200
    assert result.response_bytes == 6
    assert result.body_sha256 == hashlib.sha256(b"lab-ok").hexdigest()
