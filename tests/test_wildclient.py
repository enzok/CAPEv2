from types import SimpleNamespace

import pytest

from lib.cuckoo.common.integrations import wildclient


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(wildclient, "integrations_conf", SimpleNamespace(wildfire=SimpleNamespace(enabled=True)))

    def no_poll(*args, **kwargs):
        raise AssertionError("wf_lookup must not poll")

    monkeypatch.setattr(wildclient.WildFireClient, "poll_verdict", no_poll)
    monkeypatch.setattr("time.sleep", no_poll)

    def set_verdict(resp):
        calls = []

        def get_verdict(self, sha256=None, url=None):
            calls.append((sha256, url))
            return resp

        monkeypatch.setattr(wildclient.WildFireClient, "get_verdict", get_verdict)
        return calls

    return set_verdict


def test_unknown_file_is_looked_up_once(client):
    calls = client({"verdict_code": -102, "verdict_text": "unknown"})
    assert wildclient.wf_lookup("a" * 64) is None
    assert calls == [("a" * 64, None)]


def test_known_verdict_is_returned(client):
    client({"verdict_code": 1, "verdict_text": wildclient.VERDICT_MAPPING[1]})
    assert wildclient.wf_lookup("b" * 64) == "malware"


def test_failed_lookup_returns_none(client):
    client(None)
    assert wildclient.wf_lookup("c" * 64) is None
