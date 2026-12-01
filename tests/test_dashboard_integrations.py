import io
import time

import pytest
from fastapi.testclient import TestClient

from dashboard import api, feed
from dashboard.integrations import IntegrationError, ResponseClient, team3_ids, to_team3_id

INCIDENT = {
    "incident_id": "INC-007",
    "affected_assets": ["AUTH-001", "DB-001", "cam-01"],
    "attack_type": "credential_compromise",
    "severity": "critical",
    "confidence": 0.9,
}


class FakeResponseClient(ResponseClient):
    """Stands in for Team 3: records calls instead of making HTTP requests."""

    def __init__(self, fail: bool = False) -> None:
        super().__init__("http://team3.test")
        self.fail = fail
        self.calls: list[tuple[str, object]] = []

    def _post(self, path, payload):
        self.calls.append((path, payload))
        if self.fail:
            self._record_error(f"{path}: refused")
            raise IntegrationError("Team 3 unreachable")
        self.last_ok = "2026-12-01T10:00:00Z"
        if path.endswith("/evaluate"):
            return {
                "containment_actions": [
                    {"asset_id": a, "action": f"contain {a}", "trade_off": "", "priority": "IMMEDIATE"}
                    for a in payload["affected_assets"]
                ],
                "status": "AWAITING_CONTAINMENT",
            }
        return {"status": "OK"}


@pytest.fixture()
def client(monkeypatch):
    with TestClient(api.app) as test_client:
        test_client.post("/api/reset")
        yield test_client
        test_client.post("/api/reset")
    monkeypatch.setattr(api, "response_client", None)


def wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_team3_id_mapping():
    assert to_team3_id("srv-db-01") == "SRV-DB-01"
    assert to_team3_id("cam-01") is None
    assert team3_ids(["srv-auth-01", "cam-01", "srv-bkp-01"]) == ["SRV-AUTH-01", "SRV-BKP-01"]


def test_from_env(monkeypatch):
    monkeypatch.delenv("CITYGUARD_RESPONSE_URL", raising=False)
    assert ResponseClient.from_env() is None
    monkeypatch.setenv("CITYGUARD_RESPONSE_URL", "http://localhost:8003/")
    assert ResponseClient.from_env().base_url == "http://localhost:8003"


def test_unreachable_team3_is_reported():
    real = ResponseClient("http://127.0.0.1:9", timeout=0.5)
    with pytest.raises(IntegrationError):
        real.contain(["srv-db-01"])
    assert real.status()["last_error"]
    assert real.status()["connected"] is False


def test_no_team3_by_default(client):
    assert client.get("/api/state").json()["integrations"] == {"response": None}


def test_live_flow_goes_through_team3(client, monkeypatch):
    fake = FakeResponseClient()
    monkeypatch.setattr(api, "response_client", fake)

    client.post("/api/ingest/incident", json=INCIDENT)
    assert wait_for(lambda: api.state.incidents["INC-007"]["stage"] == "awaiting_approval")
    path, payload = fake.calls[0]
    assert path == "/api/response/evaluate"
    assert payload["affected_assets"] == ["SRV-AUTH-01", "SRV-DB-01"]  # cameras are not Team 3's
    assert payload["severity"] == "CRITICAL"

    approved = client.post("/api/incidents/INC-007/approve").json()
    assert approved == {"incident_id": "INC-007", "stage": "contained", "forwarded": True}
    assert fake.calls[-1] == ("/api/response/contain", {"asset_ids": ["SRV-AUTH-01", "SRV-DB-01"]})

    assert client.post("/api/incidents/INC-007/recover/start").json()["stage"] == "recovering"
    assert fake.calls[-1][0] == "/api/response/recover"
    assert client.get("/api/state").json()["integrations"]["response"]["connected"] is True


def test_approval_survives_team3_outage(client, monkeypatch):
    monkeypatch.setattr(api, "response_client", FakeResponseClient(fail=True))
    client.post("/api/ingest/incident", json=INCIDENT)
    approved = client.post("/api/incidents/INC-007/approve").json()
    assert approved["stage"] == "approved"
    assert approved["forwarded"] is False
    # The operator can still finish the flow manually.
    assert client.post("/api/incidents/INC-007/contain").json()["stage"] == "contained"
    assert client.post("/api/incidents/INC-007/recover/start").status_code == 502


def test_replay_never_calls_team3(client, monkeypatch):
    fake = FakeResponseClient()
    monkeypatch.setattr(api, "response_client", fake)
    client.post("/api/replay/start", json={"speed": 1000, "auto_approve": True})
    assert wait_for(lambda: client.get("/api/state").json()["replay"]["finished"], timeout=5)
    assert fake.calls == []


def test_feed_parses_jsonl_and_skips_bad_lines(capsys):
    lines = ['{"event_id": "evt-001"}', "", "not json", '{"event_id": "evt-002"}']
    assert [e["event_id"] for e in feed.parse_lines(lines)] == ["evt-001", "evt-002"]
    assert "skipping line 3" in capsys.readouterr().err


def test_feed_sends_events(monkeypatch):
    sent = []
    monkeypatch.setattr(feed, "send_event", lambda url, event: sent.append((url, event["event_id"])))
    out = io.StringIO()
    events = feed.simulator_events("camera-fault")
    assert feed.run(events, "http://dash.test", delay=0, out=out) == 0
    assert len(sent) == len(events)
    assert "done:" in out.getvalue()
