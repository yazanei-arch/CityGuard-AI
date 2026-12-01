import time

import pytest
from fastapi.testclient import TestClient

from dashboard import api

INCIDENT = {
    "incident_id": "INC-001",
    "asset_id": "WEB-001",
    "attack_type": "ddos",
    "confidence": 0.96,
    "severity": "critical",
    "evidence": {"correlated_alerts": 12},
    "status": "detected",
}


@pytest.fixture()
def client():
    with TestClient(api.app) as test_client:
        test_client.post("/api/reset")
        yield test_client
        test_client.post("/api/reset")


def test_health(client):
    assert client.get("/health").json() == {"status": "ok", "team": "Dashboard"}


def test_page_and_static_files_are_served(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "CityGuard AI" in page.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_initial_state(client):
    body = client.get("/api/state").json()
    assert body["continuity"] == 100.0
    assert len(body["assets"]) == 11
    assert body["incidents"] == []
    assert body["replay"] is None


def test_ingest_single_and_batch_events(client):
    event = {"event_id": "e1", "timestamp": "2026-12-01T10:00:04Z", "source_id": "cam-01",
             "asset_id": "cam-01", "event_type": "stream_stopped", "severity": "warning",
             "service_status": "degraded", "message": "stopped"}
    assert client.post("/api/ingest/event", json=event).json() == {"accepted": 1}
    assert client.post("/api/ingest/event", json=[event, {**event, "event_id": "e2"}]).json() == {"accepted": 2}
    assert len(client.get("/api/state").json()["events"]) == 3


def test_ingest_event_validation(client):
    assert client.post("/api/ingest/event", json={"event_id": "x"}).status_code == 422
    assert client.post("/api/ingest/event", json=[]).status_code == 400


def test_full_live_flow_through_api(client):
    assert client.post("/api/ingest/incident", json=INCIDENT).json()["stage"] == "detected"
    recommendation = {"incident_id": "INC-001", "asset_id": "WEB-001", "action": "rate_limit"}
    assert client.post("/api/ingest/recommendation", json=recommendation).json()["stage"] == "awaiting_approval"

    approved = client.post("/api/incidents/INC-001/approve", json={"operator": "duty-officer"})
    assert approved.json()["stage"] == "approved"
    assert client.post("/api/incidents/INC-001/contain").json()["stage"] == "contained"
    assert client.post("/api/incidents/INC-001/recover/start").json()["stage"] == "recovering"
    assert client.post("/api/incidents/INC-001/recover/complete").json()["stage"] == "recovered"

    body = client.get("/api/state").json()
    assert body["continuity"] == 100.0
    assert body["incidents"][0]["approved_by"] == "duty-officer"


def test_incident_validation_and_errors(client):
    assert client.post("/api/ingest/incident", json={"incident_id": "INC-9"}).status_code == 422
    assert client.post("/api/incidents/INC-404/approve").status_code == 404
    client.post("/api/ingest/incident", json=INCIDENT)
    # Containment before approval is a conflict.
    assert client.post("/api/incidents/INC-001/contain").status_code == 409
    # Recommendation for an unknown incident.
    assert client.post("/api/ingest/recommendation", json={"incident_id": "INC-404"}).status_code == 404


def test_scenarios_listed(client):
    body = client.get("/api/scenarios").json()
    assert body["default"] == "city-attack"
    assert "sim:camera-fault" in body["scenarios"]


def test_replay_start_and_stop(client):
    assert client.post("/api/replay/start", json={"scenario": "nope"}).status_code == 400

    started = client.post("/api/replay/start", json={"speed": 1000, "auto_approve": True}).json()
    assert started["scenario"] == "city-attack"

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        replay = client.get("/api/state").json()["replay"]
        if replay["finished"]:
            break
        time.sleep(0.05)
    body = client.get("/api/state").json()
    assert body["replay"]["finished"]
    assert {i["stage"] for i in body["incidents"]} == {"recovered"}

    assert client.post("/api/replay/stop").json() == {"stopped": True}
    assert client.get("/api/state").json()["replay"] is None


def test_interactive_replay_approval_via_api(client):
    client.post("/api/replay/start", json={"speed": 200})
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if client.get("/api/state").json()["replay"]["waiting_for_approval"] == "INC-001":
            break
        time.sleep(0.02)
    assert client.post("/api/incidents/INC-001/approve").json()["stage"] == "approved"
