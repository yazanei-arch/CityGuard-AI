import pytest

from dashboard.state import DashboardState

INCIDENT = {
    "incident_id": "INC-001",
    "asset_id": "SRV-DB-01",
    "attack_type": "unauthorized_access",
    "confidence": 0.9,
    "severity": "critical",
    "evidence": {"correlated_alerts": 3},
    "timestamp": "2026-12-01T10:05:00Z",
}

RECOMMENDATION = {
    "incident_id": "INC-001",
    "containment_actions": [
        {"asset_id": "SRV-DB-01", "action": "Read-only mode", "trade_off": "Delayed updates"},
        {"asset_id": "SRV-BKP-01", "action": "Logical air-gap", "priority": "PREVENTIVE"},
    ],
    "timestamp": "2026-12-01T10:05:20Z",
}


def test_fresh_state_is_fully_continuous():
    state = DashboardState()
    assert state.continuity() == 100.0
    assert all(a["status"] == "online" for a in state.snapshot()["assets"])


def test_degraded_event_lowers_continuity():
    state = DashboardState()
    state.ingest_event(
        {"event_id": "e1", "timestamp": "2026-12-01T10:00:04Z", "source_id": "cam-01",
         "asset_id": "cam-01", "event_type": "stream_stopped", "severity": "warning",
         "service_status": "degraded", "message": "stopped"}
    )
    assert state.assets["cam-01"]["status"] == "degraded"
    assert state.continuity() < 100.0
    assert state.timeline[-1]["kind"] == "event"


def test_dependency_impact_reaches_dependents():
    state = DashboardState()
    state.ingest_incident(INCIDENT)
    snapshot = {a["asset_id"]: a for a in state.snapshot()["assets"]}
    # Web and auth depend on the database, so they are impacted too.
    assert "srv-db-01" in snapshot["srv-web-01"]["impacted_by"]
    assert snapshot["srv-auth-01"]["availability"] < 1.0
    assert snapshot["srv-dns-01"]["availability"] == 1.0


def test_full_lifecycle_and_metrics():
    state = DashboardState()
    state.ingest_event(
        {"event_id": "e1", "timestamp": "2026-12-01T10:04:30Z", "source_id": "srv-db-01",
         "asset_id": "srv-db-01", "event_type": "access_denied", "severity": "high",
         "service_status": "degraded", "message": "denied"}
    )
    state.ingest_incident(INCIDENT)
    after_detect = state.continuity()

    state.ingest_recommendation(RECOMMENDATION)
    assert state.incidents["INC-001"]["stage"] == "awaiting_approval"

    state.approve("INC-001", operator="cto", ts="2026-12-01T10:06:00Z")
    state.contain("INC-001", ts="2026-12-01T10:06:10Z")
    assert state.assets["srv-db-01"]["status"] == "isolated"
    assert state.assets["srv-bkp-01"]["status"] == "isolated"
    assert state.continuity() >= after_detect  # containment must not make things worse

    state.start_recovery("INC-001", ts="2026-12-01T10:08:00Z")
    state.complete_recovery("INC-001", ts="2026-12-01T10:10:00Z")
    assert state.continuity() == 100.0

    incident = state.snapshot()["incidents"][0]
    assert incident["stage"] == "recovered"
    assert incident["metrics"] == {
        "time_to_detect": 30.0,
        "time_to_contain": 70.0,
        "time_to_recover": 300.0,
    }


def test_containment_requires_approval():
    state = DashboardState()
    state.ingest_incident(INCIDENT)
    with pytest.raises(ValueError):
        state.contain("INC-001")


def test_unknown_incident_raises():
    state = DashboardState()
    with pytest.raises(KeyError):
        state.approve("INC-404")


def test_raw_events_do_not_override_incident_status():
    state = DashboardState()
    state.ingest_incident(INCIDENT)
    state.ingest_event(
        {"event_id": "e2", "timestamp": "2026-12-01T10:05:30Z", "source_id": "srv-db-01",
         "asset_id": "srv-db-01", "event_type": "heartbeat", "severity": "info",
         "service_status": "operational", "message": "ok"}
    )
    assert state.assets["srv-db-01"]["status"] == "compromised"


def test_resent_incident_merges_assets():
    state = DashboardState()
    state.ingest_incident(INCIDENT)
    state.ingest_incident({**INCIDENT, "asset_id": "AUTH-001", "severity": "high"})
    incident = state.incidents["INC-001"]
    assert incident["assets"] == ["srv-db-01", "srv-auth-01"]
    assert incident["severity"] == "critical"


def test_reset_clears_everything():
    state = DashboardState()
    state.ingest_incident(INCIDENT)
    state.reset()
    assert state.incidents == {}
    assert state.continuity() == 100.0
