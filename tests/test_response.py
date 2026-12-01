import sys
from pathlib import Path
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "response"))
from api import app

client = TestClient(app)

def test_camera_fault_no_auto_isolation():
    res = client.post("/api/response/evaluate", json={
        "incident_id": "INC-FAULT-01",
        "classification": "camera-fault",
        "severity": "low",
        "affected_assets": ["CAM-01"],
        "evidence": ["packet_loss"]
    })
    assert res.status_code == 200
    data = res.json()
    assert "DO NOT auto-isolate" in data["recommendations"][0]["action"]
    client.post("/api/response/recover", json={"asset_ids": ["CAM-01"], "incident_id": "INC-FAULT-01"})

def test_suspected_cyber_mock_contract():
    # הדוגמה המדויקת מתוך מסמך צוות 2
    res = client.post("/api/response/evaluate", json={
        "incident_id": "INC-001",
        "timestamp": "2026-12-01T10:00:00+02:00",
        "classification": "suspected_cyber",
        "severity": "high",
        "affected_assets": ["CAM-01"],
        "affected_services": ["video_monitoring"],
        "evidence": ["stream_lost", "config_change_denied"],
        "suspected_origin": None,
        "service_status": {"video_monitoring": "degraded"}
    })
    assert res.status_code == 200
    data = res.json()
    assert data["workflow_state"] == "AWAITING_APPROVAL"
    assert "rationale" in data["recommendations"][0]

    # בדיקת אירוע כפול
    dup = client.post("/api/response/evaluate", json={"incident_id": "INC-001", "affected_assets": ["CAM-01"]})
    assert dup.json().get("duplicate_alert_ignored") is True

    # בלימה והתאוששות
    c_res = client.post("/api/response/contain", json={"asset_ids": ["CAM-01", "SRV-BKP-01"], "incident_id": "INC-001"})
    assert c_res.json()["workflow_state"] == "CONTAINED"

    r_res = client.post("/api/response/recover", json={"asset_ids": ["CAM-01", "SRV-BKP-01"], "incident_id": "INC-001"})
    assert r_res.json()["workflow_state"] == "CLOSED"
    assert r_res.json()["continuity_score_actual"] == 100

def test_multi_service_and_missing_fields():
    res = client.post("/api/response/evaluate", json={
        "incident_id": "INC-MULTI-01",
        "classification": "multi-service",
        "affected_assets": ["TRAFFIC-CTRL-01", "CAM-01"]
    })
    assert res.status_code == 200
    assert len(res.json()["recommendations"]) >= 2
    client.post("/api/response/recover", json={"asset_ids": ["TRAFFIC-CTRL-01", "CAM-01"], "incident_id": "INC-MULTI-01"})
