import sys
import json
from pathlib import Path
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "response"))
from api import app

client = TestClient(app)

def test_all_baseline_scenarios():
    mock_path = Path(__file__).resolve().parent.parent / "response" / "mock_incidents.json"
    scenarios = json.loads(mock_path.read_text(encoding="utf-8"))

    # 1. תרחיש תקלה: אסור לבודד אוטומטית
    res_fault = client.post("/api/response/evaluate", json=scenarios[0])
    assert res_fault.status_code == 200
    assert "DO NOT auto-isolate" in res_fault.json()["recommendations"][0]["action"]
    client.post("/api/response/recover", json={"incident_id": "INC-FAULT-01", "asset_ids": ["CAM-01"]})

    # 2. תרחיש חשד לסייבר (החוזה של צוות 2) + אירוע כפול + בלימה והתאוששות
    res_cyber = client.post("/api/response/evaluate", json=scenarios[1])
    assert res_cyber.status_code == 200
    data = res_cyber.json()
    assert data["workflow_state"] == "AWAITING_APPROVAL"
    assert data["continuity_metrics"]["before_incident"] == 100
    assert data["continuity_metrics"]["during_incident_measured"] == 85

    # בדיקת כפילות
    res_dup = client.post("/api/response/evaluate", json=scenarios[1])
    assert res_dup.json().get("duplicate_ignored") is True

    # אישור מפעיל ובלימה
    res_contain = client.post("/api/response/contain", json={"incident_id": "INC-001", "asset_ids": ["CAM-01"]})
    assert res_contain.json()["workflow_state"] == "CONTAINED"
    assert res_contain.json()["continuity_score_measured"] == 92

    # התאוששות וסגירה
    res_recover = client.post("/api/response/recover", json={"incident_id": "INC-001", "asset_ids": ["CAM-01"]})
    assert res_recover.json()["workflow_state"] == "CLOSED"
    assert res_recover.json()["continuity_score_measured"] == 100

    # 3. תרחיש שיבוש רב-מערכתי + קלט מינימלי
    res_multi = client.post("/api/response/evaluate", json=scenarios[2])
    assert res_multi.status_code == 200
    assert len(res_multi.json()["recommendations"]) == 2
    client.post("/api/response/recover", json={"incident_id": "INC-MULTI-01", "asset_ids": ["TRAFFIC-CTRL-01", "CAM-01"]})

    res_minimal = client.post("/api/response/evaluate", json={"incident_id": "INC-MIN-01"})
    assert res_minimal.status_code == 200
