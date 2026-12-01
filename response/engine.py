import json
from pathlib import Path
from datetime import datetime

CATALOG_PATH = Path(__file__).resolve().parent.parent / "shared" / "servers_catalog.json"

def load_catalog():
    with open(CATALOG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

# ניהול מצב חי בזיכרון עבור כל 5 השרתים בעירייה
SERVER_STATE = {}
ACTION_LOG = []

def init_state():
    catalog = load_catalog()
    for srv_id, info in catalog.items():
        if srv_id not in SERVER_STATE:
            SERVER_STATE[srv_id] = {
                "asset_id": srv_id,
                "name": info["name"],
                "role": info["role"],
                "criticality_weight": info["criticality_weight"],
                "status": "HEALTHY",
                "last_updated": datetime.utcnow().isoformat()
            }

def calculate_current_continuity() -> int:
    init_state()
    lost_points = 0
    for srv in SERVER_STATE.values():
        if srv["status"] == "COMPROMISED":
            lost_points += srv["criticality_weight"]
        elif srv["status"] == "ISOLATED":
            # שרת מבודד פוגע חלקית בלבד (40% ממשקלו) לעומת שרת פרוץ לחלוטין
            lost_points += int(srv["criticality_weight"] * 0.4)
        elif srv["status"] == "RECOVERING":
            lost_points += int(srv["criticality_weight"] * 0.2)
    return max(0, 100 - lost_points)

def get_system_status() -> dict:
    init_state()
    return {
        "continuity_score": calculate_current_continuity(),
        "assets": list(SERVER_STATE.values()),
        "recent_actions": ACTION_LOG[-10:]
    }

def evaluate_incident(incident: dict) -> dict:
    init_state()
    catalog = load_catalog()
    affected_ids = incident.get("affected_assets", [])
    severity = incident.get("severity", "HIGH").upper()

    # עדכון מצב השרתים הנגועים ל-COMPROMISED
    for srv_id in affected_ids:
        if srv_id in SERVER_STATE:
            SERVER_STATE[srv_id]["status"] = "COMPROMISED"
            SERVER_STATE[srv_id]["last_updated"] = datetime.utcnow().isoformat()

    continuity_before = calculate_current_continuity()

    actions = []
    recovery_plan = []
    for srv_id in affected_ids:
        if srv_id in catalog:
            srv = catalog[srv_id]
            actions.append({
                "asset_id": srv_id,
                "asset_name": srv["name"],
                "action": srv["containment_action"],
                "trade_off": srv["operational_impact"],
                "priority": "IMMEDIATE"
            })
            recovery_plan.append({
                "asset_id": srv_id,
                "steps": srv["recovery_steps"]
            })

    # כלל זהב: בידוד מניעתי של שרת הגיבוי באירועים חמורים
    if severity in ["HIGH", "CRITICAL"] and "SRV-BKP-01" not in affected_ids:
        bkp = catalog["SRV-BKP-01"]
        actions.append({
            "asset_id": "SRV-BKP-01",
            "asset_name": bkp["name"],
            "action": bkp["containment_action"],
            "trade_off": bkp["operational_impact"],
            "priority": "PREVENTIVE"
        })

    ACTION_LOG.append({
        "timestamp": datetime.utcnow().isoformat(),
        "event": "ASSESSMENT",
        "incident_id": incident.get("incident_id", "INC-001"),
        "details": f"Detected compromise on {affected_ids}"
    })

    return {
        "incident_id": incident.get("incident_id", "INC-001"),
        "continuity_score_current": continuity_before,
        "containment_actions": actions,
        "recovery_plan": recovery_plan,
        "status": "AWAITING_CONTAINMENT"
    }

def execute_containment(asset_ids: list) -> dict:
    init_state()
    catalog = load_catalog()
    contained = []

    for srv_id in asset_ids:
        if srv_id in SERVER_STATE:
            SERVER_STATE[srv_id]["status"] = "ISOLATED"
            SERVER_STATE[srv_id]["last_updated"] = datetime.utcnow().isoformat()
            contained.append({
                "asset_id": srv_id,
                "applied_action": catalog[srv_id]["containment_action"]
            })

    ACTION_LOG.append({
        "timestamp": datetime.utcnow().isoformat(),
        "event": "CONTAINMENT_EXECUTED",
        "details": f"Isolated assets: {asset_ids}"
    })

    return {
        "status": "CONTAINED",
        "contained_assets": contained,
        "continuity_score": calculate_current_continuity()
    }

def execute_recovery(asset_ids: list) -> dict:
    init_state()
    catalog = load_catalog()
    recovered = []

    for srv_id in asset_ids:
        if srv_id in SERVER_STATE:
            SERVER_STATE[srv_id]["status"] = "HEALTHY"
            SERVER_STATE[srv_id]["last_updated"] = datetime.utcnow().isoformat()
            recovered.append({
                "asset_id": srv_id,
                "completed_steps": catalog[srv_id]["recovery_steps"]
            })

    ACTION_LOG.append({
        "timestamp": datetime.utcnow().isoformat(),
        "event": "RECOVERY_COMPLETED",
        "details": f"Restored assets to HEALTHY: {asset_ids}"
    })

    return {
        "status": "RECOVERED",
        "recovered_assets": recovered,
        "continuity_score": calculate_current_continuity()
    }
