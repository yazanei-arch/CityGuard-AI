import json
from pathlib import Path
from datetime import datetime, timezone

CATALOG_PATH = Path(__file__).resolve().parent.parent / "shared" / "servers_catalog.json"

def load_catalog():
    with open(CATALOG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

ASSET_STATE = {}
INCIDENT_REGISTRY = {}
ACTION_LOG = []

def init_state():
    catalog = load_catalog()
    for asset_id, info in catalog.items():
        if asset_id not in ASSET_STATE:
            ASSET_STATE[asset_id] = {
                "asset_id": asset_id,
                "name": info["name"],
                "service": info.get("service", "general"),
                "criticality_weight": info["criticality_weight"],
                "status": "HEALTHY",      # HEALTHY | DEGRADED | COMPROMISED | ISOLATED | RECOVERING
                "service_score": 1.0,     # 1.0 = פעיל, 0.5 = מוגבל, 0.0 = מושבת
                "last_updated": datetime.now(timezone.utc).isoformat()
            }

def calculate_continuity_score() -> int:
    """חישוב מדד רציפות משוקלל לפי נוסחת צוות 2/3: פעיל=1, מוגבל=0.5, מושבת=0"""
    init_state()
    total_weight = sum(a["criticality_weight"] for a in ASSET_STATE.values())
    if total_weight == 0:
        return 100
    weighted_sum = sum(a["criticality_weight"] * a["service_score"] for a in ASSET_STATE.values())
    return round((weighted_sum / total_weight) * 100)

def get_system_status() -> dict:
    init_state()
    return {
        "continuity_score": calculate_continuity_score(),
        "assets": list(ASSET_STATE.values()),
        "active_incidents": list(INCIDENT_REGISTRY.values()),
        "recent_actions": ACTION_LOG[-15:]
    }

def evaluate_incident(incident: dict) -> dict:
    init_state()
    catalog = load_catalog()
    now = datetime.now(timezone.utc).isoformat()

    inc_id = incident.get("incident_id", f"INC-{len(INCIDENT_REGISTRY)+1:03d}")
    # מניעת כפילות אירועים (Idempotency)
    if inc_id in INCIDENT_REGISTRY and INCIDENT_REGISTRY[inc_id]["workflow_state"] != "CLOSED":
        existing = INCIDENT_REGISTRY[inc_id]
        existing["duplicate_alert_ignored"] = True
        return existing

    classification = (incident.get("classification") or "suspected_cyber").lower()
    severity = (incident.get("severity") or "medium").lower()
    affected_assets = incident.get("affected_assets") or []
    affected_services = incident.get("affected_services") or []
    evidence = incident.get("evidence") or []
    suspected_origin = incident.get("suspected_origin")

    continuity_before = calculate_continuity_score()

    # עדכון מצב הרכיבים לפי סיווג האירוע (תקלה לעומת חשד לסייבר)
    for asset_id in affected_assets:
        if asset_id in ASSET_STATE:
            if classification in ["fault", "camera-fault", "hardware_fault"]:
                ASSET_STATE[asset_id]["status"] = "DEGRADED"
                ASSET_STATE[asset_id]["service_score"] = 0.5
            else:
                ASSET_STATE[asset_id]["status"] = "COMPROMISED"
                ASSET_STATE[asset_id]["service_score"] = 0.0
            ASSET_STATE[asset_id]["last_updated"] = now

    continuity_during = calculate_continuity_score()

    recommendations = []
    recovery_plan = []

    # תרחיש 1: תקלה טכנית בלבד (אין לבודד אוטומטית!)
    if classification in ["fault", "camera-fault", "hardware_fault"]:
        for asset_id in affected_assets:
            info = catalog.get(asset_id, {})
            recommendations.append({
                "priority": 1,
                "asset_id": asset_id,
                "action": "Check communication & stream health; DO NOT auto-isolate",
                "rationale": f"Classified as technical fault ({classification}); evidence {evidence} does not indicate cyber intrusion.",
                "expected_impact": "Service remains partially available (0.5); backup camera CAM-02 verified active.",
                "requires_operator_approval": True
            })
            recovery_plan.append({
                "asset_id": asset_id,
                "steps": info.get("recovery_steps", ["Restart communication link", "Verify stream"])
            })

    # תרחיש 2: שיבוש רב-מערכתי (Multi-service)
    elif classification == "multi-service" or len(affected_services) > 1 or len(affected_assets) > 1:
        for idx, asset_id in enumerate(affected_assets, start=1):
            info = catalog.get(asset_id, {})
            recommendations.append({
                "priority": idx,
                "asset_id": asset_id,
                "action": info.get("containment_action", "Isolate shared network segment and enable local fail-safe"),
                "rationale": f"Multi-service disruption across {affected_services or affected_assets}; preserving local fail-safe continuity.",
                "expected_impact": info.get("operational_impact", "Local fallback mode active; service continuity stabilized at 0.5"),
                "requires_operator_approval": True
            })
            recovery_plan.append({
                "asset_id": asset_id,
                "steps": info.get("recovery_steps", ["Inspect shared network", "Gradual service restoration"])
            })

    # תרחיש 3: חשד לסייבר / פגיעה ממוקדת (גם כאשר suspected_origin הוא null)
    else:
        origin_note = f"origin: {suspected_origin}" if suspected_origin else "suspected_origin unknown (null)"
        for idx, asset_id in enumerate(affected_assets, start=1):
            info = catalog.get(asset_id, {})
            recommendations.append({
                "priority": idx,
                "asset_id": asset_id,
                "action": info.get("containment_action", "Preserve evidence and apply targeted containment"),
                "rationale": f"Suspected cyber activity ({origin_note}) backed by evidence: {evidence}. Targeted containment avoids full outage.",
                "expected_impact": info.get("operational_impact", "Containment isolates threat while preserving secondary coverage"),
                "requires_operator_approval": True
            })
            recovery_plan.append({
                "asset_id": asset_id,
                "steps": info.get("recovery_steps", ["Preserve forensic logs", "Verify config", "Restore service"])
            })

    # הגנה מניעתית על שרת הגיבוי באירועי סייבר חמורים
    if classification not in ["fault", "camera-fault"] and severity in ["high", "critical"] and "SRV-BKP-01" not in affected_assets:
        bkp = catalog["SRV-BKP-01"]
        recommendations.append({
            "priority": len(recommendations) + 1,
            "asset_id": "SRV-BKP-01",
            "action": bkp["containment_action"],
            "rationale": "Preventive Air-Gap isolation due to high/critical cyber severity.",
            "expected_impact": bkp["operational_impact"],
            "requires_operator_approval": True
        })

    record = {
        "incident_id": inc_id,
        "detected_at": now,
        "classification": classification,
        "severity": severity,
        "services_at_risk": affected_services or [catalog[a]["service"] for a in affected_assets if a in catalog],
        "workflow_state": "AWAITING_APPROVAL",
        "continuity_score": {
            "before_incident": continuity_before,
            "during_incident_actual": continuity_during,
            "expected_after_containment": min(100, continuity_during + 10)
        },
        "recommendations": recommendations,
        "recovery_plan": recovery_plan,
        "metrics": {
            "response_time_sec": None,
            "recovery_time_sec": None
        }
    }

    INCIDENT_REGISTRY[inc_id] = record
    ACTION_LOG.append({"timestamp": now, "event": "EVALUATED", "incident_id": inc_id, "state": "AWAITING_APPROVAL"})
    return record

def execute_containment(asset_ids: list, incident_id: str = None) -> dict:
    init_state()
    catalog = load_catalog()
    now = datetime.now(timezone.utc)
    contained = []

    for asset_id in asset_ids:
        if asset_id in ASSET_STATE:
            ASSET_STATE[asset_id]["status"] = "ISOLATED"
            # במצב בלימה מבוקרת/גיבוי מקומי השירות מוגבל (0.5) ולא מושבת לגמרי (0.0)
            ASSET_STATE[asset_id]["service_score"] = 0.5
            ASSET_STATE[asset_id]["last_updated"] = now.isoformat()
            contained.append({
                "asset_id": asset_id,
                "applied_action": catalog[asset_id]["containment_action"]
            })

    if incident_id and incident_id in INCIDENT_REGISTRY:
        inc = INCIDENT_REGISTRY[incident_id]
        inc["workflow_state"] = "CONTAINED"
        detected_dt = datetime.fromisoformat(inc["detected_at"])
        inc["metrics"]["response_time_sec"] = round((now - detected_dt).total_seconds(), 2)

    ACTION_LOG.append({"timestamp": now.isoformat(), "event": "CONTAINED", "assets": asset_ids})
    return {
        "workflow_state": "CONTAINED",
        "contained_assets": contained,
        "continuity_score_actual": calculate_continuity_score()
    }

def execute_recovery(asset_ids: list, incident_id: str = None) -> dict:
    init_state()
    catalog = load_catalog()
    now = datetime.now(timezone.utc)
    recovered = []

    for asset_id in asset_ids:
        if asset_id in ASSET_STATE:
            ASSET_STATE[asset_id]["status"] = "HEALTHY"
            ASSET_STATE[asset_id]["service_score"] = 1.0
            ASSET_STATE[asset_id]["last_updated"] = now.isoformat()
            recovered.append({
                "asset_id": asset_id,
                "completed_steps": catalog[asset_id]["recovery_steps"]
            })

    if incident_id and incident_id in INCIDENT_REGISTRY:
        inc = INCIDENT_REGISTRY[incident_id]
        inc["workflow_state"] = "CLOSED"
        detected_dt = datetime.fromisoformat(inc["detected_at"])
        inc["metrics"]["recovery_time_sec"] = round((now - detected_dt).total_seconds(), 2)

    ACTION_LOG.append({"timestamp": now.isoformat(), "event": "RECOVERED_AND_CLOSED", "assets": asset_ids})
    return {
        "workflow_state": "CLOSED",
        "recovered_assets": recovered,
        "continuity_score_actual": calculate_continuity_score()
    }
