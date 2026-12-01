import json
from pathlib import Path

CATALOG_PATH = Path(__file__).resolve().parent.parent / "shared" / "servers_catalog.json"

def load_catalog():
    with open(CATALOG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def evaluate_incident(incident: dict) -> dict:
    catalog = load_catalog()
    affected_ids = incident.get("affected_assets", [])
    severity = incident.get("severity", "HIGH").upper()

    lost_points = sum(catalog[srv]["criticality_weight"] for srv in affected_ids if srv in catalog)
    continuity_before = max(0, 100 - lost_points)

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

    if severity in ["HIGH", "CRITICAL"] and "SRV-BKP-01" not in affected_ids:
        bkp = catalog["SRV-BKP-01"]
        actions.append({
            "asset_id": "SRV-BKP-01",
            "asset_name": bkp["name"],
            "action": bkp["containment_action"],
            "trade_off": bkp["operational_impact"],
            "priority": "PREVENTIVE"
        })

    continuity_after = min(100, continuity_before + int(lost_points * 0.6))

    return {
        "incident_id": incident.get("incident_id", "INC-001"),
        "continuity_score_before": continuity_before,
        "continuity_score_after_containment": continuity_after,
        "containment_actions": actions,
        "recovery_plan": recovery_plan,
        "status": "READY_FOR_EXECUTION"
    }
