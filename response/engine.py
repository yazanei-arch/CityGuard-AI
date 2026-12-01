from datetime import datetime, timezone
from typing import Dict, Any, List
from catalog import ASSET_CATALOG

SEVERITY_RANK = {"critical": 1, "high": 2, "medium": 3, "low": 4}

class ResponseRecoveryEngine:
    def __init__(self):
        self.assets: Dict[str, Dict[str, Any]] = {}
        self.incidents: Dict[str, Dict[str, Any]] = {}
        self.audit_log: List[Dict[str, Any]] = []
        self._init_assets()

    def _init_assets(self):
        now = datetime.now(timezone.utc).isoformat()
        for asset_id, meta in ASSET_CATALOG.items():
            self.assets[asset_id] = {
                "asset_id": asset_id,
                "name": meta["name"],
                "service": meta["service"],
                "weight": meta["weight"],
                "state": "ACTIVE",        # ACTIVE | DEGRADED | COMPROMISED | ISOLATED | RECOVERING
                "continuity_factor": 1.0, # פעיל = 1.0, מוגבל = 0.5, מושבת = 0.0
                "last_updated": now
            }

    def calculate_continuity(self) -> int:
        total_weight = sum(a["weight"] for a in self.assets.values())
        if total_weight == 0:
            return 100
        weighted_score = sum(a["weight"] * a["continuity_factor"] for a in self.assets.values())
        return round((weighted_score / total_weight) * 100)

    def get_status(self) -> Dict[str, Any]:
        return {
            "continuity_score_actual": self.calculate_continuity(),
            "assets": list(self.assets.values()),
            "incidents": list(self.incidents.values()),
            "audit_log": self.audit_log[-20:]
        }

    def evaluate_incident(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        inc_id = payload.get("incident_id", f"INC-{len(self.incidents)+1:03d}")

        # טיפול באירוע כפול (Idempotency)
        if inc_id in self.incidents and self.incidents[inc_id]["workflow_state"] != "CLOSED":
            existing = self.incidents[inc_id]
            existing["duplicate_ignored"] = True
            return existing

        classification = (payload.get("classification") or "suspected_cyber").lower()
        severity = (payload.get("severity") or "medium").lower()
        affected_assets = payload.get("affected_assets") or []
        affected_services = payload.get("affected_services") or []
        evidence = payload.get("evidence") or []
        suspected_origin = payload.get("suspected_origin")

        continuity_before = self.calculate_continuity()

        # עדכון מצב הרכיבים המושפעים בהתאם לחומרה ולסיווג
        for asset_id in affected_assets:
            if asset_id in self.assets:
                if classification in ["fault", "camera-fault"]:
                    self.assets[asset_id]["state"] = "DEGRADED"
                    self.assets[asset_id]["continuity_factor"] = 0.5
                else:
                    self.assets[asset_id]["state"] = "COMPROMISED"
                    self.assets[asset_id]["continuity_factor"] = 0.0
                self.assets[asset_id]["last_updated"] = now_iso

        continuity_during = self.calculate_continuity()

        # בניית המלצות מתועדפות לפי חומרה, ראיות והשפעה על שירותים
        recommendations = []
        recovery_plan = []
        base_priority = SEVERITY_RANK.get(severity, 3)

        # תרחיש 1: תקלה טכנית (אסור לבודד אוטומטית!)
        if classification in ["fault", "camera-fault"]:
            for idx, asset_id in enumerate(affected_assets):
                meta = ASSET_CATALOG.get(asset_id, {})
                backup = meta.get("backup_asset", "secondary_node")
                recommendations.append({
                    "priority": base_priority + idx,
                    "asset_id": asset_id,
                    "action": f"Diagnostic check on communication & stream; DO NOT auto-isolate. Verify {backup} stream.",
                    "rationale": f"Classified as technical fault ({classification}) with evidence {evidence}; auto-isolation would cause unnecessary outage.",
                    "expected_impact": f"Service remains degraded (0.5) while {backup} preserves coverage.",
                    "requires_operator_approval": True
                })
                recovery_plan.append({
                    "asset_id": asset_id,
                    "steps": meta.get("recovery_steps", ["Check link", "Restart stream"])
                })

        # תרחיש 2: שיבוש רב-מערכתי (Multi-service)
        elif classification == "multi-service" or len(affected_services) > 1 or len(affected_assets) > 1:
            for idx, asset_id in enumerate(affected_assets):
                meta = ASSET_CATALOG.get(asset_id, {})
                recommendations.append({
                    "priority": base_priority + idx,
                    "asset_id": asset_id,
                    "action": meta.get("containment_action", "Isolate shared network segment and enable local fail-safe"),
                    "rationale": f"Multi-service disruption impacting {affected_services or affected_assets}; evidence: {evidence}.",
                    "expected_impact": meta.get("expected_impact", "Local fail-safe mode preserves essential operations (0.5)."),
                    "requires_operator_approval": True
                })
                recovery_plan.append({
                    "asset_id": asset_id,
                    "steps": meta.get("recovery_steps", ["Inspect shared network", "Gradual restoration"])
                })

        # תרחיש 3: חשד לסייבר / פגיעה ממוקדת (גם כשמקור התקיפה הוא null)
        else:
            origin_desc = f"origin={suspected_origin}" if suspected_origin else "suspected_origin=unknown (null)"
            for idx, asset_id in enumerate(affected_assets):
                meta = ASSET_CATALOG.get(asset_id, {})
                recommendations.append({
                    "priority": base_priority + idx,
                    "asset_id": asset_id,
                    "action": meta.get("containment_action", "Preserve evidence, audit config attempts, and apply targeted containment"),
                    "rationale": f"Suspected cyber activity ({origin_desc}) with evidence {evidence}. Targeted containment prevents lateral spread without full service blackout.",
                    "expected_impact": meta.get("expected_impact", "Targeted isolation limits impact to 0.5 continuity."),
                    "requires_operator_approval": True
                })
                recovery_plan.append({
                    "asset_id": asset_id,
                    "steps": meta.get("recovery_steps", ["Preserve forensic logs", "Verify config", "Restore stream"])
                })

        # שמירת רציפות: חישוב מדד צפוי לאחר יישום ההמלצות (0.5 לכל רכיב מבודד)
        expected_factors = {k: v["continuity_factor"] for k, v in self.assets.items()}
        for asset_id in affected_assets:
            if asset_id in expected_factors:
                expected_factors[asset_id] = 0.5
        total_w = sum(a["weight"] for a in self.assets.values())
        expected_after = round((sum(self.assets[k]["weight"] * expected_factors[k] for k in self.assets) / total_w) * 100)

        services_at_risk = affected_services or list({
            ASSET_CATALOG[a]["service"] for a in affected_assets if a in ASSET_CATALOG
        })

        incident_record = {
            "incident_id": inc_id,
            "created_at": now_iso,
            "classification": classification,
            "severity": severity,
            "services_at_risk": services_at_risk,
            "workflow_state": "AWAITING_APPROVAL", # OPEN -> ASSESSING -> AWAITING_APPROVAL
            "continuity_metrics": {
                "before_incident": continuity_before,
                "during_incident_measured": continuity_during,
                "expected_after_containment": expected_after
            },
            "recommendations": sorted(recommendations, key=lambda x: x["priority"]),
            "recovery_plan": recovery_plan,
            "timing_metrics": {
                "response_time_sec": None,
                "recovery_time_sec": None
            }
        }

        self.incidents[inc_id] = incident_record
        self.audit_log.append({"timestamp": now_iso, "event": "EVALUATED", "incident_id": inc_id, "state": "AWAITING_APPROVAL"})
        return incident_record

    def approve_and_contain(self, incident_id: str, asset_ids: List[str], approved_by: str = "SOC_OPERATOR") -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        executed = []

        for asset_id in asset_ids:
            if asset_id in self.assets:
                self.assets[asset_id]["state"] = "ISOLATED"
                self.assets[asset_id]["continuity_factor"] = 0.5
                self.assets[asset_id]["last_updated"] = now_iso
                executed.append({
                    "asset_id": asset_id,
                    "action_applied": ASSET_CATALOG[asset_id]["containment_action"]
                })

        if incident_id in self.incidents:
            inc = self.incidents[incident_id]
            inc["workflow_state"] = "CONTAINED"
            created_dt = datetime.fromisoformat(inc["created_at"])
            inc["timing_metrics"]["response_time_sec"] = round((now - created_dt).total_seconds(), 3)

        self.audit_log.append({
            "timestamp": now_iso,
            "event": "CONTAINED",
            "incident_id": incident_id,
            "approved_by": approved_by,
            "assets": asset_ids
        })

        return {
            "incident_id": incident_id,
            "workflow_state": "CONTAINED",
            "executed_actions": executed,
            "continuity_score_measured": self.calculate_continuity()
        }

    def recover_and_close(self, incident_id: str, asset_ids: List[str], approved_by: str = "SOC_OPERATOR") -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        recovered = []

        for asset_id in asset_ids:
            if asset_id in self.assets:
                self.assets[asset_id]["state"] = "ACTIVE"
                self.assets[asset_id]["continuity_factor"] = 1.0
                self.assets[asset_id]["last_updated"] = now_iso
                recovered.append({
                    "asset_id": asset_id,
                    "verification_passed": True,
                    "completed_steps": ASSET_CATALOG[asset_id]["recovery_steps"]
                })

        if incident_id in self.incidents:
            inc = self.incidents[incident_id]
            inc["workflow_state"] = "CLOSED"
            created_dt = datetime.fromisoformat(inc["created_at"])
            inc["timing_metrics"]["recovery_time_sec"] = round((now - created_dt).total_seconds(), 3)

        self.audit_log.append({
            "timestamp": now_iso,
            "event": "RECOVERED_AND_CLOSED",
            "incident_id": incident_id,
            "approved_by": approved_by,
            "assets": asset_ids
        })

        return {
            "incident_id": incident_id,
            "workflow_state": "CLOSED",
            "recovered_assets": recovered,
            "continuity_score_measured": self.calculate_continuity()
        }
