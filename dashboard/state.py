"""In-memory dashboard state: asset health, incident lifecycle and continuity.

Incident lifecycle (Detect -> Assess -> Contain -> Recover):

    detected -> awaiting_approval -> approved -> contained -> recovering -> recovered

Containment only happens after an operator approves it, matching the Team 3
principle of separating recommendation, approval and execution.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Mapping

from dashboard.adapter import (
    normalize_event,
    normalize_incident,
    normalize_response,
    severity_rank,
)
from dashboard.catalog import load_assets

# How much of an asset's service is still delivered in each status.
AVAILABILITY = {
    "online": 1.0,
    "degraded": 0.6,
    "recovering": 0.7,
    "isolated": 0.4,
    "compromised": 0.2,
    "offline": 0.0,
    "unknown": 0.5,
}

# Statuses owned by the incident lifecycle; raw events must not overwrite them.
INCIDENT_STATUSES = frozenset({"compromised", "isolated", "recovering"})

STAGES = (
    "detected",
    "awaiting_approval",
    "approved",
    "contained",
    "recovering",
    "recovered",
)

MAX_EVENTS = 500
MAX_TIMELINE = 300


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def seconds_between(start: str | None, end: str | None) -> float | None:
    a, b = parse_ts(start), parse_ts(end)
    if a is None or b is None:
        return None
    return max(0.0, (b - a).total_seconds())


class DashboardState:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.reset()

    # ------------------------------------------------------------------ setup
    def reset(self) -> None:
        with self._lock:
            self.assets: dict[str, dict[str, Any]] = {
                asset["asset_id"]: {
                    **asset,
                    "status": "online",
                    "updated_at": None,
                    "incident_id": None,
                }
                for asset in load_assets()
            }
            self.events: list[dict[str, Any]] = []
            self.incidents: dict[str, dict[str, Any]] = {}
            self.timeline: list[dict[str, Any]] = []
            self.continuity_history: list[dict[str, Any]] = []
            self.version = 0

    # ---------------------------------------------------------------- helpers
    def _touch(self, ts: str) -> None:
        self.version += 1
        self.continuity_history.append({"timestamp": ts, "score": self.continuity()})

    def _log(self, ts: str, kind: str, title: str, *, severity: str = "low",
             incident_id: str | None = None, detail: str = "") -> None:
        self.timeline.append(
            {
                "timestamp": ts,
                "kind": kind,
                "title": title,
                "detail": detail,
                "severity": severity,
                "incident_id": incident_id,
            }
        )
        del self.timeline[:-MAX_TIMELINE]

    def _set_status(self, asset_id: str, status: str, ts: str,
                    incident_id: str | None = None) -> None:
        asset = self.assets.get(asset_id)
        if asset is None:
            return
        asset["status"] = status
        asset["updated_at"] = ts
        if incident_id is not None or status == "online":
            asset["incident_id"] = incident_id

    def _incident(self, incident_id: str) -> dict[str, Any]:
        try:
            return self.incidents[incident_id]
        except KeyError as exc:
            raise KeyError(f"Unknown incident '{incident_id}'") from exc

    @staticmethod
    def _require_stage(incident: Mapping[str, Any], allowed: tuple[str, ...], action: str) -> None:
        if incident["stage"] not in allowed:
            raise ValueError(
                f"Cannot {action} incident {incident['incident_id']} in stage "
                f"'{incident['stage']}' (expected one of: {', '.join(allowed)})"
            )

    # -------------------------------------------------------------- continuity
    def effective_availability(self) -> dict[str, float]:
        """Own availability, reduced when something the asset depends on is down.

        A fully unavailable dependency halves the dependent asset's service.
        """
        cache: dict[str, float] = {}

        def resolve(asset_id: str, path: tuple[str, ...] = ()) -> float:
            if asset_id in cache:
                return cache[asset_id]
            asset = self.assets[asset_id]
            own = AVAILABILITY.get(asset["status"], 0.5)
            deps = [d for d in asset["depends_on"] if d in self.assets and d not in path]
            if deps:
                weakest = min(resolve(d, path + (asset_id,)) for d in deps)
                own = min(own, 0.5 + 0.5 * weakest)
            cache[asset_id] = own
            return own

        return {asset_id: resolve(asset_id) for asset_id in self.assets}

    def continuity(self) -> float:
        effective = self.effective_availability()
        total = sum(asset["weight"] for asset in self.assets.values())
        if not total:
            return 100.0
        delivered = sum(asset["weight"] * effective[a_id] for a_id, asset in self.assets.items())
        return round(100.0 * delivered / total, 1)

    # ----------------------------------------------------------------- ingest
    def ingest_event(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            event = normalize_event(raw)
            ts = event["timestamp"] or utc_now()
            event["timestamp"] = ts
            self.events.append(event)
            del self.events[:-MAX_EVENTS]

            asset = self.assets.get(event["asset_id"])
            if asset is not None and asset["status"] not in INCIDENT_STATUSES:
                if event["status"] in ("online", "degraded"):
                    self._set_status(event["asset_id"], event["status"], ts)

            if severity_rank(event["severity"]) >= severity_rank("medium"):
                self._log(ts, "event", f"{event['event_type']} on {event['asset_id']}",
                          severity=event["severity"], detail=event["message"])
            self._touch(ts)
            return event

    def _first_signal(self, assets: list[str], detected_at: str) -> str:
        """Earliest non-routine event about these assets (time-to-detect start)."""
        detected = parse_ts(detected_at)
        candidates = [
            e["timestamp"]
            for e in self.events
            if (e["asset_id"] in assets or e["source_id"] in assets)
            and severity_rank(e["severity"]) >= severity_rank("medium")
            and (detected is None or parse_ts(e["timestamp"]) <= detected)
        ]
        return min(candidates, key=parse_ts) if candidates else detected_at

    def ingest_incident(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            data = normalize_incident(raw)
            ts = data["timestamp"] or utc_now()
            incident_id = data["incident_id"]
            if incident_id in self.incidents:
                # Detection may resend an incident with more evidence; merge it.
                incident = self.incidents[incident_id]
                for asset_id in data["assets"]:
                    if asset_id not in incident["assets"]:
                        incident["assets"].append(asset_id)
                        self._set_status(asset_id, "compromised", ts, incident_id)
                incident["evidence"].update(data["evidence"])
                if severity_rank(data["severity"]) > severity_rank(incident["severity"]):
                    incident["severity"] = data["severity"]
                self._touch(ts)
                return incident

            incident = {
                **data,
                "stage": "detected",
                "times": {
                    "first_signal": self._first_signal(data["assets"], ts),
                    "detected": ts,
                    "assessed": None,
                    "approved": None,
                    "contained": None,
                    "recovering": None,
                    "recovered": None,
                },
                "recommendation": None,
                "approved_by": None,
            }
            self.incidents[incident_id] = incident
            for asset_id in data["assets"]:
                self._set_status(asset_id, "compromised", ts, incident_id)
            self._log(ts, "detect", f"{incident_id}: {data['attack_type']} detected",
                      severity=data["severity"], incident_id=incident_id,
                      detail=f"Assets: {', '.join(data['assets'])}")
            self._touch(ts)
            return incident

    def ingest_recommendation(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            data = normalize_response(raw)
            incident = self._incident(data["incident_id"])
            self._require_stage(incident, ("detected", "awaiting_approval"), "assess")
            ts = data["timestamp"] or utc_now()
            incident["recommendation"] = {"actions": data["actions"],
                                          "recovery_plan": data["recovery_plan"]}
            incident["stage"] = "awaiting_approval"
            incident["times"]["assessed"] = ts
            summary = "; ".join(f"{a['asset_id']}: {a['action']}" for a in data["actions"])
            self._log(ts, "assess", f"{incident['incident_id']}: response recommended",
                      severity=incident["severity"], incident_id=incident["incident_id"],
                      detail=summary)
            self._touch(ts)
            return incident

    # ------------------------------------------------------------- lifecycle
    def approve(self, incident_id: str, operator: str = "operator",
                ts: str | None = None) -> dict[str, Any]:
        with self._lock:
            incident = self._incident(incident_id)
            self._require_stage(incident, ("detected", "awaiting_approval"), "approve")
            ts = ts or utc_now()
            incident["stage"] = "approved"
            incident["approved_by"] = operator
            incident["times"]["approved"] = ts
            self._log(ts, "approve", f"{incident_id}: containment approved by {operator}",
                      severity=incident["severity"], incident_id=incident_id)
            self._touch(ts)
            return incident

    def _action_assets(self, incident: Mapping[str, Any]) -> list[str]:
        """Assets touched by containment: incident assets plus recommended ones."""
        assets = list(incident["assets"])
        for action in (incident["recommendation"] or {}).get("actions", []):
            if action["asset_id"] not in assets:
                assets.append(action["asset_id"])
        return assets

    def contain(self, incident_id: str, ts: str | None = None) -> dict[str, Any]:
        with self._lock:
            incident = self._incident(incident_id)
            self._require_stage(incident, ("approved",), "contain")
            ts = ts or utc_now()
            for asset_id in self._action_assets(incident):
                self._set_status(asset_id, "isolated", ts, incident_id)
            incident["stage"] = "contained"
            incident["times"]["contained"] = ts
            self._log(ts, "contain", f"{incident_id}: containment executed",
                      severity=incident["severity"], incident_id=incident_id,
                      detail=f"Isolated: {', '.join(self._action_assets(incident))}")
            self._touch(ts)
            return incident

    def start_recovery(self, incident_id: str, ts: str | None = None) -> dict[str, Any]:
        with self._lock:
            incident = self._incident(incident_id)
            self._require_stage(incident, ("contained",), "start recovery for")
            ts = ts or utc_now()
            for asset_id in self._action_assets(incident):
                self._set_status(asset_id, "recovering", ts, incident_id)
            incident["stage"] = "recovering"
            incident["times"]["recovering"] = ts
            self._log(ts, "recover", f"{incident_id}: recovery started",
                      severity="medium", incident_id=incident_id)
            self._touch(ts)
            return incident

    def complete_recovery(self, incident_id: str, ts: str | None = None) -> dict[str, Any]:
        with self._lock:
            incident = self._incident(incident_id)
            self._require_stage(incident, ("recovering",), "complete recovery for")
            ts = ts or utc_now()
            for asset_id in self._action_assets(incident):
                self._set_status(asset_id, "online", ts)
            incident["stage"] = "recovered"
            incident["times"]["recovered"] = ts
            self._log(ts, "recovered", f"{incident_id}: services restored and verified",
                      severity="low", incident_id=incident_id)
            self._touch(ts)
            return incident

    # --------------------------------------------------------------- snapshot
    @staticmethod
    def metrics(incident: Mapping[str, Any]) -> dict[str, float | None]:
        t = incident["times"]
        return {
            "time_to_detect": seconds_between(t["first_signal"], t["detected"]),
            "time_to_contain": seconds_between(t["detected"], t["contained"]),
            "time_to_recover": seconds_between(t["detected"], t["recovered"]),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            effective = self.effective_availability()
            assets = []
            for asset_id, asset in self.assets.items():
                own = AVAILABILITY.get(asset["status"], 0.5)
                impacted_by = [
                    d for d in asset["depends_on"]
                    if d in self.assets and self.assets[d]["status"] != "online"
                ]
                assets.append(
                    {
                        **asset,
                        "availability": round(effective[asset_id], 2),
                        "impacted_by": impacted_by if effective[asset_id] < own else [],
                    }
                )
            incidents = [
                {**incident, "metrics": self.metrics(incident)}
                for incident in self.incidents.values()
            ]
            incidents.sort(key=lambda i: (i["stage"] == "recovered",
                                          -severity_rank(i["severity"])))
            return {
                "version": self.version,
                "continuity": self.continuity(),
                "continuity_history": list(self.continuity_history),
                "assets": assets,
                "incidents": incidents,
                "timeline": list(reversed(self.timeline)),
                "events": list(reversed(self.events[-50:])),
            }
