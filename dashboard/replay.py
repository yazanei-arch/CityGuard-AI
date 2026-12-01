"""Scripted demo scenarios that drive the dashboard without other services.

The main scenario follows the hackathon challenge: unusual network activity
downtown (real Team 1 simulator events), then a credential attack that moves
from the authentication server to the database and the backup server. The
incidents and recommendations use the Team 2 / Team 3 formats, so the same
code paths handle replayed and live data.

Replay time is a scenario clock: in interactive mode the clock keeps running
while the operator decides, so a slow approval shows up as a slower
time-to-contain.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dashboard.state import DashboardState
from simulation import generate_scenario_events, list_scenarios

ATTACKER = "203.0.113.47"
STOLEN_USER = "u-clerk-117"


@dataclass(frozen=True)
class Step:
    offset: float          # seconds from scenario start
    kind: str              # event | incident | recommendation | approve | contain | recover_start | recover_done
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def incident_id(self) -> str | None:
        return self.payload.get("incident_id")


def _server_event(offset: float, event_id: str, asset: str, event_type: str,
                  severity: str, status: str, message: str) -> Step:
    """Server log in the simulator event format (Team 2 requested these logs)."""
    return Step(offset, "event", {
        "event_id": event_id,
        "source_id": asset,
        "asset_id": asset,
        "event_type": event_type,
        "severity": severity,
        "service_status": status,
        "message": message,
    })


def _lifecycle(incident_id: str, approve_at: float) -> list[Step]:
    return [
        Step(approve_at, "approve", {"incident_id": incident_id}),
        Step(approve_at + 5, "contain", {"incident_id": incident_id}),
        Step(approve_at + 35, "recover_start", {"incident_id": incident_id}),
        Step(approve_at + 75, "recover_done", {"incident_id": incident_id}),
    ]


def simulator_steps(scenario: str, offset: float = 0.0) -> list[Step]:
    """Turn a Team 1 simulator scenario into replay steps (keeps its timing)."""
    events = generate_scenario_events(scenario)
    if not events:
        return []
    first = datetime.fromisoformat(events[0].timestamp.replace("Z", "+00:00"))
    steps = []
    for event in events:
        moment = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        payload = event.to_dict()
        payload["event_id"] = f"sim-{payload['event_id']}"
        steps.append(Step(offset + (moment - first).total_seconds(), "event", payload))
    return steps


def city_attack_steps() -> list[Step]:
    steps = simulator_steps("multi-service", offset=0)

    steps += [
        Step(6, "incident", {
            "incident_id": "INC-002",
            "affected_assets": ["cam-01", "video-server-01", "traffic-controller-01"],
            "attack_type": "unauthorized_config_change",
            "confidence": 0.81,
            "severity": "high",
            "evidence": {
                "correlated_alerts": 4,
                "shared_segment": "seg-downtown-a",
                "signals": ["network_anomaly", "config_change_denied", "stream_lost", "link_lost"],
            },
            "status": "detected",
        }),
        _server_event(20, "srv-001", "SRV-AUTH-01", "login_failed", "warning", "operational",
                      f"5 failed logins for {STOLEN_USER} from {ATTACKER}."),
        _server_event(24, "srv-002", "SRV-AUTH-01", "login_failed", "warning", "operational",
                      f"12 more failed logins for {STOLEN_USER} from {ATTACKER}."),
        _server_event(30, "srv-003", "SRV-AUTH-01", "login_success", "high", "degraded",
                      f"Successful login for {STOLEN_USER} from {ATTACKER} after repeated failures."),
        _server_event(40, "srv-004", "SRV-DB-01", "bulk_read", "high", "degraded",
                      f"{STOLEN_USER} read 48,210 resident records (2.3 GB) - 40x the daily baseline."),
        _server_event(48, "srv-005", "SRV-BKP-01", "backup_delete_attempt", "high", "degraded",
                      f"{STOLEN_USER} tried to delete 3 nightly backup sets without authorization."),
        Step(52, "incident", {
            "incident_id": "INC-001",
            "affected_assets": ["AUTH-001", "DB-001", "BKP-001"],
            "attack_type": "credential_compromise_lateral_movement",
            "confidence": 0.93,
            "severity": "critical",
            "evidence": {
                "correlated_alerts": 7,
                "shared_source": ATTACKER,
                "shared_user": STOLEN_USER,
                "chain": "brute force -> login -> bulk DB read -> backup deletion",
            },
            "status": "detected",
        }),
        Step(60, "recommendation", {
            "incident_id": "INC-002",
            "containment_actions": [
                {"asset_id": "cam-01", "action": "Lock device configuration and rotate camera credentials",
                 "trade_off": "cam-01 offline during credential rotation", "priority": "IMMEDIATE"},
                {"asset_id": "video-server-01", "action": "Block config API from seg-downtown-a",
                 "trade_off": "Remote camera management paused", "priority": "IMMEDIATE"},
                {"asset_id": "traffic-controller-01", "action": "Keep controller in local backup mode",
                 "trade_off": "No central timing changes for downtown lights", "priority": "IMMEDIATE"},
            ],
            "recovery_plan": [
                {"asset_id": "cam-01", "steps": ["Verify firmware hash", "Re-enable stream"]},
                {"asset_id": "traffic-controller-01", "steps": ["Re-establish signed link", "Resume central control"]},
            ],
        }),
        Step(65, "recommendation", {
            "incident_id": "INC-001",
            "containment_actions": [
                {"asset_id": "SRV-AUTH-01", "action": "Revoke sessions of u-clerk-117, block 203.0.113.47",
                 "trade_off": "No new staff logins for ~2 minutes; field services continue", "priority": "IMMEDIATE"},
                {"asset_id": "SRV-DB-01", "action": "Switch database to read-only",
                 "trade_off": "Resident record updates are delayed", "priority": "IMMEDIATE"},
                {"asset_id": "SRV-BKP-01", "action": "Logical air-gap of backup server",
                 "trade_off": "No new backups until reconnected; protects restore points", "priority": "IMMEDIATE"},
            ],
            "recovery_plan": [
                {"asset_id": "SRV-AUTH-01", "steps": ["Reset credentials", "Enforce MFA"]},
                {"asset_id": "SRV-DB-01", "steps": ["Verify data integrity", "Restore write access"]},
                {"asset_id": "SRV-BKP-01", "steps": ["Verify backup hashes", "Reconnect"]},
            ],
        }),
    ]
    steps += _lifecycle("INC-001", approve_at=75)
    steps += _lifecycle("INC-002", approve_at=80)
    return sorted(steps, key=lambda step: step.offset)


SCENARIOS: dict[str, Callable[[], list[Step]]] = {
    "city-attack": city_attack_steps,
}
for _name in list_scenarios():
    SCENARIOS[f"sim:{_name}"] = lambda _n=_name: simulator_steps(_n)

DEFAULT_SCENARIO = "city-attack"


def scenario_names() -> list[str]:
    return list(SCENARIOS)


def build_steps(name: str) -> list[Step]:
    try:
        return SCENARIOS[name]()
    except KeyError as exc:
        raise ValueError(f"Unknown scenario '{name}'. Choose one of: {', '.join(SCENARIOS)}") from exc


def _fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReplayRunner:
    """Plays steps into a DashboardState, in a background thread or inline."""

    def __init__(self, state: DashboardState, scenario: str = DEFAULT_SCENARIO, *,
                 speed: float = 1.0, auto_approve: bool = False,
                 start: datetime | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if speed <= 0:
            raise ValueError("speed must be positive")
        self.state = state
        self.scenario = scenario
        self.steps = build_steps(scenario)
        self.speed = speed
        self.auto_approve = auto_approve
        self.start = start or datetime.now(timezone.utc).replace(microsecond=0)
        self._clock = clock
        self._t0: float | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.position = 0
        self.waiting_for: str | None = None
        self.finished = False
        self.error: str | None = None

    # -- scenario clock
    def scenario_seconds(self) -> float:
        if self._t0 is None:
            return 0.0
        return (self._clock() - self._t0) * self.speed

    def now_ts(self) -> str:
        return _fmt(self.start + timedelta(seconds=self.scenario_seconds()))

    def _ts(self, seconds: float) -> str:
        return _fmt(self.start + timedelta(seconds=seconds))

    # -- control
    def start_background(self) -> None:
        self._thread = threading.Thread(target=self.run, name="dashboard-replay", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "running": self.running,
            "finished": self.finished,
            "speed": self.speed,
            "auto_approve": self.auto_approve,
            "step": self.position,
            "total_steps": len(self.steps),
            "waiting_for_approval": self.waiting_for,
            "scenario_time": self.now_ts(),
            "error": self.error,
        }

    def _wait_until(self, seconds: float) -> bool:
        while not self._stop.is_set():
            remaining = (seconds - self.scenario_seconds()) / self.speed
            if remaining <= 0:
                return True
            self._stop.wait(min(remaining, 0.1))
        return False

    def _awaiting_operator(self, incident_id: str) -> bool:
        incident = self.state.incidents.get(incident_id)
        return incident is not None and incident["stage"] in ("detected", "awaiting_approval")

    # -- main loop
    def run(self) -> None:
        self._t0 = self._clock()
        shift = 0.0
        try:
            for index, step in enumerate(self.steps):
                self.position = index
                target = step.offset + shift
                if not self._wait_until(target):
                    return
                if step.kind == "approve" and not self.auto_approve:
                    # Interactive: the operator approves from the dashboard.
                    self.waiting_for = step.incident_id
                    while self._awaiting_operator(step.incident_id) and not self._stop.is_set():
                        self._stop.wait(0.1)
                    self.waiting_for = None
                    if self._stop.is_set():
                        return
                    shift += max(0.0, self.scenario_seconds() - target)
                    continue
                self._apply(step, self._ts(target))
            self.position = len(self.steps)
            self.finished = True
        except Exception as exc:  # surface replay errors in the UI instead of dying silently
            self.error = f"{type(exc).__name__}: {exc}"

    def _apply(self, step: Step, ts: str) -> None:
        # Replayed data is always stamped with the scenario clock so every
        # timestamp on screen (and every metric) uses the same time base.
        payload = {**step.payload, "timestamp": ts}
        if step.kind == "event":
            self.state.ingest_event(payload)
        elif step.kind == "incident":
            self.state.ingest_incident(payload)
        elif step.kind == "recommendation":
            self.state.ingest_recommendation(payload)
        elif step.kind == "approve":
            self.state.approve(step.incident_id, operator="auto-approve", ts=ts)
        elif step.kind == "contain":
            self.state.contain(step.incident_id, ts=ts)
        elif step.kind == "recover_start":
            self.state.start_recovery(step.incident_id, ts=ts)
        elif step.kind == "recover_done":
            self.state.complete_recovery(step.incident_id, ts=ts)
        else:
            raise ValueError(f"Unknown step kind '{step.kind}'")
