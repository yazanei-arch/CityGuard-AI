"""Dashboard backend (Team 4).

Other teams push data here, the dashboard page reads ``/api/state``, and the
operator approves containment from the page.

Run:  python -m dashboard            (http://localhost:8004)
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from dashboard.integrations import IntegrationError, ResponseClient
from dashboard.replay import DEFAULT_SCENARIO, ReplayRunner, scenario_names
from dashboard.state import DashboardState

DEFAULT_PORT = 8004
STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="CityGuard AI - Dashboard", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

state = DashboardState()
_replay_lock = threading.Lock()
_replay: ReplayRunner | None = None
# Team 3 connector; None unless CITYGUARD_RESPONSE_URL is set.
response_client: ResponseClient | None = ResponseClient.from_env()


# ------------------------------------------------------------------ models
class ApproveRequest(BaseModel):
    operator: str = Field(default="operator", min_length=1, max_length=64)


class ReplayRequest(BaseModel):
    scenario: str = DEFAULT_SCENARIO
    speed: float = Field(default=1.0, gt=0, le=1000)
    auto_approve: bool = False
    reset: bool = True


# ----------------------------------------------------------------- helpers
def _current_ts() -> str | None:
    """Use the scenario clock while a replay is running, else wall-clock time."""
    if _replay is not None and _replay.running:
        return _replay.now_ts()
    return None


def _call(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc).strip("'\"")) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _as_list(payload: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    items = payload if isinstance(payload, list) else [payload]
    if not items:
        raise HTTPException(status_code=400, detail="Empty payload")
    return items


def _require(item: dict[str, Any], *fields: str) -> None:
    missing = [name for name in fields if not item.get(name)]
    if missing:
        raise HTTPException(status_code=422, detail=f"Missing field(s): {', '.join(missing)}")


def _live_client() -> ResponseClient | None:
    """Team 3 is only called for live data, never during a replay."""
    if response_client is None or (_replay is not None and _replay.running):
        return None
    return response_client


def _auto_assess(incident_id: str) -> None:
    """Ask Team 3 for a recommendation for a new live incident (background)."""
    client = _live_client()
    if client is None:
        return
    incident = state.incidents.get(incident_id)
    if incident is None or incident["stage"] != "detected":
        return
    try:
        recommendation = client.evaluate(incident)
        state.ingest_recommendation(recommendation)
    except (IntegrationError, KeyError, ValueError):
        pass  # the error is visible in /api/state -> integrations


def _stop_replay() -> None:
    global _replay
    if _replay is not None:
        _replay.stop()
        _replay = None


# ------------------------------------------------------------------ routes
@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "team": "Dashboard"}


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    snapshot = state.snapshot()
    snapshot["replay"] = _replay.status() if _replay is not None else None
    snapshot["integrations"] = {
        "response": response_client.status() if response_client is not None else None,
    }
    return snapshot


@app.get("/api/scenarios")
def get_scenarios() -> dict[str, Any]:
    return {"default": DEFAULT_SCENARIO, "scenarios": scenario_names()}


@app.post("/api/ingest/event")
def ingest_event(payload: dict[str, Any] | list[dict[str, Any]] = Body(...)) -> dict[str, int]:
    """Team 1: one simulator event or a list of them."""
    items = _as_list(payload)
    for item in items:
        _require(item, "event_id", "asset_id", "event_type")
    for item in items:
        state.ingest_event(item)
    return {"accepted": len(items)}


@app.post("/api/ingest/incident")
def ingest_incident(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Team 2: a detected incident (``asset_id`` or ``affected_assets``)."""
    _require(payload, "incident_id")
    if not payload.get("asset_id") and not payload.get("affected_assets"):
        raise HTTPException(status_code=422, detail="Incident needs asset_id or affected_assets")
    is_new = str(payload["incident_id"]) not in state.incidents
    incident = _call(state.ingest_incident, payload)
    if is_new and _live_client() is not None:
        threading.Thread(target=_auto_assess, args=(incident["incident_id"],), daemon=True).start()
    return {"incident_id": incident["incident_id"], "stage": incident["stage"]}


@app.post("/api/ingest/recommendation")
def ingest_recommendation(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Team 3: containment recommendation for a known incident."""
    _require(payload, "incident_id")
    incident = _call(state.ingest_recommendation, payload)
    return {"incident_id": incident["incident_id"], "stage": incident["stage"]}


@app.post("/api/incidents/{incident_id}/approve")
def approve(incident_id: str, request: ApproveRequest | None = None) -> dict[str, Any]:
    operator = request.operator if request else "operator"
    incident = _call(state.approve, incident_id, operator=operator, ts=_current_ts())
    result: dict[str, Any] = {"incident_id": incident_id, "stage": incident["stage"]}
    client = _live_client()
    if client is not None:
        # Approval -> Team 3 executes containment -> we record it as contained.
        try:
            client.contain(state.action_assets(incident))
            incident = _call(state.contain, incident_id)
            result["stage"] = incident["stage"]
            result["forwarded"] = True
        except IntegrationError as exc:
            result["forwarded"] = False
            result["forward_error"] = str(exc)
    return result


@app.post("/api/incidents/{incident_id}/contain")
def contain(incident_id: str) -> dict[str, Any]:
    """Report that containment was executed (Team 3 or operator)."""
    incident = _call(state.contain, incident_id, ts=_current_ts())
    return {"incident_id": incident_id, "stage": incident["stage"]}


@app.post("/api/incidents/{incident_id}/recover/start")
def recover_start(incident_id: str) -> dict[str, Any]:
    client = _live_client()
    if client is not None:
        incident = state.incidents.get(incident_id)
        if incident is not None and incident["stage"] == "contained":
            try:
                client.recover(state.action_assets(incident))
            except IntegrationError as exc:
                raise HTTPException(status_code=502, detail=str(exc)) from exc
    incident = _call(state.start_recovery, incident_id, ts=_current_ts())
    return {"incident_id": incident_id, "stage": incident["stage"]}


@app.post("/api/incidents/{incident_id}/recover/complete")
def recover_complete(incident_id: str) -> dict[str, Any]:
    incident = _call(state.complete_recovery, incident_id, ts=_current_ts())
    return {"incident_id": incident_id, "stage": incident["stage"]}


@app.post("/api/replay/start")
def replay_start(request: ReplayRequest | None = None) -> dict[str, Any]:
    global _replay
    request = request or ReplayRequest()
    if request.scenario not in scenario_names():
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{request.scenario}'")
    with _replay_lock:
        _stop_replay()
        if request.reset:
            state.reset()
        _replay = ReplayRunner(state, request.scenario, speed=request.speed,
                               auto_approve=request.auto_approve)
        _replay.start_background()
        return _replay.status()


@app.post("/api/replay/stop")
def replay_stop() -> dict[str, bool]:
    with _replay_lock:
        _stop_replay()
    return {"stopped": True}


@app.post("/api/reset")
def reset() -> dict[str, bool]:
    with _replay_lock:
        _stop_replay()
        state.reset()
    return {"reset": True}
