import time
from datetime import datetime, timezone

import pytest

from dashboard.replay import ReplayRunner, build_steps, scenario_names
from dashboard.state import DashboardState

START = datetime(2026, 12, 1, 10, 5, 0, tzinfo=timezone.utc)


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_scenarios_include_city_attack_and_simulator_ones():
    names = scenario_names()
    assert "city-attack" in names
    assert "sim:multi-service" in names
    with pytest.raises(ValueError):
        build_steps("nope")


def test_city_attack_steps_are_ordered_and_use_real_simulator_events():
    steps = build_steps("city-attack")
    offsets = [step.offset for step in steps]
    assert offsets == sorted(offsets)
    assert any(s.payload.get("event_id", "").startswith("sim-") for s in steps)
    assert {s.incident_id for s in steps if s.kind == "incident"} == {"INC-001", "INC-002"}


def test_auto_replay_runs_full_lifecycle():
    state = DashboardState()
    runner = ReplayRunner(state, speed=2000, auto_approve=True, start=START)
    runner.run()

    assert runner.finished and runner.error is None
    assert {i["stage"] for i in state.incidents.values()} == {"recovered"}
    assert state.continuity() == 100.0
    assert min(point["score"] for point in state.continuity_history) < 80

    incident = state.incidents["INC-001"]
    assert incident["assets"] == ["srv-auth-01", "srv-db-01", "srv-bkp-01"]
    assert incident["times"]["detected"] == "2026-12-01T10:05:52Z"
    assert incident["times"]["first_signal"] == "2026-12-01T10:05:20Z"
    assert state.metrics(incident)["time_to_detect"] == 32.0


def test_interactive_replay_waits_for_operator_approval():
    state = DashboardState()
    runner = ReplayRunner(state, speed=200, auto_approve=False, start=START)
    runner.start_background()
    try:
        assert wait_for(lambda: runner.waiting_for == "INC-001")
        assert state.incidents["INC-001"]["stage"] == "awaiting_approval"
        time.sleep(0.05)
        assert state.incidents["INC-001"]["stage"] == "awaiting_approval"

        state.approve("INC-001", operator="tester", ts=runner.now_ts())
        assert wait_for(lambda: state.incidents["INC-001"]["stage"] in ("contained", "recovering", "recovered"))

        assert wait_for(lambda: runner.waiting_for == "INC-002")
        state.approve("INC-002", operator="tester", ts=runner.now_ts())
        assert wait_for(lambda: runner.finished)
    finally:
        runner.stop()
    assert state.incidents["INC-001"]["approved_by"] == "tester"
    assert {i["stage"] for i in state.incidents.values()} == {"recovered"}


def test_stop_halts_replay():
    state = DashboardState()
    runner = ReplayRunner(state, speed=1, auto_approve=True, start=START)
    runner.start_background()
    runner.stop()
    assert not runner.running
    assert not runner.finished


def test_invalid_speed_rejected():
    with pytest.raises(ValueError):
        ReplayRunner(DashboardState(), speed=0)
