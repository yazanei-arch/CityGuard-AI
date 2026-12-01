"""Scenario registry for CLI and programmatic selection."""

from __future__ import annotations

from datetime import datetime
from typing import Callable, Dict, List

from simulation.events import Event
from simulation.scenarios import (
    camera_fault,
    camera_security,
    camera_stream_disruption,
    multi_service,
)

ScenarioGenerator = Callable[[datetime | None], List[Event]]

DEFAULT_SCENARIO = "camera-stream-disruption"

SCENARIO_GENERATORS: Dict[str, ScenarioGenerator] = {
    DEFAULT_SCENARIO: camera_stream_disruption.generate_events,
    "camera-fault": camera_fault.generate_events,
    "camera-security": camera_security.generate_events,
    "multi-service": multi_service.generate_events,
}


def list_scenarios() -> list[str]:
    return sorted(SCENARIO_GENERATORS.keys())


def generate_scenario_events(
    scenario: str = DEFAULT_SCENARIO,
    start_time: datetime | None = None,
) -> List[Event]:
    """Return events for the named scenario."""
    try:
        generator = SCENARIO_GENERATORS[scenario]
    except KeyError as exc:
        known = ", ".join(list_scenarios())
        raise ValueError(f"Unknown scenario '{scenario}'. Choose one of: {known}") from exc
    return generator(start_time)
