"""Built-in simulation scenarios."""

from simulation.scenarios.camera_stream_disruption import generate_events
from simulation.scenarios.registry import (
    DEFAULT_SCENARIO,
    generate_scenario_events,
    list_scenarios,
)

__all__ = [
    "DEFAULT_SCENARIO",
    "generate_events",
    "generate_scenario_events",
    "list_scenarios",
]
