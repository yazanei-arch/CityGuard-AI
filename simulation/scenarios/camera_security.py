"""Scenario: camera-security — stream loss plus a rejected config-change log."""

from __future__ import annotations

from datetime import datetime
from typing import List, Sequence

from simulation.events import Event
from simulation.scenarios.camera_fault import OPERATIONAL_STEPS
from simulation.scenarios.common import Step, build_events

# Same operational timeline as camera-fault; insert auth denial near the loss.
SECURITY_STEP: Step = (
    5,
    "video-server-01",
    "cam-01",
    "config_change_denied",
    "high",
    "unknown",
    "Video server rejected a configuration-change request for cam-01 due to insufficient authorization.",
)


def _merge_security_steps() -> tuple[Step, ...]:
    steps: list[Step] = []
    inserted = False
    for step in OPERATIONAL_STEPS:
        offset = step[0]
        event_type = step[3]
        # Place the auth denial immediately before stream_lost at the same offset.
        if not inserted and offset == 5 and event_type == "stream_lost":
            steps.append(SECURITY_STEP)
            inserted = True
        steps.append(step)
    if not inserted:
        steps.append(SECURITY_STEP)
    return tuple(steps)


SCENARIO_STEPS: Sequence[Step] = _merge_security_steps()


def generate_events(start_time: datetime | None = None) -> List[Event]:
    """Return camera-security: operational fault sequence plus auth denial."""
    return build_events(SCENARIO_STEPS, start_time=start_time)
