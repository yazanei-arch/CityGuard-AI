"""Scenario: single-camera stream disruption with a synthetic server alert.

This is the original Team 1 demo scenario and remains the CLI default.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, List, Sequence

from simulation.events import Event
from simulation.scenarios.common import DEFAULT_START, Step, build_events

# Re-export for existing imports/tests.
__all__ = ["DEFAULT_START", "SCENARIO_STEPS", "generate_events", "iter_event_dicts"]

# Fixed timeline: (offset_seconds, source_id, asset_id, event_type, severity,
# service_status, message)
SCENARIO_STEPS: Sequence[Step] = (
    (
        0,
        "cam-01",
        "cam-01",
        "stream_active",
        "info",
        "operational",
        "Camera cam-01 reported an active outbound stream.",
    ),
    (
        1,
        "cam-02",
        "cam-02",
        "stream_active",
        "info",
        "operational",
        "Camera cam-02 reported an active outbound stream.",
    ),
    (
        2,
        "video-server-01",
        "cam-01",
        "stream_received",
        "info",
        "operational",
        "Video server confirmed stream reception from cam-01.",
    ),
    (
        3,
        "video-server-01",
        "cam-02",
        "stream_received",
        "info",
        "operational",
        "Video server confirmed stream reception from cam-02.",
    ),
    (
        4,
        "cam-01",
        "cam-01",
        "stream_stopped",
        "warning",
        "degraded",
        "Camera cam-01 reported that its outbound stream stopped.",
    ),
    (
        5,
        "video-server-01",
        "cam-01",
        "security_alert",
        "high",
        "unknown",
        "Video server reported a security alert associated with cam-01.",
    ),
    (
        6,
        "video-server-01",
        "cam-02",
        "stream_received",
        "info",
        "operational",
        "Video server confirmed continued stream reception from cam-02.",
    ),
    (
        7,
        "cam-01",
        "cam-01",
        "stream_restored",
        "info",
        "operational",
        "Camera cam-01 reported that its outbound stream was restored.",
    ),
    (
        8,
        "video-server-01",
        "cam-01",
        "stream_received",
        "info",
        "operational",
        "Video server confirmed stream reception from cam-01 after restore.",
    ),
)


def generate_events(
    start_time: datetime | None = None,
) -> List[Event]:
    """Return the original camera stream disruption scenario."""
    return build_events(SCENARIO_STEPS, start_time=start_time)


def iter_event_dicts(start_time: datetime | None = None) -> Iterable[dict]:
    """Yield scenario events as plain dictionaries in timeline order."""
    for event in generate_events(start_time=start_time):
        yield event.to_dict()
