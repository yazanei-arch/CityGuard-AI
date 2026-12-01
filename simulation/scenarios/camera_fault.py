"""Scenario: camera-fault — stream loss without a security signal."""

from __future__ import annotations

from datetime import datetime
from typing import List, Sequence

from simulation.events import Event
from simulation.scenarios.common import Step, build_events

# Shared operational camera/video timeline used by camera-security as well.
OPERATIONAL_STEPS: Sequence[Step] = (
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
        "stream_lost",
        "warning",
        "degraded",
        "Video server reported loss of stream reception from cam-01.",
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

SCENARIO_STEPS: Sequence[Step] = OPERATIONAL_STEPS


def generate_events(start_time: datetime | None = None) -> List[Event]:
    """Return the camera-fault scenario (no security/auth signal)."""
    return build_events(SCENARIO_STEPS, start_time=start_time)
