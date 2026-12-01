"""Scenario: multi-service — cameras plus traffic controller on a shared segment."""

from __future__ import annotations

from datetime import datetime
from typing import List, Sequence

from simulation.events import Event
from simulation.infrastructure import SEGMENT_DOWNTOWN_A
from simulation.scenarios.camera_security import SCENARIO_STEPS as CAMERA_SECURITY_STEPS
from simulation.scenarios.common import Step, build_events

# Extra traffic / network reports interleaved with the camera-security timeline.
# Camera operational offsets for loss (4) and restore (7) stay unchanged.
TRAFFIC_AND_NETWORK_STEPS: Sequence[Step] = (
    (
        1,
        "traffic-controller-01",
        "traffic-mgmt-01",
        "link_ok",
        "info",
        "operational",
        "Traffic controller reported healthy communication with its management system.",
    ),
    (
        4,
        "traffic-controller-01",
        "traffic-mgmt-01",
        "link_lost",
        "warning",
        "degraded",
        "Traffic controller lost communication with its management system and continues in local backup mode.",
    ),
    (
        5,
        "network-monitor-01",
        SEGMENT_DOWNTOWN_A,
        "network_anomaly",
        "high",
        "degraded",
        f"Network monitor reported an anomaly on shared segment {SEGMENT_DOWNTOWN_A}.",
    ),
    (
        7,
        "traffic-controller-01",
        "traffic-mgmt-01",
        "link_restored",
        "info",
        "operational",
        "Traffic controller reported restored communication with its management system.",
    ),
)


def _merge_by_offset(primary: Sequence[Step], extra: Sequence[Step]) -> tuple[Step, ...]:
    """Merge timelines by relative offset; extras at equal offset come first."""
    merged: list[Step] = []
    primary_list = list(primary)
    extra_list = sorted(extra, key=lambda step: step[0])
    primary_index = 0
    extra_index = 0

    while primary_index < len(primary_list) or extra_index < len(extra_list):
        if primary_index >= len(primary_list):
            merged.append(extra_list[extra_index])
            extra_index += 1
            continue
        if extra_index >= len(extra_list):
            merged.append(primary_list[primary_index])
            primary_index += 1
            continue

        primary_offset = primary_list[primary_index][0]
        extra_offset = extra_list[extra_index][0]
        # Emit extras first when offsets collide so service overlap is visible
        # before the matching camera/video report at the same second.
        if extra_offset <= primary_offset:
            merged.append(extra_list[extra_index])
            extra_index += 1
        else:
            merged.append(primary_list[primary_index])
            primary_index += 1

    return tuple(merged)


SCENARIO_STEPS: Sequence[Step] = _merge_by_offset(
    CAMERA_SECURITY_STEPS,
    TRAFFIC_AND_NETWORK_STEPS,
)


def generate_events(start_time: datetime | None = None) -> List[Event]:
    """Return the combined camera + traffic multi-service scenario."""
    return build_events(SCENARIO_STEPS, start_time=start_time)
