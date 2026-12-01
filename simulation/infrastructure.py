"""Synthetic infrastructure map for multi-service correlation demos.

Team 2 can use segment membership (not only timestamp proximity) when
correlating camera and traffic reports that share a network segment.
"""

from __future__ import annotations

from typing import Mapping

# Shared downtown access segment used by video and traffic services.
SEGMENT_DOWNTOWN_A = "seg-downtown-a"

SEGMENT_MEMBERS: Mapping[str, tuple[str, ...]] = {
    SEGMENT_DOWNTOWN_A: (
        "cam-01",
        "cam-02",
        "video-server-01",
        "traffic-controller-01",
        "traffic-mgmt-01",
        "network-monitor-01",
    ),
}

ASSET_SEGMENT: Mapping[str, str] = {
    asset_id: segment_id
    for segment_id, members in SEGMENT_MEMBERS.items()
    for asset_id in members
}
