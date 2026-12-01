"""Tests for selectable camera-fault, camera-security, and multi-service scenarios."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from simulation.events import validate_event
from simulation.infrastructure import ASSET_SEGMENT, SEGMENT_DOWNTOWN_A, SEGMENT_MEMBERS
from simulation.scenarios.camera_fault import generate_events as generate_fault
from simulation.scenarios.camera_security import generate_events as generate_security
from simulation.scenarios.multi_service import generate_events as generate_multi
from simulation.scenarios.registry import DEFAULT_SCENARIO, generate_scenario_events

REPO_ROOT = Path(__file__).resolve().parents[1]

OPERATIONAL_TYPES = {
    "stream_active",
    "stream_received",
    "stream_stopped",
    "stream_lost",
    "stream_restored",
}


def _operational_fingerprint(events):
    return [
        (event.timestamp, event.source_id, event.asset_id, event.event_type)
        for event in events
        if event.event_type in OPERATIONAL_TYPES
    ]


def test_camera_fault_and_security_share_operational_sequence():
    fault = generate_fault()
    security = generate_security()

    assert _operational_fingerprint(fault) == _operational_fingerprint(security)
    assert not any(event.event_type == "config_change_denied" for event in fault)
    assert not any(event.event_type == "security_alert" for event in fault)

    denied = [event for event in security if event.event_type == "config_change_denied"]
    assert len(denied) == 1
    assert denied[0].source_id == "video-server-01"
    assert denied[0].asset_id == "cam-01"
    assert denied[0].severity == "high"
    assert denied[0].service_status == "unknown"

    stopped = next(event for event in security if event.event_type == "stream_stopped")
    lost = next(event for event in security if event.event_type == "stream_lost")
    stopped_ts = datetime.fromisoformat(stopped.timestamp.replace("Z", "+00:00"))
    denied_ts = datetime.fromisoformat(denied[0].timestamp.replace("Z", "+00:00"))
    lost_ts = datetime.fromisoformat(lost.timestamp.replace("Z", "+00:00"))
    assert (denied_ts - stopped_ts).total_seconds() == 1
    assert denied_ts == lost_ts


def test_camera_fault_contract_and_cam02_continuity():
    events = generate_fault()
    assert len(events) == 9
    for event in events:
        validate_event(event.to_dict())

    stopped_index = next(
        index for index, event in enumerate(events) if event.event_type == "stream_stopped"
    )
    restored_index = next(
        index for index, event in enumerate(events) if event.event_type == "stream_restored"
    )
    mid_window = events[stopped_index + 1 : restored_index]
    assert any(
        event.asset_id == "cam-02" and event.event_type == "stream_received"
        for event in mid_window
    )
    assert events[-2].event_type == "stream_restored"
    assert events[-1].source_id == "video-server-01"
    assert events[-1].event_type == "stream_received"


def test_multi_service_overlap_backup_and_recovery():
    events = generate_multi()
    for event in events:
        validate_event(event.to_dict())

    ids = [event.event_id for event in events]
    assert len(ids) == len(set(ids))
    timestamps = [
        datetime.fromisoformat(event.timestamp.replace("Z", "+00:00")) for event in events
    ]
    assert timestamps == sorted(timestamps)

    stopped = next(event for event in events if event.event_type == "stream_stopped")
    link_lost = next(event for event in events if event.event_type == "link_lost")
    anomaly = next(event for event in events if event.event_type == "network_anomaly")
    assert link_lost.source_id == "traffic-controller-01"
    assert link_lost.asset_id == "traffic-mgmt-01"
    assert "backup" in link_lost.message.lower()
    assert link_lost.service_status == "degraded"
    assert anomaly.source_id == "network-monitor-01"
    assert anomaly.asset_id == SEGMENT_DOWNTOWN_A

    stopped_ts = datetime.fromisoformat(stopped.timestamp.replace("Z", "+00:00"))
    link_lost_ts = datetime.fromisoformat(link_lost.timestamp.replace("Z", "+00:00"))
    assert link_lost_ts == stopped_ts

    # During disruption window, both camera and traffic services report.
    restored_cam = next(event for event in events if event.event_type == "stream_restored")
    window = [
        event
        for event in events
        if stopped.timestamp <= event.timestamp <= restored_cam.timestamp
    ]
    assert any(event.source_id.startswith("cam") or event.asset_id.startswith("cam") for event in window)
    assert any(event.source_id == "traffic-controller-01" for event in window)
    assert any(event.event_type == "config_change_denied" for event in window)

    assert any(event.event_type == "link_restored" for event in events)
    assert any(event.event_type == "stream_restored" for event in events)
    assert events[-1].event_type == "stream_received"
    assert events[-1].asset_id == "cam-01"


def test_infrastructure_map_links_camera_and_traffic():
    assert "cam-01" in SEGMENT_MEMBERS[SEGMENT_DOWNTOWN_A]
    assert "traffic-controller-01" in SEGMENT_MEMBERS[SEGMENT_DOWNTOWN_A]
    assert "video-server-01" in SEGMENT_MEMBERS[SEGMENT_DOWNTOWN_A]
    assert ASSET_SEGMENT["cam-01"] == SEGMENT_DOWNTOWN_A
    assert ASSET_SEGMENT["traffic-controller-01"] == SEGMENT_DOWNTOWN_A


def test_default_scenario_remains_original():
    assert DEFAULT_SCENARIO == "camera-stream-disruption"
    default_events = generate_scenario_events()
    assert any(event.event_type == "security_alert" for event in default_events)


def _run_cli(*extra: str):
    return subprocess.run(
        [sys.executable, "-m", "simulation", *extra],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_default_matches_original_scenario():
    result = _run_cli("--delay", "0")
    assert result.returncode == 0
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 9
    payloads = [json.loads(line) for line in lines]
    for payload in payloads:
        validate_event(payload)
    assert any(payload["event_type"] == "security_alert" for payload in payloads)
    assert result.stderr.strip() == ""


def test_cli_runs_all_new_scenarios():
    expected_counts = {
        "camera-fault": 9,
        "camera-security": 10,
        "multi-service": 14,
    }
    for scenario, count in expected_counts.items():
        result = _run_cli("--scenario", scenario, "--delay", "0")
        assert result.returncode == 0, result.stderr
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        assert len(lines) == count
        for line in lines:
            validate_event(json.loads(line))
        assert result.stderr.strip() == ""
