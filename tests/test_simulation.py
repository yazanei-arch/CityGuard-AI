"""Tests for Team 1 camera stream disruption simulation."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from simulation.events import REQUIRED_FIELDS, validate_event
from simulation.scenarios.camera_stream_disruption import (
    DEFAULT_START,
    generate_events,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_events_match_data_contract():
    events = generate_events()
    assert len(events) == 9
    for event in events:
        payload = event.to_dict()
        validate_event(payload)
        assert set(REQUIRED_FIELDS) <= set(payload.keys())


def test_event_ids_unique_and_timestamps_ordered():
    events = generate_events(start_time=DEFAULT_START)
    ids = [event.event_id for event in events]
    assert len(ids) == len(set(ids))

    timestamps = [
        datetime.fromisoformat(event.timestamp.replace("Z", "+00:00")) for event in events
    ]
    assert timestamps == sorted(timestamps)
    assert timestamps[0] == DEFAULT_START
    assert (timestamps[-1] - timestamps[0]).total_seconds() == 8


def test_security_alert_targets_cam01_near_stream_stop():
    events = generate_events()
    stopped = next(event for event in events if event.event_type == "stream_stopped")
    alert = next(event for event in events if event.event_type == "security_alert")

    assert stopped.source_id == "cam-01"
    assert stopped.asset_id == "cam-01"
    assert alert.source_id == "video-server-01"
    assert alert.asset_id == "cam-01"
    assert alert.severity == "high"
    assert alert.service_status == "unknown"

    stopped_ts = datetime.fromisoformat(stopped.timestamp.replace("Z", "+00:00"))
    alert_ts = datetime.fromisoformat(alert.timestamp.replace("Z", "+00:00"))
    assert (alert_ts - stopped_ts).total_seconds() == 1


def test_cam02_remains_healthy_during_cam01_disruption():
    events = generate_events()
    stopped_index = next(
        index for index, event in enumerate(events) if event.event_type == "stream_stopped"
    )
    restored_index = next(
        index for index, event in enumerate(events) if event.event_type == "stream_restored"
    )
    mid_window = events[stopped_index + 1 : restored_index]
    cam02_ok = [
        event
        for event in mid_window
        if event.asset_id == "cam-02" and event.event_type == "stream_received"
    ]
    assert cam02_ok
    assert all(event.service_status == "operational" for event in cam02_ok)


def test_scenario_ends_with_restore_and_server_ack():
    events = generate_events()
    assert events[-2].event_type == "stream_restored"
    assert events[-2].source_id == "cam-01"
    assert events[-2].asset_id == "cam-01"
    assert events[-1].event_type == "stream_received"
    assert events[-1].source_id == "video-server-01"
    assert events[-1].asset_id == "cam-01"


def test_generate_events_is_deterministic_for_fixed_start():
    start = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    first = [event.to_dict() for event in generate_events(start_time=start)]
    second = [event.to_dict() for event in generate_events(start_time=start)]
    assert first == second


def test_cli_jsonl_output_without_delay():
    result = subprocess.run(
        [sys.executable, "-m", "simulation", "--delay", "0"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 9
    for line in lines:
        payload = json.loads(line)
        validate_event(payload)
    assert result.stderr.strip() == ""


def test_cli_rejects_negative_delay():
    result = subprocess.run(
        [sys.executable, "-m", "simulation", "--delay", "-1"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "delay" in result.stderr.lower()
    assert result.stdout.strip() == ""


def test_cli_demo_delay_emits_gradually():
    started = time.perf_counter()
    result = subprocess.run(
        [sys.executable, "-m", "simulation", "--delay", "0.05"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.perf_counter() - started
    assert result.returncode == 0
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 9
    # 8 gaps * 0.05s = 0.4s minimum between first and last emit.
    assert elapsed >= 0.35
    for line in lines:
        json.loads(line)


@pytest.mark.parametrize("bad_value", ["not-a-time", "2026/12/01"])
def test_cli_rejects_invalid_start_time(bad_value: str):
    result = subprocess.run(
        [sys.executable, "-m", "simulation", "--start-time", bad_value],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
