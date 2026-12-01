"""Shared helpers for building deterministic scenario timelines."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Sequence

from simulation.events import Event

DEFAULT_START = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

# (offset_seconds, source_id, asset_id, event_type, severity, service_status, message)
Step = tuple[int, str, str, str, str, str, str]


def normalize_start_time(start_time: datetime | None) -> datetime:
    baseline = start_time or DEFAULT_START
    if baseline.tzinfo is None:
        return baseline.replace(tzinfo=timezone.utc)
    return baseline.astimezone(timezone.utc)


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_events(
    steps: Sequence[Step],
    start_time: datetime | None = None,
) -> List[Event]:
    """Convert ordered relative steps into Event objects with unique ids."""
    baseline = normalize_start_time(start_time)
    events: List[Event] = []
    for index, step in enumerate(steps, start=1):
        offset, source_id, asset_id, event_type, severity, service_status, message = step
        events.append(
            Event(
                event_id=f"evt-{index:03d}",
                timestamp=format_timestamp(baseline + timedelta(seconds=offset)),
                source_id=source_id,
                asset_id=asset_id,
                event_type=event_type,
                severity=severity,
                service_status=service_status,
                message=message,
            )
        )
    return events
