"""Proposed event data contract for Team 2 consumption.

This schema is a working proposal until a shared contract is approved.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping

REQUIRED_FIELDS = (
    "event_id",
    "timestamp",
    "source_id",
    "asset_id",
    "event_type",
    "severity",
    "service_status",
    "message",
)

VALID_SEVERITIES = frozenset({"info", "warning", "high"})
VALID_SERVICE_STATUSES = frozenset({"operational", "degraded", "unknown"})
VALID_EVENT_TYPES = frozenset(
    {
        # Original camera/video stream reports
        "stream_active",
        "stream_received",
        "stream_stopped",
        "stream_lost",
        "stream_restored",
        "security_alert",
        # Video-server authorization / config signal
        "config_change_denied",
        # Traffic controller <-> management link reports
        "link_ok",
        "link_lost",
        "link_restored",
        # Synthetic network monitoring
        "network_anomaly",
    }
)


@dataclass(frozen=True)
class Event:
    """Single raw report produced by the simulator."""

    event_id: str
    timestamp: str
    source_id: str
    asset_id: str
    event_type: str
    severity: str
    service_status: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def validate(self) -> None:
        validate_event(self.to_dict())


def validate_event(event: Mapping[str, Any]) -> None:
    """Raise ValueError if the event does not match the proposed contract."""
    missing = [field for field in REQUIRED_FIELDS if field not in event]
    if missing:
        raise ValueError(f"Missing required fields: {', '.join(missing)}")

    for field in REQUIRED_FIELDS:
        value = event[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Field '{field}' must be a non-empty string")

    if event["event_type"] not in VALID_EVENT_TYPES:
        raise ValueError(f"Unsupported event_type: {event['event_type']}")

    if event["severity"] not in VALID_SEVERITIES:
        raise ValueError(f"Unsupported severity: {event['severity']}")

    if event["service_status"] not in VALID_SERVICE_STATUSES:
        raise ValueError(f"Unsupported service_status: {event['service_status']}")
