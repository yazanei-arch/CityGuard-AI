"""Normalize data from the other teams into one dashboard format.

The teams currently use different conventions, for example:

* asset ids: ``WEB-001`` (Team 2 docs), ``SRV-WEB-01`` (Team 3 catalog),
  ``cam-01`` (Team 1 simulator)
* severities: ``info/warning/high`` (simulator), ``critical`` (Team 2),
  ``HIGH`` (Team 3)
* asset status: ``operational/degraded`` (simulator), ``HEALTHY/ISOLATED``
  (Team 3)

Everything is mapped here so the rest of the dashboard only sees one form.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

SEVERITY_ORDER = ("low", "medium", "high", "critical")

_SEVERITY_ALIASES = {
    "info": "low",
    "low": "low",
    "warning": "medium",
    "warn": "medium",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

_STATUS_ALIASES = {
    "operational": "online",
    "online": "online",
    "healthy": "online",
    "degraded": "degraded",
    "compromised": "compromised",
    "isolated": "isolated",
    "contained": "isolated",
    "recovering": "recovering",
    "offline": "offline",
    "down": "offline",
    "unknown": "unknown",
}

_SERVER_KIND_ALIASES = {
    "WEB": "web",
    "DB": "db",
    "DATABASE": "db",
    "DNS": "dns",
    "AUTH": "auth",
    "AUTHENTICATION": "auth",
    "BKP": "bkp",
    "BACKUP": "bkp",
}

_SERVER_ID = re.compile(r"^(?:SRV-)?([A-Z]+)-0*(\d+)$")


def normalize_asset_id(raw: str) -> str:
    """Map any team's server id to the canonical ``srv-<kind>-NN`` form."""
    value = str(raw).strip()
    match = _SERVER_ID.match(value.upper())
    if match and match.group(1) in _SERVER_KIND_ALIASES:
        kind = _SERVER_KIND_ALIASES[match.group(1)]
        return f"srv-{kind}-{int(match.group(2)):02d}"
    return value.lower()


def normalize_severity(raw: str | None, default: str = "medium") -> str:
    if raw is None:
        return default
    return _SEVERITY_ALIASES.get(str(raw).strip().lower(), default)


def normalize_status(raw: str | None) -> str:
    if raw is None:
        return "unknown"
    return _STATUS_ALIASES.get(str(raw).strip().lower(), "unknown")


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return 0


def normalize_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Team 1 simulator event -> dashboard event."""
    return {
        "event_id": str(raw.get("event_id", "")),
        "timestamp": raw.get("timestamp"),
        "source_id": normalize_asset_id(raw.get("source_id", "")),
        "asset_id": normalize_asset_id(raw.get("asset_id", "")),
        "event_type": raw.get("event_type", "unknown"),
        "severity": normalize_severity(raw.get("severity"), default="low"),
        "status": normalize_status(raw.get("service_status")),
        "message": raw.get("message", ""),
    }


def _asset_list(raw: Mapping[str, Any]) -> list[str]:
    assets: list[str] = []
    if raw.get("asset_id"):
        assets.append(raw["asset_id"])
    assets.extend(raw.get("affected_assets") or [])
    seen: list[str] = []
    for asset in assets:
        canonical = normalize_asset_id(asset)
        if canonical not in seen:
            seen.append(canonical)
    return seen


def normalize_incident(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Team 2 incident -> dashboard incident."""
    confidence = raw.get("confidence")
    return {
        "incident_id": str(raw.get("incident_id", "")),
        "assets": _asset_list(raw),
        "attack_type": str(raw.get("attack_type", "unknown")).lower(),
        "confidence": float(confidence) if confidence is not None else None,
        "severity": normalize_severity(raw.get("severity"), default="high"),
        "evidence": dict(raw.get("evidence") or {}),
        "timestamp": raw.get("timestamp") or raw.get("detected_at"),
    }


def normalize_response(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Team 3 evaluation/recommendation -> dashboard recommendation.

    Accepts the current ``/api/response/evaluate`` output (a list of
    ``containment_actions``) and the single-action form from the Team 3 plan.
    """
    actions = []
    for item in raw.get("containment_actions") or []:
        actions.append(
            {
                "asset_id": normalize_asset_id(item.get("asset_id", "")),
                "action": item.get("action", ""),
                "trade_off": item.get("trade_off", ""),
                "priority": str(item.get("priority", "immediate")).lower(),
            }
        )
    if not actions and raw.get("action"):
        actions.append(
            {
                "asset_id": normalize_asset_id(raw.get("asset_id", "")),
                "action": raw["action"],
                "trade_off": raw.get("trade_off", ""),
                "priority": "immediate",
            }
        )
    recovery = {
        normalize_asset_id(step.get("asset_id", "")): list(step.get("steps") or [])
        for step in raw.get("recovery_plan") or []
    }
    return {
        "incident_id": str(raw.get("incident_id", "")),
        "actions": actions,
        "recovery_plan": recovery,
        "timestamp": raw.get("timestamp"),
    }
