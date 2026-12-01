"""Connector to the Team 3 Response & Recovery service.

Enabled by setting ``CITYGUARD_RESPONSE_URL`` (for example
``http://localhost:8003``). When enabled, the dashboard:

* asks Team 3 to evaluate every new live incident and shows the result as the
  recommendation (``POST /api/response/evaluate``)
* forwards the operator's approval as a containment request
  (``POST /api/response/contain``)
* forwards "Start recovery" (``POST /api/response/recover``)

Replays never call Team 3; they are self-contained.
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Iterable

ENV_VAR = "CITYGUARD_RESPONSE_URL"


def to_team3_id(asset_id: str) -> str | None:
    """Canonical ``srv-db-01`` -> Team 3 ``SRV-DB-01``; non-servers are skipped."""
    return asset_id.upper() if asset_id.startswith("srv-") else None


def team3_ids(asset_ids: Iterable[str]) -> list[str]:
    return [tid for tid in (to_team3_id(a) for a in asset_ids) if tid]


class IntegrationError(RuntimeError):
    pass


class ResponseClient:
    def __init__(self, base_url: str, timeout: float = 3.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._lock = threading.Lock()
        self.last_ok: str | None = None
        self.last_error: str | None = None

    @classmethod
    def from_env(cls) -> "ResponseClient | None":
        url = os.environ.get(ENV_VAR, "").strip()
        return cls(url) if url else None

    # ------------------------------------------------------------ transport
    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            self._record_error(f"{path}: HTTP {exc.code} {detail}")
            raise IntegrationError(f"Team 3 returned HTTP {exc.code} for {path}") from exc
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            self._record_error(f"{path}: {exc}")
            raise IntegrationError(f"Team 3 unreachable at {self.base_url} ({exc})") from exc
        with self._lock:
            self.last_ok = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.last_error = None
        return body

    def _record_error(self, message: str) -> None:
        with self._lock:
            self.last_error = message

    # ------------------------------------------------------------- calls
    def evaluate(self, incident: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "incident_id": incident["incident_id"],
            "severity": incident["severity"].upper(),
            "affected_assets": team3_ids(incident["assets"]),
            "attack_type": incident["attack_type"],
        }
        result = self._post("/api/response/evaluate", payload)
        result.setdefault("incident_id", incident["incident_id"])
        return result

    def contain(self, asset_ids: Iterable[str]) -> dict[str, Any]:
        return self._post("/api/response/contain", {"asset_ids": team3_ids(asset_ids)})

    def recover(self, asset_ids: Iterable[str]) -> dict[str, Any]:
        return self._post("/api/response/recover", {"asset_ids": team3_ids(asset_ids)})

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "url": self.base_url,
                "last_ok": self.last_ok,
                "last_error": self.last_error,
                "connected": self.last_error is None and self.last_ok is not None,
            }
