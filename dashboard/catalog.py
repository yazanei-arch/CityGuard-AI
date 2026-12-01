"""Load the dashboard asset catalog."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).resolve().parent / "data" / "assets.json"


@lru_cache(maxsize=1)
def load_assets() -> tuple[dict[str, Any], ...]:
    with open(CATALOG_PATH, encoding="utf-8") as handle:
        data = json.load(handle)
    return tuple(data["assets"])


def asset_ids() -> list[str]:
    return [asset["asset_id"] for asset in load_assets()]


def asset_by_id() -> dict[str, dict[str, Any]]:
    return {asset["asset_id"]: asset for asset in load_assets()}
