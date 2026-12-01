"""CLI entry point: ``python -m simulation``."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

from simulation.scenarios.registry import (
    DEFAULT_SCENARIO,
    generate_scenario_events,
    list_scenarios,
)


def _parse_start_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "start time must be ISO 8601, e.g. 2026-12-01T10:00:00Z"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    scenario_choices = list_scenarios()
    parser = argparse.ArgumentParser(
        description=(
            "Emit CityGuard simulation events as JSON Lines (one JSON object per line)."
        )
    )
    parser.add_argument(
        "--scenario",
        choices=scenario_choices,
        default=DEFAULT_SCENARIO,
        help=(
            f"Scenario to emit (default: {DEFAULT_SCENARIO}). "
            "Omitting this flag keeps the original demo behavior."
        ),
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Seconds to wait between emitted events (default: 0).",
    )
    parser.add_argument(
        "--start-time",
        type=_parse_start_time,
        default=None,
        help="UTC ISO 8601 baseline timestamp for the scenario (default: fixed demo time).",
    )
    return parser


def validate_delay(delay: float) -> None:
    if delay < 0 or delay != delay:  # NaN check via delay != delay
        raise ValueError("delay must be a non-negative number")


def emit_events(
    delay: float = 0.0,
    start_time: datetime | None = None,
    scenario: str = DEFAULT_SCENARIO,
) -> int:
    """Write one JSON object per line to stdout. Diagnostics go to stderr only."""
    validate_delay(delay)
    events = generate_scenario_events(scenario=scenario, start_time=start_time)

    for index, event in enumerate(events):
        if index > 0 and delay > 0:
            time.sleep(delay)
        sys.stdout.write(json.dumps(event.to_dict(), ensure_ascii=True) + "\n")
        sys.stdout.flush()

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return emit_events(
            delay=args.delay,
            start_time=args.start_time,
            scenario=args.scenario,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
