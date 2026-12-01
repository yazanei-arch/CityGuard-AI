"""Send Team 1 simulator events to a running dashboard.

Either pipe the simulator's JSON Lines output in::

    python -m simulation --scenario multi-service --delay 1 | python -m dashboard.feed

or let the feeder run a simulator scenario itself (timestamps start now)::

    python -m dashboard.feed --scenario multi-service --delay 1
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, TextIO

DEFAULT_URL = "http://127.0.0.1:8004"


def parse_lines(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"skipping line {number}: not valid JSON ({exc})", file=sys.stderr)


def send_event(url: str, event: dict[str, Any], timeout: float = 3.0) -> None:
    request = urllib.request.Request(
        f"{url.rstrip('/')}/api/ingest/event",
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        response.read()


def simulator_events(scenario: str) -> list[dict[str, Any]]:
    from simulation import generate_scenario_events

    start = datetime.now(timezone.utc).replace(microsecond=0)
    return [event.to_dict() for event in generate_scenario_events(scenario, start)]


def run(events: Iterable[dict[str, Any]], url: str, delay: float, out: TextIO = sys.stderr) -> int:
    sent = 0
    for event in events:
        try:
            send_event(url, event)
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"could not send {event.get('event_id')}: {exc}", file=out)
            return 1
        sent += 1
        print(f"sent {event.get('event_id')} {event.get('event_type')} -> {event.get('asset_id')}", file=out)
        if delay > 0:
            time.sleep(delay)
    print(f"done: {sent} event(s) sent to {url}", file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Send simulator events to the dashboard")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"dashboard base URL (default {DEFAULT_URL})")
    parser.add_argument("--scenario", help="run this simulator scenario instead of reading stdin")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds between events when using --scenario")
    args = parser.parse_args(argv)
    if args.delay < 0:
        parser.error("--delay must be >= 0")

    if args.scenario:
        events: Iterable[dict[str, Any]] = simulator_events(args.scenario)
        delay = args.delay
    else:
        if sys.stdin.isatty():
            parser.error("pipe simulator output in, or pass --scenario")
        events = parse_lines(sys.stdin)
        delay = 0.0  # the simulator's own --delay paces a piped stream
    return run(events, args.url, delay)


if __name__ == "__main__":
    raise SystemExit(main())
