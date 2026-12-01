"""Start the dashboard server: ``python -m dashboard [--host H] [--port P]``."""

from __future__ import annotations

import argparse

import uvicorn

from dashboard.api import DEFAULT_PORT


def main() -> None:
    parser = argparse.ArgumentParser(description="CityGuard AI dashboard server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Use 0.0.0.0 to let other teams' machines reach it")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    uvicorn.run("dashboard.api:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
