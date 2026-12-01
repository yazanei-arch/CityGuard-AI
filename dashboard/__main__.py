"""Start the dashboard server: ``python -m dashboard [--host H] [--port P] [--open]``."""

from __future__ import annotations

import argparse
import threading
import webbrowser

import uvicorn

from dashboard.api import DEFAULT_PORT


def main() -> None:
    parser = argparse.ArgumentParser(description="CityGuard AI dashboard server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Use 0.0.0.0 to let other teams' machines reach it")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    args = parser.parse_args()
    if args.open:
        url = f"http://localhost:{args.port}/"
        threading.Timer(1.5, webbrowser.open, args=(url,)).start()
    uvicorn.run("dashboard.api:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
