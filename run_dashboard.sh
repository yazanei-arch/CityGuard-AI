#!/usr/bin/env sh
# One-command start for the CityGuard AI dashboard (macOS / Linux).
#   ./run_dashboard.sh                 -> http://localhost:8004
#   ./run_dashboard.sh --host 0.0.0.0  -> reachable by the other teams' machines
# Connect Team 3 by exporting CITYGUARD_RESPONSE_URL=http://<host>:8003 first.
set -e
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Creating virtual environment in .venv ..."
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --quiet -r requirements.txt

exec .venv/bin/python -m dashboard --open "$@"
