# CityGuard-AI

Smart City Cyber Defense Platform – SCE Hackathon 2026

## Team 1 — Simulation

Local Python simulator that emits synthetic raw reports from cameras,
a video server, and (in one scenario) a traffic controller.
Team 2 consumes this stream for detection and correlation.

> **Proposed data contract:** the event schema below is a working proposal for
> Team 2 until a shared contract is approved. Field names and allowed values
> may change after coordination.

### Install

```bash
pip install -r requirements.txt
```

No runtime dependencies beyond the Python standard library. `pytest` is only
needed for tests.

### Run immediately (JSON Lines)

Default run keeps the original demo scenario
(`camera-stream-disruption`):

```bash
python -m simulation --delay 0
```

Each stdout line is one JSON object (`JSON Lines` / `.jsonl`). Diagnostics are
written only to stderr.

### Choose a scenario

```bash
python -m simulation --scenario camera-fault --delay 0
python -m simulation --scenario camera-security --delay 0
python -m simulation --scenario multi-service --delay 0
```

Available scenario ids:

| Id | Meaning |
| --- | --- |
| `camera-stream-disruption` | Original default: `cam-01` stop + nearby `security_alert` |
| `camera-fault` | Stream loss without a security/auth signal |
| `camera-security` | Same operational fault sequence + rejected config change |
| `multi-service` | `camera-security` plus traffic-controller and shared-segment network logs |

### Demo with delay

```bash
python -m simulation --scenario camera-security --delay 1
```

`--delay` is seconds between events. Negative values are rejected.

### Export sample files for Team 2

```bash
python -m simulation --delay 0 > sample_camera_stream_disruption.jsonl
python -m simulation --scenario camera-fault --delay 0 > sample_camera_fault.jsonl
python -m simulation --scenario camera-security --delay 0 > sample_camera_security.jsonl
python -m simulation --scenario multi-service --delay 0 > sample_multi_service.jsonl
```

`.jsonl` means one JSON event per line. Team 2 can read a file line by line
or import generators directly:

```python
from simulation import generate_events, generate_scenario_events

events = generate_events()  # original default scenario
fault = generate_scenario_events("camera-fault")
security = generate_scenario_events("camera-security")
multi = generate_scenario_events("multi-service")
```

Optional fixed baseline:

```bash
python -m simulation --scenario multi-service --delay 0 --start-time 2026-12-01T10:00:00Z
```

### Scenario details

**camera-fault**

- `cam-01` / `cam-02` stream to `video-server-01`
- `cam-01` stops; the server separately reports `stream_lost` for `cam-01`
- `cam-02` keeps being received during the fault
- restore ends with camera `stream_restored` and a separate server `stream_received`

**camera-security**

- Same operational relative timeline as `camera-fault`
- Adds one nearby raw log: `config_change_denied` from `video-server-01` about `cam-01`
- The log records the rejection only; Team 2 decides whether it indicates cyber suspicion

**multi-service**

- Combines the `camera-security` stream with traffic-controller reports
- Controller normally reports `link_ok` to `traffic-mgmt-01`
- Near the camera loss it reports `link_lost` and continues in local backup mode
- `network-monitor-01` emits `network_anomaly` for shared segment `seg-downtown-a`
- Recovery ends with separate `link_restored` and camera restore / server ack reports

### Infrastructure map (for correlation beyond time)

Shared synthetic segment `seg-downtown-a` members:

- `cam-01`, `cam-02`
- `video-server-01`
- `traffic-controller-01`, `traffic-mgmt-01`
- `network-monitor-01`

Defined in code as `simulation.infrastructure.SEGMENT_MEMBERS`.

### Proposed event fields

| Field | Meaning |
| --- | --- |
| `event_id` | Unique id within one run |
| `timestamp` | ISO 8601 UTC |
| `source_id` | Component that produced the report |
| `asset_id` | Component the report refers to |
| `event_type` | See allowed values below |
| `severity` | Per-report severity only: `info`, `warning`, `high` |
| `service_status` | `operational`, `degraded`, or `unknown` |
| `message` | Short human-readable description |

Allowed `event_type` values currently used by the simulator:

- Stream: `stream_active`, `stream_received`, `stream_stopped`, `stream_lost`, `stream_restored`
- Security/auth: `security_alert`, `config_change_denied`
- Traffic link: `link_ok`, `link_lost`, `link_restored`
- Network: `network_anomaly`

`source_id` vs `asset_id`: the reporter is not always the subject. Example —
the video server rejects a config change for a camera:

```json
{
  "event_id": "evt-006",
  "timestamp": "2026-12-01T10:00:05Z",
  "source_id": "video-server-01",
  "asset_id": "cam-01",
  "event_type": "config_change_denied",
  "severity": "high",
  "service_status": "unknown",
  "message": "Video server rejected a configuration-change request for cam-01 due to insufficient authorization."
}
```

The simulator emits raw reports only. Scenario names select which timeline to
run; they are not embedded as correlation labels inside event payloads.
Correlation, overall incident severity, and response recommendations belong
to downstream teams.

### Contract note for Team 2

No shared-contract field names were renamed. Newly introduced `event_type`
values (`stream_lost`, `config_change_denied`, `link_ok`, `link_lost`,
`link_restored`, `network_anomaly`) should be confirmed when the shared
contract is approved. `asset_id` may refer to a camera, management system, or
network segment id such as `seg-downtown-a`.

### Tests

```bash
pytest -q
```

## Team 4 — Dashboard

Operations dashboard for the whole platform. It collects simulator events
(Team 1), incidents (Team 2) and response actions (Team 3) into one picture:
asset health, the Detect → Assess → Contain → Recover stage of every incident,
operator approval, and the **functional continuity score**.

### Start

```bash
./run_dashboard.sh                  # creates .venv, installs requirements, opens http://localhost:8004
./run_dashboard.sh --host 0.0.0.0   # let other teams' machines reach it
```

Windows / manual:

```bash
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt      # macOS/Linux: .venv/bin/pip ...
.venv\Scripts\python -m dashboard --open
```

API docs (all formats, try-it-out): `http://localhost:8004/docs`

### Demo without the other services

Pick `city-attack` in the top bar and press **Start demo**. The scenario replays
real Team 1 simulator events plus a credential attack that moves
auth → database → backup, with Team 2-format incidents and Team 3-format
recommendations. The replay **waits for the operator to press Approve**; the
scenario clock keeps running while it waits, so slow decisions show up as a
longer time-to-contain. Tick **Auto-approve** for an unattended run. Every
Team 1 scenario is also available as `sim:<name>`.

### Connect the other teams

| Team | How |
| --- | --- |
| Team 1 | `python -m simulation --scenario multi-service --delay 1 \| python -m dashboard.feed` or `python -m dashboard.feed --scenario multi-service --delay 1`, or `POST /api/ingest/event` (one event or a list) |
| Team 2 | `POST /api/ingest/incident` with the incident contract (`asset_id` or `affected_assets`) |
| Team 3 | Start the dashboard with `CITYGUARD_RESPONSE_URL=http://<host>:8003`. New live incidents are sent to `/api/response/evaluate`, **Approve** calls `/api/response/contain`, **Start recovery** calls `/api/response/recover`. Team 3 can also push to `POST /api/ingest/recommendation` |

Example incident from Team 2:

```bash
curl -X POST http://localhost:8004/api/ingest/incident \
  -H 'Content-Type: application/json' \
  -d '{"incident_id":"INC-001","asset_id":"WEB-001","attack_type":"ddos","confidence":0.96,"severity":"critical","evidence":{"correlated_alerts":12},"status":"detected"}'
```

If Team 3 is unreachable, the approval is still recorded and the page offers
**Mark contained** so the operator can finish the flow manually. The header
badge shows the Team 3 link state. Replays never call Team 3.

### ID and value mapping

The dashboard accepts every team's current conventions and maps them to one
proposed shared form (`dashboard/adapter.py`):

| Source | Example | Dashboard |
| --- | --- | --- |
| Team 2 docs | `WEB-001`, `DB-001`, `BACKUP-001` | `srv-web-01`, `srv-db-01`, `srv-bkp-01` |
| Team 3 catalog | `SRV-AUTH-01` | `srv-auth-01` |
| Team 1 simulator | `cam-01`, `video-server-01` | unchanged |
| Severities | `info` / `warning` / `HIGH` / `critical` | `low` / `medium` / `high` / `critical` |

### Functional continuity

Each asset in `dashboard/data/assets.json` has a weight (weights sum to 100)
and a list of assets it depends on. Score = Σ weight × service delivered ÷
Σ weight × 100, where service delivered depends on status (online 100%,
recovering 70%, degraded 60%, isolated 40%, compromised 20%) and is reduced
when a dependency is down (a fully unavailable dependency halves it).

### Tests

```bash
.venv/bin/python -m pytest -q
```
