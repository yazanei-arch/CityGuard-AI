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
