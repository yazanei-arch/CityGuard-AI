from dashboard.adapter import (
    normalize_asset_id,
    normalize_event,
    normalize_incident,
    normalize_response,
    normalize_severity,
    normalize_status,
)
from dashboard.catalog import asset_by_id, load_assets


def test_catalog_weights_sum_to_100():
    assert sum(asset["weight"] for asset in load_assets()) == 100


def test_catalog_dependencies_point_to_known_assets():
    known = asset_by_id()
    for asset in load_assets():
        for dep in asset["depends_on"]:
            assert dep in known, f"{asset['asset_id']} depends on unknown {dep}"


def test_server_ids_from_every_team_map_to_one_form():
    assert normalize_asset_id("WEB-001") == "srv-web-01"
    assert normalize_asset_id("SRV-WEB-01") == "srv-web-01"
    assert normalize_asset_id("srv-web-01") == "srv-web-01"
    assert normalize_asset_id("SRV-BKP-01") == "srv-bkp-01"
    assert normalize_asset_id("BACKUP-001") == "srv-bkp-01"


def test_non_server_ids_are_lowercased_only():
    assert normalize_asset_id("cam-01") == "cam-01"
    assert normalize_asset_id("Video-Server-01") == "video-server-01"
    assert normalize_asset_id("seg-downtown-a") == "seg-downtown-a"


def test_severity_and_status_aliases():
    assert normalize_severity("info") == "low"
    assert normalize_severity("warning") == "medium"
    assert normalize_severity("HIGH") == "high"
    assert normalize_severity("critical") == "critical"
    assert normalize_severity("nonsense") == "medium"
    assert normalize_status("operational") == "online"
    assert normalize_status("HEALTHY") == "online"
    assert normalize_status("ISOLATED") == "isolated"


def test_simulator_event_is_normalized():
    event = normalize_event(
        {
            "event_id": "evt-008",
            "timestamp": "2026-12-01T10:00:05Z",
            "source_id": "network-monitor-01",
            "asset_id": "seg-downtown-a",
            "event_type": "network_anomaly",
            "severity": "high",
            "service_status": "degraded",
            "message": "anomaly",
        }
    )
    assert event["severity"] == "high"
    assert event["status"] == "degraded"
    assert event["asset_id"] == "seg-downtown-a"


def test_team2_incident_contract():
    incident = normalize_incident(
        {
            "incident_id": "INC-001",
            "asset_id": "WEB-001",
            "attack_type": "DDoS",
            "confidence": 0.96,
            "severity": "critical",
            "evidence": {"correlated_alerts": 12},
            "status": "detected",
        }
    )
    assert incident["assets"] == ["srv-web-01"]
    assert incident["attack_type"] == "ddos"
    assert incident["severity"] == "critical"
    assert incident["confidence"] == 0.96


def test_team3_evaluate_output():
    response = normalize_response(
        {
            "incident_id": "INC-001",
            "containment_actions": [
                {
                    "asset_id": "SRV-DB-01",
                    "asset_name": "Database Server",
                    "action": "Read-only mode",
                    "trade_off": "Delayed updates",
                    "priority": "IMMEDIATE",
                }
            ],
            "recovery_plan": [{"asset_id": "SRV-DB-01", "steps": ["verify", "restore"]}],
        }
    )
    assert response["actions"][0]["asset_id"] == "srv-db-01"
    assert response["actions"][0]["priority"] == "immediate"
    assert response["recovery_plan"] == {"srv-db-01": ["verify", "restore"]}


def test_team3_single_action_form():
    response = normalize_response(
        {"incident_id": "INC-001", "asset_id": "WEB-001", "action": "rate_limit"}
    )
    assert response["actions"] == [
        {"asset_id": "srv-web-01", "action": "rate_limit", "trade_off": "", "priority": "immediate"}
    ]
