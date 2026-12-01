# מיפוי רכיבים ושירותים עצמאי בתוך /response (ניתן להחלפה קלה לאחר סגירת החוזה מול צוותים 1 ו-2)
ASSET_CATALOG = {
    "CAM-01": {
        "name": "North Junction Camera 1",
        "service": "video_monitoring",
        "weight": 15,
        "backup_asset": "CAM-02",
        "containment_action": "Apply targeted network segment isolation and preserve volatile stream/config logs",
        "expected_impact": "CAM-01 isolated; CAM-02 maintains redundant junction visibility (service degraded: 0.5)",
        "recovery_steps": [
            "Verify firmware signature and hash",
            "Revert unauthorized configuration changes",
            "Restore RTSP stream and verify frame rate"
        ]
    },
    "CAM-02": {
        "name": "South Junction Camera 2",
        "service": "video_monitoring",
        "weight": 15,
        "backup_asset": "CAM-01",
        "containment_action": "Lock configuration write-access and enforce read-only telemetry",
        "expected_impact": "Full video feed maintained with locked configuration",
        "recovery_steps": ["Verify stream continuity", "Confirm failover link with CAM-01"]
    },
    "TRAFFIC-CTRL-01": {
        "name": "Central Intersection Traffic Controller",
        "service": "traffic_control",
        "weight": 35,
        "backup_asset": "LOCAL_FAILSAFE_MODE",
        "containment_action": "Isolate shared network segment and switch controller to local fail-safe timing mode",
        "expected_impact": "Central adaptive sync paused; safe local fixed-cycle signals remain operational (0.5)",
        "recovery_steps": [
            "Inspect and clean shared network segment",
            "Gradually re-enable central telemetry link",
            "Validate intersection signal synchronization"
        ]
    },
    "SRV-WEB-01": {
        "name": "Municipal Citizen Portal",
        "service": "citizen_portal",
        "weight": 10,
        "containment_action": "Enable WAF rate-limiting and switch portal to static read-only mode",
        "expected_impact": "Public info accessible; write forms paused (0.5)",
        "recovery_steps": ["Deploy clean container image", "Verify HTTP health endpoints"]
    },
    "SRV-DB-01": {
        "name": "Core Municipal Database",
        "service": "core_database",
        "weight": 15,
        "containment_action": "Enforce read-only mode and block lateral east-west traffic",
        "expected_impact": "Queries operational; write transactions queued (0.5)",
        "recovery_steps": ["Verify transaction log checksums", "Promote clean replica", "Re-enable writes"]
    },
    "SRV-BKP-01": {
        "name": "Immutable Backup Vault",
        "service": "backup_vault",
        "weight": 10,
        "containment_action": "Sever network mount points (Air-Gap) to protect recovery snapshots",
        "expected_impact": "Scheduled backups paused; live city services unaffected (1.0)",
        "recovery_steps": ["Verify snapshot integrity", "Re-establish encrypted backup tunnel"]
    }
}
