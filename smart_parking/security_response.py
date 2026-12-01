
from anomaly_detector import detect_anomaly
from datetime import datetime, timezone


# Maximum records allowed per request
ROLE_LIMITS = {
    "customer": 15,
    "employee": 50,
    "admin": 100
}


def analyze_request(
    role,
    records_count,
    requests_per_minute,
    bytes_sent
):

    result = detect_anomaly(
        role=role,
        records_count=records_count,
        requests_per_minute=requests_per_minute,
        bytes_sent=bytes_sent
    )

    reasons = []

    if result["is_anomaly"]:
        reasons.append("AI detected abnormal behavior")

    if records_count > ROLE_LIMITS[role]:
        reasons.append("Excessive data retrieval")

    if reasons:

        return {
            "blocked": True,
            "risk_level": "HIGH",
            "attack_type": "Possible Data Exfiltration",
            "anomaly_score": result["anomaly_score"],
            "reason": " | ".join(reasons)
        }

    return {
        "blocked": False,
        "risk_level": "LOW",
        "attack_type": None,
        "anomaly_score": result["anomaly_score"],
        "reason": "Normal activity"
    }


def create_alert(
    conn,
    user_id,
    ip_address,
    records_count,
    requests_per_minute,
    estimated_bytes,
    result
):

    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            timestamp TEXT NOT NULL,
            ip_address TEXT,
            attack_type TEXT,
            risk_level TEXT,
            anomaly_score REAL,
            records_count INTEGER,
            requests_per_minute INTEGER,
            estimated_bytes INTEGER,
            reason TEXT,
            status TEXT
        )
    """)

    conn.execute("""
        INSERT INTO security_alerts (
            user_id,
            timestamp,
            ip_address,
            attack_type,
            risk_level,
            anomaly_score,
            records_count,
            requests_per_minute,
            estimated_bytes,
            reason,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        datetime.now(timezone.utc).isoformat(),
        ip_address,
        result["attack_type"],
        result["risk_level"],
        result["anomaly_score"],
        records_count,
        requests_per_minute,
        estimated_bytes,
        result["reason"],
        "BLOCKED"
    ))

    conn.commit()

    print(
        f"[SECURITY ALERT] User {user_id} | "
        f"{result['attack_type']} | BLOCKED"
    )
