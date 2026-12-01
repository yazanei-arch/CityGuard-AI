
from ddos_detector import detect_ddos
from database import get_connection
from datetime import datetime, timezone


def analyze_ddos(metrics):

    result = detect_ddos(
        requests_per_second=metrics["requests_per_second"],
        unique_ips=metrics["unique_ips"],
        avg_response_time=metrics["avg_response_time"],
        error_rate=metrics["error_rate"]
    )

    reasons = []

    if result["is_anomaly"]:
        reasons.append("AI detected abnormal traffic")

    high_traffic = metrics["requests_per_second"] > 100

    distributed_traffic = metrics["unique_ips"] > 30

    if high_traffic:
        reasons.append("Excessive request rate")

    if distributed_traffic:
        reasons.append("High number of traffic sources")

    # Combine AI detection with security rules
    mitigation = high_traffic and (
        distributed_traffic or result["is_anomaly"]
    )

    return {
        **metrics,
        "is_anomaly": result["is_anomaly"],
        "anomaly_score": result["anomaly_score"],
        "attack_type": (
            "Possible DDoS" if mitigation
            else None
        ),
        "risk_level": (
            "HIGH" if mitigation
            else "MEDIUM" if result["is_anomaly"]
            else "LOW"
        ),
        "mitigation_required": mitigation,
        "reason": (
            " | ".join(reasons)
            if reasons else "Normal traffic"
        ),
        "status": (
            "MITIGATION_REQUIRED" if mitigation
            else "SUSPICIOUS" if result["is_anomaly"]
            else "NORMAL"
        )
    }


def save_ddos_alert(result, source="simulation"):

    conn = get_connection()

    try:

        conn.execute("""
            INSERT INTO ddos_alerts (
                timestamp,
                source,
                attack_type,
                requests_per_second,
                unique_ips,
                avg_response_time,
                error_rate,
                anomaly_score,
                risk_level,
                reason,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            source,
            result["attack_type"] or "Traffic Anomaly",
            result["requests_per_second"],
            result["unique_ips"],
            result["avg_response_time"],
            result["error_rate"],
            result["anomaly_score"],
            result["risk_level"],
            result["reason"],
            result["status"]
        ))

        conn.commit()

    finally:
        conn.close()
