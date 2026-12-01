from ddos_response import analyze_ddos, save_ddos_alert
from security_response import analyze_request, create_alert
from flask import Flask, request, jsonify, render_template, g
from database import get_connection, init_database
from datetime import datetime, timedelta, timezone
from traffic_monitor import traffic_monitor
from rate_limiter import rate_limiter
import time


app = Flask(__name__)


# ==========================================
# DDoS PROTECTION - INCOMING TRAFFIC
# ==========================================

@app.before_request
def check_incoming_traffic():

    if request.path != "/api/parking":
        return None

    g.start_time = time.perf_counter()

    ip_address = request.remote_addr or "unknown"

    # Apply rate limiting before database access
    if not rate_limiter.allow_request(ip_address):

        print(
            f"[TRAFFIC ALERT] {ip_address} | "
            "Rate limit exceeded"
        )

        return jsonify({
            "status": "RATE_LIMITED",
            "message": "Too many requests"
        }), 429, {
            "Retry-After": "10"
        }

    return None


# ==========================================
# TRAFFIC MONITORING
# ==========================================

@app.after_request
def monitor_response(response):

    if hasattr(g, "start_time"):

        response_time = (
            time.perf_counter() - g.start_time
        ) * 1000

        traffic_monitor.record_request(
            ip_address=request.remote_addr or "unknown",
            response_time=response_time,
            status_code=response.status_code
        )

    return response


# ==========================================
# CALCULATE USER REQUEST RATE
# ==========================================

def get_request_rate(conn, user_id):

    one_minute_ago = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).isoformat()

    count = conn.execute("""
        SELECT COUNT(*)
        FROM access_logs
        WHERE user_id = ?
        AND timestamp >= ?
    """, (user_id, one_minute_ago)).fetchone()[0]

    return count + 1


# ==========================================
# SAVE ACCESS LOGS
# ==========================================

def save_log(
    conn,
    user_id,
    action,
    records_count,
    requests_per_minute,
    bytes_sent,
    status
):

    conn.execute("""
        INSERT INTO access_logs (
            user_id,
            timestamp,
            ip_address,
            action,
            records_count,
            requests_per_minute,
            bytes_sent,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        datetime.now(timezone.utc).isoformat(),
        request.remote_addr or "unknown",
        action,
        records_count,
        requests_per_minute,
        bytes_sent,
        status
    ))

    conn.commit()


# ==========================================
# SERVER HEALTH CHECK
# ==========================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "server": "CityGuard Smart Parking",
        "status": "online",
        "mode": "simulation",
        "protection": [
            "Data Exfiltration Detection",
            "Traffic Anomaly Detection",
            "Rate Limiting"
        ]
    })


# ==========================================
# PARKING API
# ==========================================

@app.route("/api/parking", methods=["GET"])
def get_parking_records():

    user_id = request.args.get("user_id", type=int)
    limit = request.args.get("limit", 10, type=int)

    if user_id is None or not 1 <= limit <= 10000:

        return jsonify({
            "error": "Invalid parameters"
        }), 400

    conn = get_connection()

    try:

        user = conn.execute("""
            SELECT * FROM users
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if user is None:

            return jsonify({
                "error": "User not found"
            }), 404

        request_rate = get_request_rate(conn, user_id)

        # Customers can only access their own records
        if user["role"] == "customer":

            records = conn.execute("""
                SELECT *
                FROM parking_records
                WHERE user_id = ?
                LIMIT ?
            """, (user_id, limit)).fetchall()

        # Employees and administrators
        else:

            records = conn.execute("""
                SELECT *
                FROM parking_records
                LIMIT ?
            """, (limit,)).fetchall()

        data = [dict(record) for record in records]

        # Prepare response
        response = jsonify({
            "user_id": user_id,
            "role": user["role"],
            "records_count": len(data),
            "records": data
        })

        response_size = len(response.get_data())

        # ==================================
        # DATA EXFILTRATION DETECTION
        # ==================================

        security_result = analyze_request(
            role=user["role"],
            records_count=len(data),
            requests_per_minute=request_rate,
            bytes_sent=response_size
        )

        # Block suspicious requests
        if security_result["blocked"]:

            create_alert(
                conn=conn,
                user_id=user_id,
                ip_address=request.remote_addr or "unknown",
                records_count=len(data),
                requests_per_minute=request_rate,
                estimated_bytes=response_size,
                result=security_result
            )

            save_log(
                conn,
                user_id=user_id,
                action="READ",
                records_count=0,
                requests_per_minute=request_rate,
                bytes_sent=0,
                status="BLOCKED"
            )

            return jsonify({
                "status": "BLOCKED",
                "message": "Suspicious activity detected",
                "risk_level": security_result["risk_level"],
                "attack_type": security_result["attack_type"],
                "reason": security_result["reason"],
                "anomaly_score": security_result["anomaly_score"]
            }), 403

        # Save successful requests
        save_log(
            conn,
            user_id=user_id,
            action="READ",
            records_count=len(data),
            requests_per_minute=request_rate,
            bytes_sent=response_size,
            status="SUCCESS"
        )

        return response

    finally:

        conn.close()


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    return render_template("dashboard.html")


# ==========================================
# SECURITY STATISTICS API
# ==========================================

@app.route("/api/security/stats")
def security_stats():

    conn = get_connection()

    try:

        total = conn.execute("""
            SELECT COUNT(*) FROM access_logs
        """).fetchone()[0]

        successful = conn.execute("""
            SELECT COUNT(*) FROM access_logs
            WHERE status = 'SUCCESS'
        """).fetchone()[0]

        blocked = conn.execute("""
            SELECT COUNT(*) FROM access_logs
            WHERE status = 'BLOCKED'
        """).fetchone()[0]

        table_exists = conn.execute("""
            SELECT name FROM sqlite_master
            WHERE type = 'table'
            AND name = 'security_alerts'
        """).fetchone()

        alerts = []

        if table_exists:

            rows = conn.execute("""
                SELECT * FROM security_alerts
                ORDER BY alert_id DESC
                LIMIT 20
            """).fetchall()

            alerts = [dict(row) for row in rows]

        logs = conn.execute("""
            SELECT * FROM access_logs
            ORDER BY log_id DESC
            LIMIT 20
        """).fetchall()

        return jsonify({
            "total_requests": total,
            "successful": successful,
            "blocked": blocked,
            "alerts": alerts,
            "logs": [dict(log) for log in logs]
        })

    finally:

        conn.close()


# ==========================================
# DDOS TRAFFIC STATISTICS API
# ==========================================

@app.route("/api/security/traffic")
def traffic_statistics():

    metrics = traffic_monitor.get_metrics()

    result = traffic_monitor.analyze_traffic(metrics)

    return jsonify({
        "source": "live_application_traffic",
        **result
    })





# Synthetic DDoS demonstration
@app.route("/api/security/simulate-ddos", methods=["POST"])
def simulate_ddos():

    # Synthetic metrics only - no actual network flood
    metrics = {
        "requests_per_second": 2000,
        "unique_ips": 350,
        "avg_response_time": 1800,
        "error_rate": 0.65
    }

    result = analyze_ddos(metrics)

    if result["mitigation_required"]:
        save_ddos_alert(
            result,
            source="simulation"
        )

    return jsonify(result)


# DDoS alerts API
@app.route("/api/security/ddos-alerts")
def get_ddos_alerts():

    conn = get_connection()

    try:

        rows = conn.execute("""
            SELECT *
            FROM ddos_alerts
            ORDER BY alert_id DESC
            LIMIT 20
        """).fetchall()

        return jsonify([
            dict(row) for row in rows
        ])

    finally:
        conn.close()





# ==========================================
# START SERVER
# ==========================================

if __name__ == "__main__":

    init_database()

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
