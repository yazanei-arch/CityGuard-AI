
import pytest
import sqlite3

import database
from seed_data import seed_database
from server import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):

    # Use a separate database for testing
    original_path = database.DB_PATH

    database.DB_PATH = (
        tmp_path_factory.mktemp("parking_tests")
        / "test_parking.db"
    )

    seed_database()

    app.config["TESTING"] = True

    try:
        with app.test_client() as test_client:
            yield test_client

    finally:
        database.DB_PATH = original_path
        app.config["TESTING"] = False


def test_server_online(client):

    response = client.get("/")

    assert response.status_code == 200
    assert response.json["status"] == "online"


def test_normal_employee(client):

    response = client.get(
        "/api/parking?user_id=1001&limit=10"
    )

    assert response.status_code == 200
    assert response.json["records_count"] == 10


def test_normal_admin(client):

    response = client.get(
        "/api/parking?user_id=1021&limit=30"
    )

    assert response.status_code == 200
    assert response.json["records_count"] == 30


def test_customer_privacy(client):

    response = client.get(
        "/api/parking?user_id=1&limit=5"
    )

    assert response.status_code == 200

    for record in response.json["records"]:
        assert record["user_id"] == 1


def test_data_exfiltration_blocked(client):

    response = client.get(
        "/api/parking?user_id=1001&limit=5000"
    )

    assert response.status_code == 403
    assert response.json["status"] == "BLOCKED"


def test_no_data_leak(client):

    response = client.get(
        "/api/parking?user_id=1001&limit=5000"
    )

    assert response.status_code == 403
    assert "records" not in response.json


def test_unknown_user(client):

    response = client.get(
        "/api/parking?user_id=999999&limit=10"
    )

    assert response.status_code == 404


def test_invalid_limit(client):

    response = client.get(
        "/api/parking?user_id=1001&limit=-5"
    )

    assert response.status_code == 400


def test_security_alert_saved(client):

    response = client.get(
        "/api/parking?user_id=1001&limit=5000"
    )

    assert response.status_code == 403

    conn = database.get_connection()

    try:
        alert = conn.execute("""
            SELECT *
            FROM security_alerts
            ORDER BY alert_id DESC
            LIMIT 1
        """).fetchone()

        assert alert is not None
        assert alert["status"] == "BLOCKED"
        assert alert["user_id"] == 1001
        assert alert["records_count"] == 5000

    finally:
        conn.close()


def test_service_after_attack(client):

    attack = client.get(
        "/api/parking?user_id=1001&limit=5000"
    )

    assert attack.status_code == 403

    normal = client.get(
        "/api/parking?user_id=1005&limit=10"
    )

    assert normal.status_code == 200


def test_dashboard(client):

    response = client.get("/dashboard")

    assert response.status_code == 200


def test_security_statistics(client):

    response = client.get("/api/security/stats")

    assert response.status_code == 200

    data = response.json

    assert "total_requests" in data
    assert "successful" in data
    assert "blocked" in data
    assert "alerts" in data
    assert "logs" in data

    assert data["total_requests"] == (
        data["successful"] + data["blocked"]
    )
