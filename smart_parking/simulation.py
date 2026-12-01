
import requests
import random
import time

BASE_URL = "http://127.0.0.1:5001"

statistics = {
    "total_requests": 0,
    "successful": 0,
    "blocked": 0,
    "errors": 0
}


def send_request(user_id, limit):

    statistics["total_requests"] += 1

    try:

        response = requests.get(
            f"{BASE_URL}/api/parking",
            params={
                "user_id": user_id,
                "limit": limit
            },
            timeout=10
        )

        if response.status_code == 200:

            statistics["successful"] += 1

            data = response.json()

            print(
                f"[SUCCESS] User {user_id} | "
                f"Requested: {limit} | "
                f"Received: {data['records_count']}"
            )

        elif response.status_code == 403:

            statistics["blocked"] += 1

            data = response.json()

            print(
                f"[BLOCKED] User {user_id} | "
                f"Requested: {limit}"
            )

            print(
                f"Risk: {data.get('risk_level')}"
            )

            print(
                f"Reason: {data.get('reason')}"
            )

            print(
                f"AI Score: {data.get('anomaly_score')}"
            )

        else:

            statistics["errors"] += 1

            print(
                f"[ERROR] HTTP {response.status_code}"
            )

    except requests.RequestException as error:

        statistics["errors"] += 1

        print(f"[ERROR] {error}")


def simulate_normal_activity(count=15):

    print("\n=== NORMAL ACTIVITY ===\n")

    for _ in range(count):

        role = random.choice([
            "customer",
            "employee",
            "admin"
        ])

        if role == "customer":

            user_id = random.randint(1, 1000)
            limit = random.randint(3, 8)

        elif role == "employee":

            user_id = random.randint(1001, 1020)
            limit = random.randint(10, 25)

        else:

            user_id = random.randint(1021, 1023)
            limit = random.randint(20, 40)

        send_request(user_id, limit)

        time.sleep(1)


def simulate_attack():

    print("\n=== DATA EXFILTRATION SIMULATION ===\n")

    # Authorized local demo with fictional data
    send_request(
        user_id=1001,
        limit=5000
    )


def show_summary():

    print("\n=== SIMULATION SUMMARY ===\n")

    for key, value in statistics.items():

        print(f"{key}: {value}")


def run_simulation():

    print("\nCityGuard AI - Smart Parking")
    print("Starting security simulation...")

    simulate_normal_activity(15)

    time.sleep(2)

    simulate_attack()

    time.sleep(2)

    print("\n=== RETURN TO NORMAL ACTIVITY ===")

    simulate_normal_activity(5)

    show_summary()


if __name__ == "__main__":

    run_simulation()
