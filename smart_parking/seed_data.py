
import random
from datetime import datetime, timedelta
from database import get_connection, init_database


LOCATIONS = [
    "Parking Zone A",
    "Parking Zone B",
    "Parking Zone C",
    "City Center",
    "Municipality Parking",
    "Shopping Center",
    "Central Station",
    "Public Parking"
]


def seed_users(conn):

    users = []

    # Generate customers
    for i in range(1, 1001):
        users.append((f"customer_{i}", "customer"))

    # Generate employees
    for i in range(1, 21):
        users.append((f"employee_{i}", "employee"))

    # Generate administrators
    for i in range(1, 4):
        users.append((f"admin_{i}", "admin"))

    conn.executemany("""
        INSERT OR IGNORE INTO users (username, role)
        VALUES (?, ?)
    """, users)

    conn.commit()

    print("Users created successfully!")


def seed_parking_records(conn):

    count = conn.execute("""
        SELECT COUNT(*) FROM parking_records
    """).fetchone()[0]

    if count > 0:
        print("Parking records already exist.")
        return

    customers = conn.execute("""
        SELECT user_id
        FROM users
        WHERE role = 'customer'
    """).fetchall()

    customer_ids = [
        customer["user_id"]
        for customer in customers
    ]

    # Assign a fictional vehicle to each customer
    vehicles = {
        user_id: f"DEMO-{user_id:06d}"
        for user_id in customer_ids
    }

    records = []

    for _ in range(10000):

        user_id = random.choice(customer_ids)

        entry_time = datetime.now() - timedelta(
            days=random.randint(1, 90),
            minutes=random.randint(0, 1440)
        )

        duration = random.randint(15, 480)

        exit_time = entry_time + timedelta(
            minutes=duration
        )

        payment = round((duration / 60) * 6, 2)

        records.append((
            user_id,
            vehicles[user_id],
            random.choice(LOCATIONS),
            entry_time.isoformat(),
            exit_time.isoformat(),
            payment
        ))

    conn.executemany("""
        INSERT INTO parking_records (
            user_id,
            license_plate,
            location,
            entry_time,
            exit_time,
            payment
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, records)

    conn.commit()

    print("10,000 parking records created!")


def show_statistics(conn):

    print("\n--- Database Statistics ---")

    for table in [
        "users",
        "parking_records",
        "access_logs"
    ]:

        count = conn.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]

        print(f"{table}: {count}")


def seed_database():

    init_database()

    conn = get_connection()

    try:
        seed_users(conn)
        seed_parking_records(conn)
        show_statistics(conn)

    finally:
        conn.close()


if __name__ == "__main__":
    seed_database()
