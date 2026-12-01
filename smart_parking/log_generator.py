
import random
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

TRAINING_PATH = DATA_DIR / "training_logs.csv"

random.seed(42)


# Normal behavior for each user role
ROLE_PROFILES = {
    "customer": {
        "records": (1, 15),
        "requests": (1, 5)
    },
    "employee": {
        "records": (5, 50),
        "requests": (1, 15)
    },
    "admin": {
        "records": (10, 100),
        "requests": (1, 20)
    }
}


def generate_normal_log(role):

    profile = ROLE_PROFILES[role]

    records_count = random.randint(
        *profile["records"]
    )

    requests_per_minute = random.randint(
        *profile["requests"]
    )

    bytes_sent = 70 + records_count * random.randint(
        170, 220
    )

    return {
        "role": role,
        "records_count": records_count,
        "requests_per_minute": requests_per_minute,
        "bytes_sent": bytes_sent
    }


def generate_training_data(count=5000):

    logs = []

    for _ in range(count):

        role = random.choices(
            ["customer", "employee", "admin"],
            weights=[60, 30, 10],
            k=1
        )[0]

        log = generate_normal_log(role)

        logs.append(log)

    df = pd.DataFrame(logs)

    df.to_csv(TRAINING_PATH, index=False)

    print("Training data generated successfully!")
    print(f"Total records: {len(df)}")

    print("\nRecords by role:")
    print(df["role"].value_counts())

    print("\nSample data:")
    print(df.head(10))

    print(f"\nFile saved to: {TRAINING_PATH}")

    return df


if __name__ == "__main__":
    generate_training_data()
