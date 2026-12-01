
import random
import pandas as pd

from pathlib import Path
from traffic_features import calculate_z_score


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

TRAINING_PATH = DATA_DIR / "ddos_training_v2.csv"
TEST_PATH = DATA_DIR / "ddos_test_v2.csv"


# Synthetic historical baseline
HISTORICAL_REQUESTS = [
    10, 12, 14, 16, 18,
    20, 22, 24, 26, 28, 30
]


# Synthetic traffic profiles
PROFILES = {
    "NORMAL": {
        "requests": (1, 30),
        "response": (20, 120),
        "errors": (0.0, 0.03),
        "endpoint_entropy": (0.50, 1.0),
        "duplicate_ratio": (0.02, 0.25),
        "invalid_ratio": (0.0, 0.05),
        "interval_variation": (0.5, 1.5)
    },

    "FLASH_CROWD": {
        "requests": (100, 2000),
        "response": (80, 1800),
        "errors": (0.0, 0.65),
        "endpoint_entropy": (0.35, 1.0),
        "duplicate_ratio": (0.05, 0.55),
        "invalid_ratio": (0.0, 0.20),
        "interval_variation": (0.3, 1.8)
    },

    "DDOS": {
        "requests": (100, 2000),
        "response": (80, 1800),
        "errors": (0.0, 0.65),
        "endpoint_entropy": (0.0, 0.65),
        "duplicate_ratio": (0.35, 1.0),
        "invalid_ratio": (0.0, 0.40),
        "interval_variation": (0.1, 1.5)
    }
}


def generate_sample(label, rng):

    profile = PROFILES[label]

    requests = rng.randint(
        *profile["requests"]
    )

    unique_ips = rng.randint(
        1, requests
    )

    source_entropy = (
        0.0 if unique_ips == 1
        else rng.uniform(0.3, 1.0)
    )

    endpoint_entropy = rng.uniform(
        *profile["endpoint_entropy"]
    )

    duplicate_ratio = rng.uniform(
        *profile["duplicate_ratio"]
    )

    invalid_ratio = rng.uniform(
        *profile["invalid_ratio"]
    )

    interval_variation = rng.uniform(
        *profile["interval_variation"]
    )

    return {
        "requests_per_second": requests,

        "unique_ips": unique_ips,

        "avg_response_time": round(
            rng.uniform(*profile["response"]), 2
        ),

        "error_rate": round(
            rng.uniform(*profile["errors"]), 4
        ),

        "source_ip_entropy": round(
            source_entropy, 4
        ),

        "endpoint_entropy": round(
            endpoint_entropy, 4
        ),

        "duplicate_request_ratio": round(
            duplicate_ratio, 4
        ),

        "invalid_request_ratio": round(
            invalid_ratio, 4
        ),

        "interval_variation": round(
            interval_variation, 4
        ),

        "traffic_z_score": calculate_z_score(
            requests,
            HISTORICAL_REQUESTS
        ),

        "label": label
    }


# Training data contains legitimate traffic only
def generate_training_data():

    rng = random.Random(42)

    rows = []

    for _ in range(2500):
        rows.append(
            generate_sample("NORMAL", rng)
        )

    for _ in range(2500):
        rows.append(
            generate_sample("FLASH_CROWD", rng)
        )

    rng.shuffle(rows)

    df = pd.DataFrame(rows)

    df.to_csv(
        TRAINING_PATH,
        index=False
    )

    return df


# Separate evaluation dataset
def generate_test_data():

    rng = random.Random(123)

    rows = []

    for label in [
        "NORMAL",
        "FLASH_CROWD",
        "DDOS"
    ]:

        for _ in range(500):

            rows.append(
                generate_sample(label, rng)
            )

    rng.shuffle(rows)

    df = pd.DataFrame(rows)

    df.to_csv(
        TEST_PATH,
        index=False
    )

    return df


def show_summary(training, testing):

    print("\n=== TRAINING DATA ===")

    print(training["label"].value_counts())

    print(
        f"Total training samples: {len(training)}"
    )

    print("\n=== TEST DATA ===")

    print(testing["label"].value_counts())

    print(
        f"Total test samples: {len(testing)}"
    )

    print("\n=== FEATURE COLUMNS ===")

    for column in training.columns:
        print(column)

    print("\nFiles saved successfully!")

    print(TRAINING_PATH)
    print(TEST_PATH)


if __name__ == "__main__":

    training = generate_training_data()

    testing = generate_test_data()

    show_summary(training, testing)
