
import random
import pandas as pd
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

TRAINING_PATH = DATA_DIR / "ddos_training_logs.csv"

random.seed(42)


def generate_normal_traffic():

    requests_per_second = random.randint(1, 30)

    unique_ips = random.randint(
        1, min(requests_per_second, 20)
    )

    avg_response_time = round(
        20 + requests_per_second * 2
        + random.uniform(0, 30),
        2
    )

    error_rate = round(
        random.uniform(0, 0.03),
        4
    )

    return {
        "requests_per_second": requests_per_second,
        "unique_ips": unique_ips,
        "avg_response_time": avg_response_time,
        "error_rate": error_rate
    }


def generate_training_data(count=5000):

    logs = []

    for _ in range(count):

        logs.append(generate_normal_traffic())

    df = pd.DataFrame(logs)

    df.to_csv(TRAINING_PATH, index=False)

    print("DDoS training data generated successfully!")

    print(f"Total samples: {len(df)}")

    print("\nSample data:")
    print(df.head(10))

    print("\nTraffic statistics:")
    print(df.describe())

    print(f"\nFile saved to: {TRAINING_PATH}")

    return df


if __name__ == "__main__":

    generate_training_data()
