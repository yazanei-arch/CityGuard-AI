
import pandas as pd
import joblib

from pathlib import Path
from functools import lru_cache
from sklearn.ensemble import IsolationForest


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

TRAINING_PATH = DATA_DIR / "ddos_training_logs.csv"
MODEL_PATH = DATA_DIR / "ddos_model.joblib"


FEATURES = [
    "requests_per_second",
    "unique_ips",
    "avg_response_time",
    "error_rate"
]


# Train the DDoS detection model
def train_ddos_model():

    df = pd.read_csv(TRAINING_PATH)

    X = df[FEATURES]

    model = IsolationForest(
        n_estimators=100,
        contamination=0.01,
        random_state=42
    )

    model.fit(X)

    joblib.dump(model, MODEL_PATH)

    load_ddos_model.cache_clear()

    print("DDoS model trained successfully!")
    print(f"Training samples: {len(X)}")
    print(f"Model saved to: {MODEL_PATH}")

    return model


# Load the trained model
@lru_cache(maxsize=1)
def load_ddos_model():

    if not MODEL_PATH.exists():
        return train_ddos_model()

    return joblib.load(MODEL_PATH)


# Analyze traffic statistics
def detect_ddos(
    requests_per_second,
    unique_ips,
    avg_response_time,
    error_rate
):

    model = load_ddos_model()

    traffic = pd.DataFrame([{
        "requests_per_second": requests_per_second,
        "unique_ips": unique_ips,
        "avg_response_time": avg_response_time,
        "error_rate": error_rate
    }])

    prediction = model.predict(traffic)[0]

    score = model.decision_function(traffic)[0]

    is_anomaly = bool(prediction == -1)

    return {
        "is_anomaly": is_anomaly,
        "anomaly_score": round(float(score), 4),
        "attack_type": (
            "Possible DDoS" if is_anomaly else None
        ),
        "status": (
            "SUSPICIOUS" if is_anomaly else "NORMAL"
        )
    }


if __name__ == "__main__":

    train_ddos_model()

    print("\n--- Normal Traffic Test ---")

    normal = detect_ddos(
        requests_per_second=15,
        unique_ips=8,
        avg_response_time=65,
        error_rate=0.01
    )

    print(normal)

    print("\n--- Synthetic DDoS Test ---")

    suspicious = detect_ddos(
        requests_per_second=2000,
        unique_ips=350,
        avg_response_time=1800,
        error_rate=0.65
    )

    print(suspicious)
