
import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import IsolationForest


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

TRAINING_PATH = DATA_DIR / "training_logs.csv"
MODEL_PATH = DATA_DIR / "anomaly_models.joblib"


FEATURES = [
    "records_count",
    "requests_per_minute",
    "bytes_sent"
]


# Train a separate model for each user role
def train_models():

    df = pd.read_csv(TRAINING_PATH)

    models = {}

    for role in ["customer", "employee", "admin"]:

        role_data = df[df["role"] == role]

        X = role_data[FEATURES]

        model = IsolationForest(
            n_estimators=100,
            contamination=0.01,
            random_state=42
        )

        model.fit(X)

        models[role] = model

        print(
            f"Model trained for {role}: "
            f"{len(X)} samples"
        )

    joblib.dump(models, MODEL_PATH)

    print("\nAll models trained successfully!")
    print(f"Models saved to: {MODEL_PATH}")

    return models


# Load trained models
def load_models():

    if not MODEL_PATH.exists():
        return train_models()

    return joblib.load(MODEL_PATH)


# Analyze user activity
def detect_anomaly(
    role,
    records_count,
    requests_per_minute,
    bytes_sent
):

    models = load_models()

    if role not in models:
        raise ValueError("Invalid user role")

    model = models[role]

    activity = pd.DataFrame([{
        "records_count": records_count,
        "requests_per_minute": requests_per_minute,
        "bytes_sent": bytes_sent
    }])

    prediction = model.predict(activity)[0]

    score = model.decision_function(activity)[0]

    is_anomaly = bool(prediction == -1)

    return {
        "role": role,
        "is_anomaly": is_anomaly,
        "anomaly_score": round(float(score), 4),
        "status": (
            "SUSPICIOUS" if is_anomaly
            else "NORMAL"
        )
    }


# Test the trained models
if __name__ == "__main__":

    train_models()

    print("\n--- Normal Activity Test ---")

    normal = detect_anomaly(
        role="employee",
        records_count=10,
        requests_per_minute=3,
        bytes_sent=2000
    )

    print(normal)

    print("\n--- Suspicious Activity Test ---")

    suspicious = detect_anomaly(
        role="employee",
        records_count=5000,
        requests_per_minute=350,
        bytes_sent=1000000
    )

    print(suspicious)
