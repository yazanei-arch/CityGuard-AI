
import pandas as pd
import joblib

from pathlib import Path
from functools import lru_cache
from sklearn.ensemble import IsolationForest


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

TRAINING_PATH = DATA_DIR / "ddos_training_v2.csv"
MODEL_PATH = DATA_DIR / "ddos_model_v2.joblib"


FEATURES = [
    "requests_per_second",
    "unique_ips",
    "avg_response_time",
    "error_rate",
    "source_ip_entropy",
    "endpoint_entropy",
    "duplicate_request_ratio",
    "invalid_request_ratio",
    "interval_variation",
    "traffic_z_score"
]


# Train the improved AI model
def train_ddos_model_v2():

    df = pd.read_csv(TRAINING_PATH)

    legitimate = df[
        df["label"].isin(["NORMAL", "FLASH_CROWD"])
    ]

    X = legitimate[FEATURES]

    model = IsolationForest(
        n_estimators=200,
        contamination=0.02,
        random_state=42
    )

    model.fit(X)

    joblib.dump(model, MODEL_PATH)

    load_ddos_model_v2.cache_clear()

    print("Improved DDoS model trained successfully!")
    print(f"Training samples: {len(X)}")
    print(f"Number of features: {len(FEATURES)}")
    print(f"Model saved to: {MODEL_PATH}")

    return model


@lru_cache(maxsize=1)
def load_ddos_model_v2():

    if not MODEL_PATH.exists():
        return train_ddos_model_v2()

    return joblib.load(MODEL_PATH)


# Hybrid behavioral and anomaly detection
def analyze_traffic_v2(metrics):

    model = load_ddos_model_v2()

    X = pd.DataFrame(
        [metrics],
        columns=FEATURES
    )

    if X.isna().any().any():
        raise ValueError("Missing traffic features")

    prediction = model.predict(X)[0]

    score = float(
        model.decision_function(X)[0]
    )

    is_anomaly = bool(prediction == -1)

    reasons = []

    high_traffic = metrics["traffic_z_score"] > 3

    if high_traffic:
        reasons.append("Unusual traffic volume")

    if is_anomaly:
        reasons.append("AI detected abnormal behavior")

    behavioral_score = 0

    if metrics["duplicate_request_ratio"] > 0.55:

        behavioral_score += 1
        reasons.append("High duplicate request ratio")

    if metrics["endpoint_entropy"] < 0.35:

        behavioral_score += 1
        reasons.append("Low endpoint diversity")

    if metrics["invalid_request_ratio"] > 0.20:

        behavioral_score += 1
        reasons.append("High invalid request ratio")

    if metrics["interval_variation"] < 0.30:

        behavioral_score += 1
        reasons.append("Repetitive request timing")

    # Decision engine
    if high_traffic and behavioral_score >= 2:

        status = "SUSPECTED_DDOS"
        risk_level = "HIGH"
        mitigation_required = True

    elif high_traffic and is_anomaly:

        status = "SUSPICIOUS_TRAFFIC"
        risk_level = "MEDIUM"
        mitigation_required = False

    elif high_traffic and behavioral_score == 0:

        status = "FLASH_CROWD"
        risk_level = "LOW"
        mitigation_required = False

        reasons.append(
            "Traffic resembles legitimate surge"
        )

    elif is_anomaly or behavioral_score > 0:

        status = "SUSPICIOUS_TRAFFIC"
        risk_level = "MEDIUM"
        mitigation_required = False

    else:

        status = "NORMAL"
        risk_level = "LOW"
        mitigation_required = False

        reasons.append("Normal traffic behavior")

    return {
        **metrics,
        "is_anomaly": is_anomaly,
        "anomaly_score": round(score, 4),
        "behavioral_score": behavioral_score,
        "status": status,
        "risk_level": risk_level,
        "mitigation_required": mitigation_required,
        "attack_type": (
            "Possible DDoS"
            if status == "SUSPECTED_DDOS"
            else None
        ),
        "reason": " | ".join(reasons)
    }


if __name__ == "__main__":

    train_ddos_model_v2()
