
import time
import pandas as pd

from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from ddos_detector import load_ddos_model
from ddos_detector_v2 import (
    analyze_traffic_v2,
    load_ddos_model_v2,
    FEATURES
)

from ddos_response import analyze_ddos


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

TEST_PATH = DATA_DIR / "ddos_test_v2.csv"
RESULTS_PATH = DATA_DIR / "ddos_evaluation.csv"
SUMMARY_PATH = DATA_DIR / "ddos_comparison.csv"


# ==========================================
# EVALUATE ORIGINAL MODEL
# ==========================================

def predict_v1(metrics):

    result = analyze_ddos(metrics)

    return {
        "prediction": int(
            result["mitigation_required"]
        ),
        "status": result["status"]
    }


# ==========================================
# EVALUATE IMPROVED MODEL
# ==========================================

def predict_v2(metrics):

    result = analyze_traffic_v2(metrics)

    return {
        "prediction": int(
            result["mitigation_required"]
        ),
        "status": result["status"]
    }


# ==========================================
# CALCULATE EVALUATION METRICS
# ==========================================

def calculate_metrics(
    df,
    prediction_column,
    time_column
):

    actual = df["actual"]
    predicted = df[prediction_column]

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1]
    ).ravel()

    flash_crowd = df[
        df["label"] == "FLASH_CROWD"
    ]

    flash_false_positive_rate = (
        flash_crowd[prediction_column].mean()
    )

    return {
        "Accuracy (%)": round(
            accuracy_score(actual, predicted) * 100,
            2
        ),

        "Precision (%)": round(
            precision_score(
                actual,
                predicted,
                zero_division=0
            ) * 100,
            2
        ),

        "Recall (%)": round(
            recall_score(
                actual,
                predicted,
                zero_division=0
            ) * 100,
            2
        ),

        "F1 Score (%)": round(
            f1_score(
                actual,
                predicted,
                zero_division=0
            ) * 100,
            2
        ),

        "False Positive Rate (%)": round(
            fp / (fp + tn) * 100,
            2
        ),

        "False Negative Rate (%)": round(
            fn / (fn + tp) * 100,
            2
        ),

        "Flash Crowd FPR (%)": round(
            flash_false_positive_rate * 100,
            2
        ),

        "True Positives": int(tp),

        "True Negatives": int(tn),

        "False Positives": int(fp),

        "False Negatives": int(fn),

        "Average Detection Time (ms)": round(
            df[time_column].mean(),
            4
        )
    }


# ==========================================
# RUN EVALUATION
# ==========================================

def evaluate_models():

    df = pd.read_csv(TEST_PATH)

    print("Loading models...")

    load_ddos_model()
    load_ddos_model_v2()

    print(f"Testing samples: {len(df)}")

    results = []

    for index, row in df.iterrows():

        metrics = row[FEATURES].to_dict()

        actual = int(row["label"] == "DDOS")

        # Original model
        start = time.perf_counter()

        v1 = predict_v1(metrics)

        v1_time = (
            time.perf_counter() - start
        ) * 1000

        # Improved model
        start = time.perf_counter()

        v2 = predict_v2(metrics)

        v2_time = (
            time.perf_counter() - start
        ) * 1000

        results.append({
            "label": row["label"],
            "actual": actual,

            "v1_prediction": v1["prediction"],
            "v1_status": v1["status"],
            "v1_time_ms": v1_time,

            "v2_prediction": v2["prediction"],
            "v2_status": v2["status"],
            "v2_time_ms": v2_time
        })

        if (index + 1) % 100 == 0:

            print(
                f"Processed {index + 1}/{len(df)}"
            )

    results_df = pd.DataFrame(results)

    results_df.to_csv(
        RESULTS_PATH,
        index=False
    )

    v1_metrics = calculate_metrics(
        results_df,
        "v1_prediction",
        "v1_time_ms"
    )

    v2_metrics = calculate_metrics(
        results_df,
        "v2_prediction",
        "v2_time_ms"
    )

    comparison = pd.DataFrame({
        "Model V1": v1_metrics,
        "Model V2": v2_metrics
    })

    comparison.to_csv(SUMMARY_PATH)

    print("\n=== MODEL COMPARISON ===\n")

    print(comparison.to_string())

    print("\n=== V1 CONFUSION MATRIX ===")

    print(confusion_matrix(
        results_df["actual"],
        results_df["v1_prediction"],
        labels=[0, 1]
    ))

    print("\n=== V2 CONFUSION MATRIX ===")

    print(confusion_matrix(
        results_df["actual"],
        results_df["v2_prediction"],
        labels=[0, 1]
    ))

    print("\n=== V2 TRAFFIC CLASSIFICATION ===")

    print(pd.crosstab(
        results_df["label"],
        results_df["v2_status"]
    ).to_string())

    print("\nEvaluation completed!")

    print(f"Results: {RESULTS_PATH}")
    print(f"Summary: {SUMMARY_PATH}")


if __name__ == "__main__":

    evaluate_models()
