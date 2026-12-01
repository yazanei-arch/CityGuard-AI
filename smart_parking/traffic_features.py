
import math

from collections import Counter
from statistics import mean, pstdev


# Shannon Entropy
def shannon_entropy(values):

    if not values:
        return 0.0

    counts = Counter(values)
    total = len(values)

    entropy = 0.0

    for count in counts.values():

        probability = count / total

        entropy -= probability * math.log2(
            probability
        )

    return round(entropy, 4)


# Normalized Shannon Entropy
def normalized_entropy(values):

    unique_count = len(set(values))

    if unique_count <= 1:
        return 0.0

    entropy = shannon_entropy(values)

    max_entropy = math.log2(unique_count)

    return round(
        min(1.0, entropy / max_entropy),
        4
    )


# Z-Score
def calculate_z_score(value, historical_values):

    if len(historical_values) < 2:
        return None

    average = mean(historical_values)

    std = pstdev(historical_values)

    if std == 0:
        return None

    return round(
        (value - average) / std,
        4
    )


# Repeated request ratio
def calculate_duplicate_ratio(signatures):

    if not signatures:
        return 0.0

    counts = Counter(signatures)

    duplicates = sum(
        count - 1
        for count in counts.values()
    )

    return round(
        duplicates / len(signatures),
        4
    )


# Variation in request intervals
def calculate_interval_variation(timestamps):

    if len(timestamps) < 3:
        return None

    timestamps = sorted(timestamps)

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    average = mean(intervals)

    if average == 0:
        return None

    return round(
        pstdev(intervals) / average,
        4
    )


# Extract features from a traffic window
def extract_traffic_features(
    logs,
    historical_requests,
    window_seconds=1
):

    if window_seconds <= 0:
        raise ValueError("Invalid monitoring window")

    if not logs:
        return None

    ips = [
        log["ip_address"]
        for log in logs
    ]

    endpoints = [
        log["endpoint"]
        for log in logs
    ]

    signatures = [
        log["signature"]
        for log in logs
    ]

    timestamps = [
        log["timestamp"]
        for log in logs
    ]

    total = len(logs)

    requests_per_second = total / window_seconds

    server_errors = sum(
        1 for log in logs
        if log["status_code"] >= 500
    )

    invalid_requests = sum(
        1 for log in logs
        if log["status_code"] in (400, 404, 405, 422)
    )

    return {
        "requests_per_second": requests_per_second,

        "unique_ips": len(set(ips)),

        "avg_response_time": round(
            mean([
                log["response_time"]
                for log in logs
            ]),
            2
        ),

        "error_rate": round(
            server_errors / total,
            4
        ),

        "source_ip_entropy": normalized_entropy(ips),

        "endpoint_entropy": normalized_entropy(
            endpoints
        ),

        "duplicate_request_ratio":
            calculate_duplicate_ratio(signatures),

        "invalid_request_ratio": round(
            invalid_requests / total,
            4
        ),

        "interval_variation":
            calculate_interval_variation(timestamps),

        "traffic_z_score": calculate_z_score(
            requests_per_second,
            historical_requests
        )
    }


# Basic mathematical tests
if __name__ == "__main__":

    print("--- Shannon Entropy ---")

    balanced = ["A", "B", "C", "D"]

    concentrated = ["A", "A", "A", "A"]

    print(
        "Balanced distribution:",
        shannon_entropy(balanced)
    )

    print(
        "Concentrated distribution:",
        shannon_entropy(concentrated)
    )

    print("\n--- Duplicate Ratio ---")

    print(
        calculate_duplicate_ratio(
            ["A", "A", "A", "B"]
        )
    )

    print("\n--- Z-Score ---")

    print(
        calculate_z_score(
            50,
            [10, 12, 14, 16, 18]
        )
    )
