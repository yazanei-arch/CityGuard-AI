
import time

from collections import deque
from threading import Lock

from ddos_detector import detect_ddos


class TrafficMonitor:

    def __init__(self):

        self.requests = deque()

        self.lock = Lock()

        self.window_seconds = 1


    # Remove old requests
    def remove_old_requests(self, now):

        while self.requests:

            oldest = self.requests[0]

            if now - oldest["timestamp"] >= self.window_seconds:

                self.requests.popleft()

            else:

                break


    # Record completed request
    def record_request(
        self,
        ip_address,
        response_time,
        status_code
    ):

        now = time.monotonic()

        with self.lock:

            self.requests.append({
                "timestamp": now,
                "ip_address": ip_address,
                "response_time": response_time,
                "status_code": status_code
            })

            self.remove_old_requests(now)


    # Calculate current traffic metrics
    def get_metrics(self):

        with self.lock:

            now = time.monotonic()

            self.remove_old_requests(now)

            total = len(self.requests)

            if total == 0:

                return {
                    "requests_per_second": 0,
                    "unique_ips": 0,
                    "avg_response_time": 0,
                    "error_rate": 0
                }

            unique_ips = len({
                req["ip_address"]
                for req in self.requests
            })

            avg_response_time = sum(
                req["response_time"]
                for req in self.requests
            ) / total

            errors = sum(
                1
                for req in self.requests
                if req["status_code"] >= 500
            )

            return {
                "requests_per_second": total,
                "unique_ips": unique_ips,
                "avg_response_time": round(
                    avg_response_time, 2
                ),
                "error_rate": round(
                    errors / total, 4
                )
            }


    # Analyze traffic metrics
    def analyze_traffic(self, metrics=None):

        if metrics is None:

            metrics = self.get_metrics()

        if metrics["requests_per_second"] == 0:

            return {
                **metrics,
                "is_anomaly": False,
                "anomaly_score": None,
                "attack_type": None,
                "status": "IDLE"
            }

        result = detect_ddos(
            requests_per_second=metrics[
                "requests_per_second"
            ],
            unique_ips=metrics["unique_ips"],
            avg_response_time=metrics[
                "avg_response_time"
            ],
            error_rate=metrics["error_rate"]
        )

        return {
            **metrics,
            **result
        }


# Shared traffic monitor
traffic_monitor = TrafficMonitor()


if __name__ == "__main__":

    print("\n--- Normal Traffic ---")

    normal = {
        "requests_per_second": 15,
        "unique_ips": 8,
        "avg_response_time": 65,
        "error_rate": 0.01
    }

    print(
        traffic_monitor.analyze_traffic(normal)
    )

    print("\n--- Synthetic DDoS Traffic ---")

    suspicious = {
        "requests_per_second": 2000,
        "unique_ips": 350,
        "avg_response_time": 1800,
        "error_rate": 0.65
    }

    print(
        traffic_monitor.analyze_traffic(suspicious)
    )
