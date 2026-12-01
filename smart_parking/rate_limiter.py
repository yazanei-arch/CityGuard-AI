
import time

from collections import deque
from threading import Lock


class RateLimiter:

    def __init__(
        self,
        max_requests=30,
        window_seconds=10,
        global_limit=100
    ):

        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.global_limit = global_limit

        self.requests = {}
        self.global_requests = deque()

        self.lock = Lock()


    def allow_request(self, ip_address):

        with self.lock:

            now = time.monotonic()

            # Remove expired requests
            for ip in list(self.requests):

                timestamps = self.requests[ip]

                while timestamps and (
                    now - timestamps[0]
                    >= self.window_seconds
                ):
                    timestamps.popleft()

                if not timestamps:
                    del self.requests[ip]

            while self.global_requests and (
                now - self.global_requests[0]
                >= self.window_seconds
            ):
                self.global_requests.popleft()

            timestamps = self.requests.get(ip_address)

            # Check global server limit
            if len(self.global_requests) >= self.global_limit:
                return False

            # Check individual source limit
            if timestamps is not None:

                if len(timestamps) >= self.max_requests:
                    return False

            else:

                timestamps = deque()
                self.requests[ip_address] = timestamps

            timestamps.append(now)
            self.global_requests.append(now)

            return True


rate_limiter = RateLimiter()
