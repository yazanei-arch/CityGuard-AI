
from rate_limiter import RateLimiter


# Test normal traffic
def test_normal_requests():

    limiter = RateLimiter(
        max_requests=3,
        window_seconds=10
    )

    assert limiter.allow_request("192.0.2.1")
    assert limiter.allow_request("192.0.2.1")


# Test excessive requests
def test_excessive_requests_blocked():

    limiter = RateLimiter(
        max_requests=3,
        window_seconds=10
    )

    for _ in range(3):
        assert limiter.allow_request("192.0.2.1")

    assert not limiter.allow_request("192.0.2.1")


# Test service availability for other users
def test_other_users_can_continue():

    limiter = RateLimiter(
        max_requests=2,
        window_seconds=10
    )

    assert limiter.allow_request("192.0.2.1")
    assert limiter.allow_request("192.0.2.1")

    assert not limiter.allow_request("192.0.2.1")

    assert limiter.allow_request("192.0.2.2")


# Test distributed traffic limit
def test_global_traffic_limit():

    limiter = RateLimiter(
        max_requests=10,
        global_limit=3,
        window_seconds=10
    )

    assert limiter.allow_request("192.0.2.1")
    assert limiter.allow_request("192.0.2.2")
    assert limiter.allow_request("192.0.2.3")

    assert not limiter.allow_request("192.0.2.4")
