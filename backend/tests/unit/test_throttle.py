from app.services.throttle import SlidingWindowLimiter


def test_blocks_after_limit_and_reports_retry_after() -> None:
    limiter = SlidingWindowLimiter(limit=3, window_s=60)
    for second in range(3):
        assert limiter.retry_after("k", now=float(second)) == 0
        limiter.hit("k", now=float(second))
    assert limiter.retry_after("k", now=10.0) == 50


def test_window_slides() -> None:
    limiter = SlidingWindowLimiter(limit=2, window_s=60)
    limiter.hit("k", now=0.0)
    limiter.hit("k", now=30.0)
    assert limiter.retry_after("k", now=59.0) > 0
    assert limiter.retry_after("k", now=60.5) == 0


def test_reset_and_independent_keys() -> None:
    limiter = SlidingWindowLimiter(limit=1, window_s=60)
    limiter.hit("a", now=0.0)
    assert limiter.retry_after("a", now=1.0) > 0
    assert limiter.retry_after("b", now=1.0) == 0
    limiter.reset("a")
    assert limiter.retry_after("a", now=1.0) == 0
