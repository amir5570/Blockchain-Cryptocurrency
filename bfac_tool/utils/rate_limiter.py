"""Token bucket rate limiter.

Provides global rate limiting across all workers to prevent
target flooding during concurrent scans.

Implements the token bucket algorithm:
- Tokens are added at a fixed rate
- Each request consumes one token
- If no tokens available, the caller waits
"""

import threading
import time


class TokenBucketRateLimiter:
    """Thread-safe token bucket rate limiter.

    Args:
        rate: Maximum requests per second.
        burst: Maximum burst size (bucket capacity). Defaults to rate.
    """

    def __init__(self, rate: float, burst: int = 0) -> None:
        if rate <= 0:
            raise ValueError("Rate must be positive")

        self._rate = rate
        self._burst = burst if burst > 0 else max(1, int(rate))
        self._tokens = float(self._burst)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    @property
    def rate(self) -> float:
        """Current rate limit (requests per second)."""
        return self._rate

    def _refill(self) -> None:
        """Add tokens based on elapsed time since last refill."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        new_tokens = elapsed * self._rate
        self._tokens = min(self._burst, self._tokens + new_tokens)
        self._last_refill = now

    def acquire(self, timeout: float = 30.0) -> bool:
        """Acquire a token, blocking until one is available.

        Args:
            timeout: Maximum seconds to wait for a token.

        Returns:
            True if token acquired, False if timed out.
        """
        deadline = time.monotonic() + timeout

        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True

                wait_time = (1.0 - self._tokens) / self._rate

            if time.monotonic() + wait_time > deadline:
                return False

            time.sleep(min(wait_time, 0.1))

    def try_acquire(self) -> bool:
        """Try to acquire a token without blocking.

        Returns:
            True if token was available and acquired, False otherwise.
        """
        with self._lock:
            self._refill()
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


class NoOpRateLimiter:
    """No-op rate limiter that always permits requests.

    Used when rate limiting is disabled (rate_limit=0).
    """

    @property
    def rate(self) -> float:
        return 0.0

    def acquire(self, timeout: float = 30.0) -> bool:
        return True

    def try_acquire(self) -> bool:
        return True


def create_rate_limiter(
    rate: float,
    burst: int = 0,
) -> TokenBucketRateLimiter | NoOpRateLimiter:
    """Factory to create appropriate rate limiter.

    Args:
        rate: Requests per second. 0 or negative disables rate limiting.
        burst: Burst capacity.

    Returns:
        TokenBucketRateLimiter if rate > 0, else NoOpRateLimiter.
    """
    if rate <= 0:
        return NoOpRateLimiter()
    return TokenBucketRateLimiter(rate=rate, burst=burst)
