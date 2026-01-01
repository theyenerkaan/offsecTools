"""Rate limiting for HTTP requests."""

import asyncio
import time
from collections import deque


class RateLimiter:
    """Token bucket rate limiter."""

    def __init__(self, rate: float, max_concurrent: int = 10) -> None:
        """
        Initialize rate limiter.
        
        Args:
            rate: Requests per second
            max_concurrent: Maximum concurrent requests
        """
        self.rate = rate
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._tokens = rate
        self._last_update = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Acquire permission to make a request."""
        async with self._semaphore:
            while True:
                async with self._lock:
                    now = time.monotonic()
                    elapsed = now - self._last_update
                    self._tokens = min(self.rate, self._tokens + elapsed * self.rate)
                    self._last_update = now

                    if self._tokens >= 1.0:
                        self._tokens -= 1.0
                        return

                await asyncio.sleep(0.1)


class SimpleRateLimiter:
    """Simple synchronous rate limiter using sliding window."""

    def __init__(self, rate: float) -> None:
        """Initialize with requests per second."""
        self.rate = rate
        self.interval = 1.0 / rate if rate > 0 else 0
        self.requests: deque[float] = deque()

    def acquire(self) -> None:
        """Wait if necessary to respect rate limit."""
        now = time.monotonic()
        
        # Remove requests older than 1 second
        while self.requests and self.requests[0] < now - 1.0:
            self.requests.popleft()

        # If we've hit the rate limit, wait
        if len(self.requests) >= self.rate:
            sleep_time = 1.0 - (now - self.requests[0])
            if sleep_time > 0:
                time.sleep(sleep_time)
            self.requests.popleft()

        self.requests.append(time.monotonic())
