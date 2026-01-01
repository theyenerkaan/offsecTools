"""Rate limiter for waX scanner."""

import time
import asyncio
import logging
from collections import deque
from typing import Optional
from threading import Lock

logger = logging.getLogger(__name__)


class RateLimiter:
    """
    Rate limiter to control request frequency and prevent overwhelming targets.
    Thread-safe implementation with configurable rates.
    """

    def __init__(
        self,
        requests_per_minute: int = 60,
        request_delay: float = 0.5,
        max_concurrent: int = 5,
    ) -> None:
        """Initialize rate limiter.

        Args:
            requests_per_minute: Maximum requests per minute.
            request_delay: Minimum delay between requests in seconds.
            max_concurrent: Maximum concurrent requests.
        """
        self.requests_per_minute = requests_per_minute
        self.request_delay = request_delay
        self.max_concurrent = max_concurrent

        self._request_times: deque = deque()
        self._lock = Lock()
        self._semaphore = asyncio.Semaphore(max_concurrent)

        logger.info(
            f"Rate limiter: {requests_per_minute}/min, "
            f"{request_delay}s delay, {max_concurrent} concurrent"
        )

    def wait_if_needed(self) -> None:
        """Block if rate limit would be exceeded.

        This method implements both per-minute and per-request rate limiting.
        """
        with self._lock:
            current_time = time.time()

            # Remove requests older than 1 minute
            cutoff_time = current_time - 60
            while self._request_times and self._request_times[0] < cutoff_time:
                self._request_times.popleft()

            # Check if we've hit the per-minute limit
            if len(self._request_times) >= self.requests_per_minute:
                # Calculate how long to wait
                oldest_request = self._request_times[0]
                wait_time = 60 - (current_time - oldest_request)

                if wait_time > 0:
                    logger.debug(f"Rate limit reached, waiting {wait_time:.2f}s")
                    time.sleep(wait_time)
                    current_time = time.time()

                # Clean up again after waiting
                cutoff_time = current_time - 60
                while self._request_times and self._request_times[0] < cutoff_time:
                    self._request_times.popleft()

            # Check request delay
            if self._request_times and self.request_delay > 0:
                time_since_last = current_time - self._request_times[-1]
                if time_since_last < self.request_delay:
                    delay = self.request_delay - time_since_last
                    logger.debug(f"Request delay: waiting {delay:.2f}s")
                    time.sleep(delay)
                    current_time = time.time()

            # Record this request
            self._request_times.append(current_time)

    async def acquire(self) -> None:
        """Acquire permission for async request (respects concurrency limit)."""
        await self._semaphore.acquire()

    def release(self) -> None:
        """Release concurrent request slot."""
        self._semaphore.release()

    def get_stats(self) -> dict:
        """Get current rate limiter statistics.

        Returns:
            Dictionary with current stats.
        """
        with self._lock:
            current_time = time.time()
            cutoff_time = current_time - 60

            # Count recent requests
            recent_requests = sum(1 for t in self._request_times if t >= cutoff_time)

            return {
                "requests_last_minute": recent_requests,
                "max_per_minute": self.requests_per_minute,
                "utilization_percent": (recent_requests / self.requests_per_minute * 100)
                if self.requests_per_minute > 0
                else 0,
                "request_delay": self.request_delay,
                "max_concurrent": self.max_concurrent,
            }

    def reset(self) -> None:
        """Reset rate limiter state."""
        with self._lock:
            self._request_times.clear()
            logger.info("Rate limiter reset")

    def __repr__(self) -> str:
        """String representation."""
        stats = self.get_stats()
        return (
            f"RateLimiter({stats['requests_last_minute']}/{self.requests_per_minute} rpm, "
            f"{self.request_delay}s delay)"
        )
