"""HTTP client with scope and rate limiting."""

import httpx
from typing import Any

from atlas.core.config import RateLimitConfig
from atlas.core.rate_limit import SimpleRateLimiter
from atlas.core.scope import ScopeGuard


class ATLASHttpClient:
    """HTTP client with built-in scope checking and rate limiting."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        rate_config: RateLimitConfig,
        user_agent: str = "ATLAS/0.1.0",
    ) -> None:
        """Initialize HTTP client."""
        self.scope_guard = scope_guard
        self.rate_limiter = SimpleRateLimiter(rate_config.requests_per_second)
        
        self.client = httpx.Client(
            timeout=rate_config.timeout_seconds,
            follow_redirects=True,
            limits=httpx.Limits(
                max_connections=rate_config.max_concurrent,
                max_keepalive_connections=rate_config.max_concurrent,
            ),
            headers={"User-Agent": user_agent},
        )
        
        self.max_retries = rate_config.max_retries

    def _check_scope(self, url: str) -> None:
        """Check if URL is in scope before making request."""
        self.scope_guard.check_url(url)

    def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Make HTTP request with scope checking and rate limiting.
        
        Raises:
            ScopeViolationError: If URL is out of scope
        """
        self._check_scope(url)
        self.rate_limiter.acquire()
        
        retries = 0
        last_exception = None
        
        while retries <= self.max_retries:
            try:
                response = self.client.request(method, url, **kwargs)
                return response
            except (httpx.TimeoutException, httpx.NetworkError) as e:
                last_exception = e
                retries += 1
                if retries > self.max_retries:
                    break
        
        raise last_exception or httpx.RequestError("Request failed")

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make GET request."""
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make POST request."""
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make HEAD request."""
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make OPTIONS request."""
        return self.request("OPTIONS", url, **kwargs)

    def close(self) -> None:
        """Close the HTTP client."""
        self.client.close()

    def __enter__(self) -> "ATLASHttpClient":
        """Context manager entry."""
        return self

    def __exit__(self, *args: Any) -> None:
        """Context manager exit."""
        self.close()
