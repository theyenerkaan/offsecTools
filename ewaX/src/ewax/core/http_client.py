"""HTTP client with rate limiting, retries, and scope enforcement."""

import asyncio
import logging
from typing import Any
from urllib.parse import urljoin

import httpx
from aiolimiter import AsyncLimiter

from ewax.core.config import Config
from ewax.core.models import HTTPMethod, RequestSpec
from ewax.core.scope import is_in_scope

logger = logging.getLogger(__name__)


class HTTPClient:
    """
    Managed HTTP client with safety features.

    Features:
    - Rate limiting
    - Automatic retries with backoff
    - Timeout enforcement
    - Scope validation on every request
    - Custom headers and authentication
    """

    def __init__(self, config: Config):
        """
        Initialize HTTP client.

        Args:
            config: Application configuration
        """
        self.config = config
        self.scope = config.scope
        self.rate_config = config.rate
        self.auth_config = config.auth

        # Rate limiter
        self.rate_limiter = AsyncLimiter(
            max_rate=config.rate.requests_per_second, time_period=1.0
        )

        # Semaphore for concurrency control
        self.semaphore = asyncio.Semaphore(config.rate.concurrent_requests)

        # HTTP client
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.rate.request_timeout),
            follow_redirects=config.discovery.follow_redirects,
            max_redirects=config.discovery.max_redirects,
            headers=self._build_default_headers(),
            http2=False,  # Disable HTTP/2 to avoid compatibility issues
        )

        self.request_count = 0

    def _build_default_headers(self) -> dict[str, str]:
        """Build default headers including auth."""
        headers = {
            "User-Agent": self.config.user_agent,
            **self.config.custom_headers,
        }

        # Add authentication headers
        if self.auth_config.type == "bearer" and self.auth_config.token:
            headers["Authorization"] = f"Bearer {self.auth_config.token}"

        return headers

    def _build_auth(self) -> httpx.Auth | None:
        """Build authentication object."""
        if self.auth_config.type == "basic":
            if self.auth_config.username and self.auth_config.password:
                return httpx.BasicAuth(
                    username=self.auth_config.username, password=self.auth_config.password
                )
        return None

    async def request(
        self,
        method: HTTPMethod | str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Make an HTTP request with safety checks.

        Args:
            method: HTTP method
            url: Target URL
            **kwargs: Additional arguments passed to httpx

        Returns:
            HTTP response

        Raises:
            ValueError: If URL is out of scope
            httpx.HTTPError: On request failure
        """
        # CRITICAL: Scope check
        if not is_in_scope(url, self.scope):
            raise ValueError(f"URL {url} is out of scope and will not be requested")

        # Apply rate limiting
        async with self.rate_limiter:
            # Apply concurrency limiting
            async with self.semaphore:
                # Build request kwargs
                request_kwargs = {
                    "auth": self._build_auth(),
                    **kwargs,
                }

                # Add cookies if configured
                if self.auth_config.type == "cookie" and self.auth_config.cookies:
                    if "cookies" in request_kwargs:
                        request_kwargs["cookies"].update(self.auth_config.cookies)
                    else:
                        request_kwargs["cookies"] = self.auth_config.cookies

                # Retry logic
                last_exception = None
                for attempt in range(self.rate_config.retry_count + 1):
                    try:
                        logger.debug(f"{method} {url} (attempt {attempt + 1})")
                        # Convert HTTPMethod enum to string value
                        method_str = method.value if hasattr(method, 'value') else str(method)
                        response = await self.client.request(
                            method=method_str, url=url, **request_kwargs
                        )
                        self.request_count += 1
                        return response

                    except (httpx.TimeoutException, httpx.NetworkError) as e:
                        last_exception = e
                        if attempt < self.rate_config.retry_count:
                            backoff = self.rate_config.backoff_factor * (2**attempt)
                            logger.warning(f"Request failed, retrying in {backoff}s: {e}")
                            await asyncio.sleep(backoff)
                        else:
                            logger.error(f"Request failed after {attempt + 1} attempts: {e}")
                            raise

                raise last_exception or httpx.RequestError("Request failed")

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make GET request."""
        return await self.request(HTTPMethod.GET, url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make POST request."""
        return await self.request(HTTPMethod.POST, url, **kwargs)

    async def execute_request_spec(self, spec: RequestSpec) -> httpx.Response:
        """
        Execute a RequestSpec.

        Args:
            spec: Request specification

        Returns:
            HTTP response
        """
        kwargs: dict[str, Any] = {
            "headers": spec.headers,
        }

        if spec.params:
            kwargs["params"] = spec.params

        if spec.json:
            kwargs["json"] = spec.json
        elif spec.data:
            kwargs["data"] = spec.data

        return await self.request(spec.method, spec.url, **kwargs)

    async def close(self) -> None:
        """Close the HTTP client."""
        await self.client.aclose()

    async def __aenter__(self) -> "HTTPClient":
        """Async context manager entry."""
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Async context manager exit."""
        await self.close()


def resolve_url(base: str, relative: str) -> str:
    """
    Resolve a relative URL against a base URL.

    Args:
        base: Base URL
        relative: Relative URL

    Returns:
        Absolute URL
    """
    return urljoin(base, relative)
