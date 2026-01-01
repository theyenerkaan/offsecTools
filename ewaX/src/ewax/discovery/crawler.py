"""Web crawler for discovering URLs within scope."""

import logging
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ewax.core.config import Config
from ewax.core.http_client import HTTPClient
from ewax.core.scope import is_in_scope

logger = logging.getLogger(__name__)


class Crawler:
    """
    Depth-limited web crawler that respects scope.

    Discovers URLs by following links within the configured scope.
    """

    def __init__(self, config: Config, http_client: HTTPClient):
        """
        Initialize crawler.

        Args:
            config: Application configuration
            http_client: HTTP client instance
        """
        self.config = config
        self.http_client = http_client
        self.max_depth = config.discovery.crawl_depth
        self.max_urls = config.discovery.max_urls
        self.visited: set[str] = set()
        self.discovered: set[str] = set()

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication (remove fragment)."""
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"

    def _extract_links(self, html: str, base_url: str) -> set[str]:
        """
        Extract links from HTML.

        Args:
            html: HTML content
            base_url: Base URL for resolving relative links

        Returns:
            Set of absolute URLs
        """
        links = set()

        try:
            soup = BeautifulSoup(html, "lxml")

            # Extract from <a> tags
            for tag in soup.find_all("a", href=True):
                href = tag["href"]
                absolute_url = urljoin(base_url, href)
                # Remove fragment
                parsed = urlparse(absolute_url)
                normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if parsed.query:
                    normalized += f"?{parsed.query}"
                links.add(normalized)

            # Extract from <form> action attributes
            if self.config.discovery.extract_forms:
                for form in soup.find_all("form", action=True):
                    action = form["action"]
                    absolute_url = urljoin(base_url, action)
                    parsed = urlparse(absolute_url)
                    normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    links.add(normalized)

        except Exception as e:
            logger.warning(f"Error parsing HTML from {base_url}: {e}")

        return links

    async def crawl(self, start_url: str) -> set[str]:
        """
        Crawl website starting from start_url.

        Args:
            start_url: Starting URL

        Returns:
            Set of discovered URLs
        """
        self.visited.clear()
        self.discovered.clear()

        # Queue: [(url, depth)]
        queue: list[tuple[str, int]] = [(start_url, 0)]

        logger.info(f"Starting crawl from {start_url} (max_depth={self.max_depth})")

        while queue and len(self.discovered) < self.max_urls:
            url, depth = queue.pop(0)

            # Normalize for deduplication
            normalized_url = self._normalize_url(url)

            if normalized_url in self.visited:
                continue

            # Check if still in scope
            if not is_in_scope(url, self.config.scope):
                logger.debug(f"Skipping out-of-scope URL: {url}")
                continue

            # Mark as visited
            self.visited.add(normalized_url)
            self.discovered.add(url)

            logger.info(
                f"Crawling [{len(self.discovered)}/{self.max_urls}] "
                f"depth={depth}: {url}"
            )

            # Don't follow links if at max depth
            if depth >= self.max_depth:
                continue

            # Fetch page
            try:
                response = await self.http_client.get(url)

                # Only parse HTML responses
                content_type = response.headers.get("content-type", "").lower()
                if "html" not in content_type:
                    continue

                # Extract links
                links = self._extract_links(response.text, url)

                # Add to queue with increased depth
                for link in links:
                    normalized_link = self._normalize_url(link)
                    if normalized_link not in self.visited:
                        queue.append((link, depth + 1))

            except Exception as e:
                logger.warning(f"Failed to crawl {url}: {e}")
                continue

        logger.info(f"Crawl complete. Discovered {len(self.discovered)} URLs.")
        return self.discovered

    def get_discovered_urls(self) -> set[str]:
        """Get all discovered URLs."""
        return self.discovered.copy()
