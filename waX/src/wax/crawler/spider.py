"""Web spider for waX scanner."""

import logging
import requests
from typing import Optional, Dict, Set, List
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser
import time

from wax.crawler.parser import ResponseParser
from wax.targets.manager import TargetManager
from wax.targets.scope import ScopeManager
from wax.core.authorization import AuthorizationGate
from wax.core.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


class Spider:
    """
    Web crawler that discovers URLs, forms, and injection points.
    """

    def __init__(
        self,
        base_url: str,
        auth_gate: AuthorizationGate,
        target_manager: TargetManager,
        scope_manager: ScopeManager,
        rate_limiter: RateLimiter,
        max_depth: int = 3,
        timeout: int = 10,
        user_agent: Optional[str] = None,
        respect_robots_txt: bool = True,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        """Initialize spider.

        Args:
            base_url: Starting URL for crawl.
            auth_gate: Authorization gate instance.
            target_manager: Target manager instance.
            scope_manager: Scope manager instance.
            rate_limiter: Rate limiter instance.
            max_depth: Maximum crawl depth.
            timeout: Request timeout in seconds.
            user_agent: Custom user agent string.
            respect_robots_txt: Whether to respect robots.txt.
            headers: Additional HTTP headers.
        """
        self.base_url = base_url
        self.auth_gate = auth_gate
        self.target_manager = target_manager
        self.scope_manager = scope_manager
        self.rate_limiter = rate_limiter
        self.max_depth = max_depth
        self.timeout = timeout
        self.respect_robots_txt = respect_robots_txt

        # Setup HTTP session
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent or "waX-Scanner/0.1.0 (Authorized Security Testing)",
        })
        if headers:
            self.session.headers.update(headers)

        # Parser
        self.parser = ResponseParser()

        # Robots.txt parser
        self.robots_parser: Optional[RobotFileParser] = None
        if respect_robots_txt:
            self._load_robots_txt()

        # Statistics
        self.stats = {
            "pages_crawled": 0,
            "forms_found": 0,
            "links_found": 0,
            "errors": 0,
        }

        logger.info(f"Spider initialized for {base_url} (max_depth={max_depth})")

    def _load_robots_txt(self) -> None:
        """Load and parse robots.txt if it exists."""
        try:
            robots_url = urljoin(self.base_url, "/robots.txt")
            self.robots_parser = RobotFileParser()
            self.robots_parser.set_url(robots_url)
            self.robots_parser.read()
            logger.info(f"Loaded robots.txt from {robots_url}")
        except Exception as e:
            logger.warning(f"Could not load robots.txt: {e}")
            self.robots_parser = None

    def _can_fetch(self, url: str) -> bool:
        """Check if URL can be fetched according to robots.txt.

        Args:
            url: URL to check.

        Returns:
            True if allowed.
        """
        if not self.respect_robots_txt or not self.robots_parser:
            return True

        try:
            user_agent = self.session.headers.get("User-Agent", "*")
            return self.robots_parser.can_fetch(user_agent, url)
        except Exception as e:
            logger.error(f"Error checking robots.txt for {url}: {e}")
            return True  # Allow on error

    def crawl(self) -> None:
        """Start crawling from base URL."""
        logger.info(f"Starting crawl of {self.base_url}")

        # Add base URL as initial target
        self.target_manager.add_url(self.base_url, depth=0)

        # Crawl while there are pending targets and within depth limit
        while self.target_manager.has_pending():
            target = self.target_manager.get_next_target()

            if not target:
                break

            # Check depth limit
            if target.depth > self.max_depth:
                logger.debug(f"Skipping (depth limit): {target.url}")
                continue

            # Check if already visited
            if self.target_manager.is_visited(target.url):
                continue

            # Crawl this URL
            self._crawl_url(target.url, target.depth)

        logger.info(f"Crawl complete. Stats: {self.stats}")

    def _crawl_url(self, url: str, depth: int) -> None:
        """Crawl a single URL.

        Args:
            url: URL to crawl.
            depth: Current depth.
        """
        # Authorization check
        if not self.auth_gate.is_authorized(url):
            logger.warning(f"UNAUTHORIZED: {url}")
            return

        # Scope check
        if not self.scope_manager.is_in_scope(url):
            logger.debug(f"Out of scope: {url}")
            return

        # Robots.txt check
        if not self._can_fetch(url):
            logger.info(f"Blocked by robots.txt: {url}")
            return

        # Mark as visited
        self.target_manager.mark_visited(url)

        logger.info(f"Crawling [{depth}]: {url}")

        try:
            # Rate limiting
            self.rate_limiter.wait_if_needed()

            # Fetch URL
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            response.raise_for_status()

            self.stats["pages_crawled"] += 1

            # Parse response
            content_type = response.headers.get("Content-Type", "").lower()

            if "html" in content_type:
                self._process_html_response(response.text, url, depth)
            elif "json" in content_type:
                self._process_json_response(response.text, url, depth)
            else:
                logger.debug(f"Skipping non-HTML/JSON content: {content_type}")

        except requests.RequestException as e:
            logger.error(f"Error crawling {url}: {e}")
            self.stats["errors"] += 1
        except Exception as e:
            logger.error(f"Unexpected error crawling {url}: {e}")
            self.stats["errors"] += 1

    def _process_html_response(self, content: str, url: str, depth: int) -> None:
        """Process HTML response.

        Args:
            content: HTML content.
            url: Source URL.
            depth: Current depth.
        """
        parsed = self.parser.parse_html(content, url)

        # Add forms as targets
        for form in parsed["forms"]:
            self.stats["forms_found"] += 1
            
            # Create form data dict
            form_data = {input_field["name"]: input_field["value"] 
                        for input_field in form["inputs"] if input_field["name"]}

            self.target_manager.add_url(
                form["action"],
                method=form["method"],
                found_at=url,
                depth=depth + 1,
                data=form_data if form["method"] == "POST" else None,
            )

        # Add links as targets
        for link in parsed["links"]:
            normalized = self.scope_manager.normalize_url(link, url)
            if normalized and self.scope_manager.is_in_scope(normalized):
                self.stats["links_found"] += 1
                self.target_manager.add_url(
                    normalized,
                    found_at=url,
                    depth=depth + 1,
                )

        # Add API endpoints
        for endpoint in parsed["api_endpoints"]:
            normalized = self.scope_manager.normalize_url(endpoint, url)
            if normalized and self.scope_manager.is_in_scope(normalized):
                self.target_manager.add_url(
                    normalized,
                    found_at=url,
                    depth=depth + 1,
                )

    def _process_json_response(self, content: str, url: str, depth: int) -> None:
        """Process JSON response (for API endpoints).

        Args:
            content: JSON content.
            url: Source URL.
            depth: Current depth.
        """
        json_data = self.parser.parse_json_response(content)
        if json_data:
            # Extract URLs from JSON values
            urls = self.parser.extract_urls_from_text(str(json_data), url)
            for found_url in urls:
                normalized = self.scope_manager.normalize_url(found_url, url)
                if normalized and self.scope_manager.is_in_scope(normalized):
                    self.target_manager.add_url(
                        normalized,
                        found_at=url,
                        depth=depth + 1,
                    )

    def get_statistics(self) -> Dict:
        """Get crawl statistics.

        Returns:
            Statistics dictionary.
        """
        return {
            **self.stats,
            "targets": self.target_manager.get_statistics(),
        }

    def __repr__(self) -> str:
        """String representation."""
        return f"Spider(base={self.base_url}, depth={self.max_depth})"
