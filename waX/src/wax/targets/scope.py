"""URL scope management for waX scanner."""

import re
import logging
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from typing import Set, List, Optional, Pattern
import tldextract

logger = logging.getLogger(__name__)


class ScopeManager:
    """
    Manages scanning scope to ensure crawler stays within authorized boundaries.
    """

    def __init__(self, base_url: str, include_patterns: Optional[List[str]] = None,
                 exclude_patterns: Optional[List[str]] = None) -> None:
        """Initialize scope manager.

        Args:
            base_url: Base URL that defines the initial scope.
            include_patterns: List of regex patterns for URLs to include.
            exclude_patterns: List of regex patterns for URLs to exclude.
        """
        self.base_url = base_url
        self.parsed_base = urlparse(base_url)
        self.base_domain = self._extract_domain(base_url)

        # Compile patterns
        self.include_patterns: List[Pattern] = [
            re.compile(pattern) for pattern in (include_patterns or [])
        ]
        self.exclude_patterns: List[Pattern] = [
            re.compile(pattern) for pattern in (exclude_patterns or [])
        ]

        # Default exclusions (common non-HTML resources)
        self.default_exclude_extensions = {
            ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico",
            ".css", ".js", ".woff", ".woff2", ".ttf", ".eot",
            ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3",
            ".avi", ".mov", ".wmv", ".flv", ".swf"
        }

        logger.info(f"Scope initialized for base: {base_url}, domain: {self.base_domain}")

    def _extract_domain(self, url: str) -> str:
        """Extract the registered domain from URL.

        Args:
            url: URL to extract domain from.

        Returns:
            Registered domain (e.g., 'example.com').
        """
        try:
            ext = tldextract.extract(url)
            return f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
        except Exception as e:
            logger.error(f"Error extracting domain from {url}: {e}")
            return urlparse(url).netloc

    def is_in_scope(self, url: str) -> bool:
        """Check if URL is within scanning scope.

        Args:
            url: URL to check.

        Returns:
            True if URL is in scope.
        """
        try:
            parsed = urlparse(url)

            # Must have scheme and netloc
            if not parsed.scheme or not parsed.netloc:
                return False

            # Only HTTP/HTTPS
            if parsed.scheme not in ["http", "https"]:
                return False

            # Check domain scope (must match base domain)
            url_domain = self._extract_domain(url)
            if url_domain != self.base_domain:
                logger.debug(f"Out of scope (domain): {url}")
                return False

            # Check file extension
            path = parsed.path.lower()
            if any(path.endswith(ext) for ext in self.default_exclude_extensions):
                logger.debug(f"Out of scope (extension): {url}")
                return False

            # Check exclude patterns
            for pattern in self.exclude_patterns:
                if pattern.search(url):
                    logger.debug(f"Out of scope (exclude pattern): {url}")
                    return False

            # Check include patterns (if any specified, must match at least one)
            if self.include_patterns:
                if not any(pattern.search(url) for pattern in self.include_patterns):
                    logger.debug(f"Out of scope (include pattern): {url}")
                    return False

            return True

        except Exception as e:
            logger.error(f"Error checking scope for {url}: {e}")
            return False

    def normalize_url(self, url: str, base_url: Optional[str] = None) -> Optional[str]:
        """Normalize and resolve URL.

        Args:
            url: URL to normalize.
            base_url: Base URL for resolving relative URLs.

        Returns:
            Normalized absolute URL or None if invalid.
        """
        try:
            # Resolve relative URLs
            if base_url:
                url = urljoin(base_url, url)
            else:
                url = urljoin(self.base_url, url)

            parsed = urlparse(url)

            # Remove fragment
            parsed = parsed._replace(fragment="")

            # Normalize path
            path = parsed.path or "/"
            if not path.startswith("/"):
                path = "/" + path

            # Sort query parameters for consistency
            if parsed.query:
                query_params = parse_qs(parsed.query, keep_blank_values=True)
                sorted_params = sorted(query_params.items())
                normalized_query = urlencode(sorted_params, doseq=True)
                parsed = parsed._replace(query=normalized_query)

            # Lowercase scheme and netloc
            parsed = parsed._replace(
                scheme=parsed.scheme.lower(),
                netloc=parsed.netloc.lower(),
                path=path
            )

            return urlunparse(parsed)

        except Exception as e:
            logger.error(f"Error normalizing URL {url}: {e}")
            return None

    def is_same_domain(self, url1: str, url2: str) -> bool:
        """Check if two URLs belong to the same domain.

        Args:
            url1: First URL.
            url2: Second URL.

        Returns:
            True if same domain.
        """
        return self._extract_domain(url1) == self._extract_domain(url2)

    def add_include_pattern(self, pattern: str) -> None:
        """Add an include pattern.

        Args:
            pattern: Regex pattern string.
        """
        self.include_patterns.append(re.compile(pattern))
        logger.info(f"Added include pattern: {pattern}")

    def add_exclude_pattern(self, pattern: str) -> None:
        """Add an exclude pattern.

        Args:
            pattern: Regex pattern string.
        """
        self.exclude_patterns.append(re.compile(pattern))
        logger.info(f"Added exclude pattern: {pattern}")

    def get_scope_info(self) -> dict:
        """Get scope configuration info.

        Returns:
            Dictionary with scope information.
        """
        return {
            "base_url": self.base_url,
            "base_domain": self.base_domain,
            "include_patterns": [p.pattern for p in self.include_patterns],
            "exclude_patterns": [p.pattern for p in self.exclude_patterns],
            "excluded_extensions": list(self.default_exclude_extensions),
        }

    def __repr__(self) -> str:
        """String representation."""
        return f"ScopeManager(base={self.base_url}, domain={self.base_domain})"
