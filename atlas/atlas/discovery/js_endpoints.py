"""JavaScript endpoint extraction using safe heuristics."""

import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup


class JSEndpointExtractor:
    """
    Extracts potential endpoints from JavaScript files.
    
    Uses safe regex-based heuristics without executing JavaScript.
    """

    # Common API endpoint patterns
    URL_PATTERNS = [
        # Quoted strings that look like paths
        r'["\']/(api|v\d+|admin|user|auth|login|logout|register)[^"\']*["\']',
        # fetch() calls
        r'fetch\s*\(\s*["\']([^"\']+)["\']',
        # axios calls
        r'axios\.\w+\s*\(\s*["\']([^"\']+)["\']',
        # XMLHttpRequest
        r'\.open\s*\(\s*["\'](?:GET|POST|PUT|DELETE)["\'],\s*["\']([^"\']+)["\']',
        # Common REST patterns
        r'["\']/([\w/-]+/\{[^}]+\})["\']',
    ]

    @staticmethod
    def extract_from_html(html: str, base_url: str) -> list[str]:
        """
        Extract potential endpoints from inline JavaScript in HTML.
        
        Args:
            html: HTML content
            base_url: Base URL for resolving relative paths
            
        Returns:
            List of discovered endpoint URLs
        """
        soup = BeautifulSoup(html, "lxml")
        endpoints = set()

        # Extract from inline script tags
        for script in soup.find_all("script"):
            if script.string:
                found = JSEndpointExtractor._extract_from_js(script.string)
                endpoints.update(found)

        # Extract from external script src
        for script in soup.find_all("script", src=True):
            src = script.get("src")
            if src and not src.startswith(("http://", "https://")):
                absolute_url = urljoin(base_url, src)
                endpoints.add(absolute_url)

        # Convert to absolute URLs
        absolute_endpoints = []
        for endpoint in endpoints:
            if endpoint.startswith("/"):
                absolute_endpoints.append(urljoin(base_url, endpoint))
            elif endpoint.startswith("http"):
                absolute_endpoints.append(endpoint)

        return absolute_endpoints

    @staticmethod
    def _extract_from_js(js_content: str) -> set[str]:
        """
        Extract potential endpoints from JavaScript content.
        
        Uses regex patterns to find URL-like strings.
        """
        endpoints = set()

        for pattern in JSEndpointExtractor.URL_PATTERNS:
            matches = re.findall(pattern, js_content, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple):
                    match = match[0]
                # Filter out obviously non-endpoint strings
                if JSEndpointExtractor._is_likely_endpoint(match):
                    endpoints.add(match)

        return endpoints

    @staticmethod
    def _is_likely_endpoint(path: str) -> bool:
        """
        Heuristic to determine if a string is likely an API endpoint.
        
        Filters out static assets and common false positives.
        """
        # Ignore empty or very short strings
        if len(path) < 2:
            return False

        # Ignore static assets
        static_extensions = [
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
            ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ]
        if any(path.lower().endswith(ext) for ext in static_extensions):
            return False

        # Ignore common non-endpoint patterns
        if path in ["/", "#", "javascript:", "mailto:", "tel:"]:
            return False

        # Must start with / or be a full URL
        if not (path.startswith("/") or path.startswith("http")):
            return False

        return True
