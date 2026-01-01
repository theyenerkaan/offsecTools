"""Web crawler for attack surface enumeration."""

import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

from bs4 import BeautifulSoup

from atlas.core.http_client import ATLASHttpClient
from atlas.core.models import Endpoint, HTTPMethod


class URLNormalizer:
    """Normalizes URLs for deduplication."""

    @staticmethod
    def normalize(url: str) -> str:
        """Normalize URL by removing fragments and sorting query parameters."""
        parsed = urlparse(url)
        
        # Sort query parameters
        query_params = parse_qs(parsed.query)
        sorted_query = urlencode(sorted(query_params.items()), doseq=True)
        
        # Rebuild URL without fragment
        normalized = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            sorted_query,
            "",  # No fragment
        ))
        
        return normalized


class Crawler:
    """Web crawler for discovering endpoints."""

    def __init__(
        self,
        http_client: ATLASHttpClient,
        max_depth: int = 3,
        max_pages: int = 500,
    ) -> None:
        """Initialize crawler."""
        self.http_client = http_client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.visited: set[str] = set()
        self.discovered_endpoints: list[Endpoint] = []

    def extract_links(self, base_url: str, html: str) -> list[str]:
        """Extract links from HTML content."""
        soup = BeautifulSoup(html, "lxml")
        links = []

        for tag in soup.find_all(["a", "link"]):
            href = tag.get("href")
            if href:
                absolute_url = urljoin(base_url, href)
                links.append(absolute_url)

        # Extract from script tags (simple heuristic)
        for script in soup.find_all("script"):
            if script.string:
                # Find URL patterns in JavaScript
                url_patterns = re.findall(
                    r'["\']([/][^"\']*?)["\']',
                    script.string
                )
                for path in url_patterns:
                    if len(path) > 1 and not path.endswith((".js", ".css")):
                        absolute_url = urljoin(base_url, path)
                        links.append(absolute_url)

        return links

    def extract_parameters(self, url: str) -> list[str]:
        """Extract query parameters from URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        return list(params.keys())

    def is_same_domain(self, url1: str, url2: str) -> bool:
        """Check if two URLs are from the same domain."""
        domain1 = urlparse(url1).netloc
        domain2 = urlparse(url2).netloc
        return domain1 == domain2

    def crawl(self, start_url: str) -> list[Endpoint]:
        """
        Crawl website starting from start_url.
        
        Returns:
            List of discovered endpoints
        """
        to_visit = [(start_url, 0)]  # (url, depth)
        
        while to_visit and len(self.visited) < self.max_pages:
            url, depth = to_visit.pop(0)
            
            if depth > self.max_depth:
                continue
            
            normalized_url = URLNormalizer.normalize(url)
            if normalized_url in self.visited:
                continue
            
            # Check if same domain as start
            if not self.is_same_domain(start_url, url):
                continue
            
            try:
                response = self.http_client.get(url)
                self.visited.add(normalized_url)
                
                # Record endpoint
                parameters = self.extract_parameters(url)
                endpoint = Endpoint(
                    url=normalized_url,
                    method=HTTPMethod.GET,
                    parameters=parameters,
                    source="crawler",
                )
                self.discovered_endpoints.append(endpoint)
                
                # Only parse HTML responses
                content_type = response.headers.get("content-type", "")
                if "text/html" not in content_type.lower():
                    continue
                
                # Extract and queue links
                links = self.extract_links(url, response.text)
                for link in links:
                    normalized_link = URLNormalizer.normalize(link)
                    if normalized_link not in self.visited:
                        to_visit.append((link, depth + 1))
                
            except Exception as e:
                # Log but continue crawling
                print(f"Error crawling {url}: {e}")
                continue
        
        return self.discovered_endpoints
