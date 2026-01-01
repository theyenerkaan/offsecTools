"""Example sitemap discovery plugin."""

import logging
import requests
import xml.etree.ElementTree as ET
from typing import List
from urllib.parse import urljoin

from wax.plugins.base import DiscoveryPlugin

logger = logging.getLogger(__name__)


class SitemapDiscoveryPlugin(DiscoveryPlugin):
    """Plugin to discover URLs from sitemap.xml."""

    def __init__(self) -> None:
        """Initialize sitemap plugin."""
        super().__init__(name="SitemapDiscovery", version="1.0.0")

    def execute(self, context: dict) -> dict:
        """Execute plugin.

        Args:
            context: Execution context.

        Returns:
            Result dictionary.
        """
        base_url = context.get("base_url")
        if not base_url:
            return {"error": "No base_url provided"}

        urls = self.discover(base_url)
        return {"discovered_urls": urls, "count": len(urls)}

    def discover(self, base_url: str) -> List[str]:
        """Discover URLs from sitemap.xml.

        Args:
            base_url: Base URL.

        Returns:
            List of discovered URLs.
        """
        sitemap_url = urljoin(base_url, "/sitemap.xml")
        urls = []

        try:
            logger.info(f"Fetching sitemap: {sitemap_url}")
            response = requests.get(sitemap_url, timeout=10)
            response.raise_for_status()

            # Parse XML
            root = ET.fromstring(response.content)

            # Handle both sitemap index and urlset
            namespaces = {"ns": "http://www.sitemaps.org/schemas/sitemap/0.9"}

            # Try urlset (standard sitemap)
            for url_elem in root.findall(".//ns:url/ns:loc", namespaces):
                if url_elem.text:
                    urls.append(url_elem.text)

            # Try sitemap index
            for sitemap_elem in root.findall(".//ns:sitemap/ns:loc", namespaces):
                if sitemap_elem.text:
                    # Recursively fetch nested sitemaps
                    nested_urls = self._fetch_nested_sitemap(sitemap_elem.text)
                    urls.extend(nested_urls)

            logger.info(f"Discovered {len(urls)} URLs from sitemap")

        except requests.RequestException as e:
            logger.warning(f"Could not fetch sitemap: {e}")
        except ET.ParseError as e:
            logger.warning(f"Could not parse sitemap XML: {e}")
        except Exception as e:
            logger.error(f"Error processing sitemap: {e}")

        return urls

    def _fetch_nested_sitemap(self, sitemap_url: str) -> List[str]:
        """Fetch URLs from nested sitemap.

        Args:
            sitemap_url: Nested sitemap URL.

        Returns:
            List of URLs.
        """
        urls = []
        try:
            response = requests.get(sitemap_url, timeout=10)
            response.raise_for_status()

            root = ET.fromstring(response.content)
            namespaces = {"ns": "http://www.sitemaps.org/schemas/sitemap/0.9"}

            for url_elem in root.findall(".//ns:url/ns:loc", namespaces):
                if url_elem.text:
                    urls.append(url_elem.text)

        except Exception as e:
            logger.warning(f"Error fetching nested sitemap {sitemap_url}: {e}")

        return urls
