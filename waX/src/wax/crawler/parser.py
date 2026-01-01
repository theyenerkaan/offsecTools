"""HTML and response parsing for waX scanner."""

import re
import logging
from typing import List, Dict, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup, Tag
import json

logger = logging.getLogger(__name__)


class ResponseParser:
    """
    Parses HTTP responses to extract actionable targets (forms, links, API endpoints).
    """

    def __init__(self) -> None:
        """Initialize parser."""
        self.input_types_to_test = {
            "text", "search", "email", "url", "tel", "number",
            "password", "hidden", "textarea", "select"
        }

    def parse_html(self, content: str, base_url: str) -> Dict[str, any]:
        """Parse HTML content and extract all testable elements.

        Args:
            content: HTML content string.
            base_url: Base URL for resolving relative URLs.

        Returns:
            Dictionary containing forms, links, and inputs.
        """
        soup = BeautifulSoup(content, "lxml")

        result = {
            "forms": self._extract_forms(soup, base_url),
            "links": self._extract_links(soup, base_url),
            "inputs": self._extract_standalone_inputs(soup),
            "api_endpoints": self._detect_api_endpoints(content, base_url),
        }

        logger.debug(
            f"Parsed: {len(result['forms'])} forms, "
            f"{len(result['links'])} links, "
            f"{len(result['inputs'])} inputs"
        )

        return result

    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> List[Dict]:
        """Extract all forms from HTML.

        Args:
            soup: BeautifulSoup object.
            base_url: Base URL for resolving relative URLs.

        Returns:
            List of form dictionaries.
        """
        forms = []

        for form in soup.find_all("form"):
            form_data = {
                "action": urljoin(base_url, form.get("action", base_url)),
                "method": form.get("method", "GET").upper(),
                "inputs": [],
            }

            # Extract all input fields
            for input_tag in form.find_all(["input", "textarea", "select"]):
                input_data = self._extract_input_data(input_tag)
                if input_data:
                    form_data["inputs"].append(input_data)

            if form_data["inputs"]:  # Only add forms with inputs
                forms.append(form_data)
                logger.debug(f"Found form: {form_data['action']} ({form_data['method']})")

        return forms

    def _extract_input_data(self, tag: Tag) -> Optional[Dict]:
        """Extract data from an input element.

        Args:
            tag: BeautifulSoup Tag object.

        Returns:
            Dictionary with input details or None if not testable.
        """
        if tag.name == "input":
            input_type = tag.get("type", "text").lower()
            
            # Skip submit buttons and non-testable types
            if input_type in ["submit", "button", "image", "reset", "file"]:
                return None

            return {
                "name": tag.get("name", ""),
                "type": input_type,
                "value": tag.get("value", ""),
                "placeholder": tag.get("placeholder", ""),
            }

        elif tag.name == "textarea":
            return {
                "name": tag.get("name", ""),
                "type": "textarea",
                "value": tag.get_text(strip=True),
                "placeholder": tag.get("placeholder", ""),
            }

        elif tag.name == "select":
            options = [opt.get("value", opt.get_text(strip=True)) 
                      for opt in tag.find_all("option")]
            return {
                "name": tag.get("name", ""),
                "type": "select",
                "value": options[0] if options else "",
                "options": options,
            }

        return None

    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extract all links from HTML.

        Args:
            soup: BeautifulSoup object.
            base_url: Base URL for resolving relative URLs.

        Returns:
            List of absolute URLs.
        """
        links = set()

        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            
            # Skip javascript:, mailto:, tel:, etc.
            if any(href.lower().startswith(scheme) for scheme in 
                   ["javascript:", "mailto:", "tel:", "data:", "#"]):
                continue

            absolute_url = urljoin(base_url, href)
            links.add(absolute_url)

        return list(links)

    def _extract_standalone_inputs(self, soup: BeautifulSoup) -> List[Dict]:
        """Extract inputs that are not in forms (for SPA-style apps).

        Args:
            soup: BeautifulSoup object.

        Returns:
            List of input dictionaries.
        """
        inputs = []

        # Find inputs not within forms
        for input_tag in soup.find_all(["input", "textarea"]):
            # Check if input is within a form
            if input_tag.find_parent("form"):
                continue

            input_data = self._extract_input_data(input_tag)
            if input_data and input_data["name"]:
                inputs.append(input_data)

        return inputs

    def _detect_api_endpoints(self, content: str, base_url: str) -> List[str]:
        """Detect potential API endpoints from JavaScript code.

        Args:
            content: Page content (HTML/JS).
            base_url: Base URL.

        Returns:
            List of potential API endpoint URLs.
        """
        endpoints = set()

        # Common API URL patterns
        patterns = [
            r'["\']/(api|rest|graphql|v\d+)/[^"\']+["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.[a-z]+\(["\']([^"\']+)["\']',
            r'\$\.ajax\([^)]*url:\s*["\']([^"\']+)["\']',
        ]

        for pattern in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                # Handle tuple results from groups
                url = match if isinstance(match, str) else match[0]
                url = url.strip('"\' ')
                
                if url.startswith('/'):
                    absolute_url = urljoin(base_url, url)
                    endpoints.add(absolute_url)

        return list(endpoints)

    def parse_json_response(self, content: str) -> Optional[Dict]:
        """Parse JSON response.

        Args:
            content: JSON string.

        Returns:
            Parsed JSON dict or None if invalid.
        """
        try:
            return json.loads(content)
        except json.JSONDecodeError as e:
            logger.debug(f"Invalid JSON: {e}")
            return None

    def extract_urls_from_text(self, text: str, base_url: str) -> List[str]:
        """Extract URLs from plain text using regex.

        Args:
            text: Text content.
            base_url: Base URL for resolving relative URLs.

        Returns:
            List of found URLs.
        """
        # Simple URL pattern
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, text)

        # Also look for relative URLs
        relative_pattern = r'(?:href|src)=["\']([^"\']+)["\']'
        relative_urls = re.findall(relative_pattern, text)

        all_urls = set(urls)
        for rel_url in relative_urls:
            if not any(rel_url.startswith(scheme) for scheme in 
                      ["javascript:", "mailto:", "tel:", "data:"]):
                all_urls.add(urljoin(base_url, rel_url))

        return list(all_urls)

    def identify_injection_points(self, parsed_data: Dict) -> List[Dict]:
        """Identify all potential injection points from parsed data.

        Args:
            parsed_data: Output from parse_html().

        Returns:
            List of injection point dictionaries.
        """
        injection_points = []

        # Form inputs
        for form in parsed_data.get("forms", []):
            for input_field in form["inputs"]:
                if input_field["name"]:
                    injection_points.append({
                        "type": "form",
                        "url": form["action"],
                        "method": form["method"],
                        "parameter": input_field["name"],
                        "input_type": input_field["type"],
                    })

        # Query parameters from links
        for link in parsed_data.get("links", []):
            parsed = urlparse(link)
            if parsed.query:
                # Extract parameter names
                params = parsed.query.split("&")
                for param in params:
                    if "=" in param:
                        param_name = param.split("=")[0]
                        injection_points.append({
                            "type": "query",
                            "url": link,
                            "method": "GET",
                            "parameter": param_name,
                        })

        logger.debug(f"Identified {len(injection_points)} injection points")
        return injection_points

    def __repr__(self) -> str:
        """String representation."""
        return "ResponseParser()"
