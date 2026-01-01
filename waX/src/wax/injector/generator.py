"""Test case generator for waX scanner."""

import secrets
import logging
from typing import List, Dict, Optional
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class TestCase:
    """Represents a test case for XSS detection."""

    url: str
    method: str
    parameter: str
    marker: str
    payload: str
    context: str  # where payload is injected: 'query', 'form', 'header'
    original_value: str = ""
    data: Optional[Dict[str, str]] = None
    headers: Optional[Dict[str, str]] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "url": self.url,
            "method": self.method,
            "parameter": self.parameter,
            "marker": self.marker,
            "payload": self.payload,
            "context": self.context,
            "original_value": self.original_value,
            "data": self.data,
            "headers": self.headers,
        }


class TestCaseGenerator:
    """
    Generates benign test cases using unique markers for XSS detection.
    NO EXPLOITATION - only reflection detection.
    """

    def __init__(
        self,
        marker_prefix: str = "MARKER_",
        test_query_params: bool = True,
        test_form_fields: bool = True,
        test_headers: Optional[List[str]] = None,
        max_payload_length: int = 200,
    ) -> None:
        """Initialize test case generator.

        Args:
            marker_prefix: Prefix for marker strings.
            test_query_params: Whether to test query parameters.
            test_form_fields: Whether to test form fields.
            test_headers: List of headers to test (e.g., ['Referer', 'User-Agent']).
            max_payload_length: Maximum length of generated payloads.
        """
        self.marker_prefix = marker_prefix
        self.test_query_params = test_query_params
        self.test_form_fields = test_form_fields
        self.test_headers = test_headers or []
        self.max_payload_length = max_payload_length

        logger.info(
            f"Test case generator initialized (query={test_query_params}, "
            f"forms={test_form_fields}, headers={test_headers})"
        )

    def generate_marker(self) -> str:
        """Generate a unique marker string.

        Returns:
            Unique marker string.
        """
        # Generate cryptographically random marker
        random_suffix = secrets.token_hex(8)
        return f"{self.marker_prefix}{random_suffix}"

    def generate_for_url(self, url: str, method: str = "GET") -> List[TestCase]:
        """Generate test cases for a URL with query parameters.

        Args:
            url: Target URL.
            method: HTTP method.

        Returns:
            List of test cases.
        """
        if not self.test_query_params:
            return []

        test_cases = []
        parsed = urlparse(url)

        # Extract query parameters
        params = parse_qs(parsed.query, keep_blank_values=True)

        for param_name, param_values in params.items():
            original_value = param_values[0] if param_values else ""
            marker = self.generate_marker()

            # Create test case
            test_url = self._build_url_with_marker(url, param_name, marker)

            test_case = TestCase(
                url=test_url,
                method=method,
                parameter=param_name,
                marker=marker,
                payload=marker,  # For now, payload is just the marker
                context="query",
                original_value=original_value,
            )

            test_cases.append(test_case)
            logger.debug(f"Generated query test case for {param_name} in {url}")

        return test_cases

    def generate_for_form(
        self, url: str, method: str, form_data: Dict[str, str]
    ) -> List[TestCase]:
        """Generate test cases for form fields.

        Args:
            url: Form action URL.
            method: HTTP method (usually POST).
            form_data: Dictionary of form field names and values.

        Returns:
            List of test cases.
        """
        if not self.test_form_fields:
            return []

        test_cases = []

        for field_name, field_value in form_data.items():
            marker = self.generate_marker()

            # Create modified form data with marker
            modified_data = form_data.copy()
            modified_data[field_name] = marker

            test_case = TestCase(
                url=url,
                method=method,
                parameter=field_name,
                marker=marker,
                payload=marker,
                context="form",
                original_value=field_value,
                data=modified_data,
            )

            test_cases.append(test_case)
            logger.debug(f"Generated form test case for {field_name}")

        return test_cases

    def generate_for_headers(self, url: str) -> List[TestCase]:
        """Generate test cases for HTTP headers.

        Args:
            url: Target URL.

        Returns:
            List of test cases.
        """
        if not self.test_headers:
            return []

        test_cases = []

        for header_name in self.test_headers:
            marker = self.generate_marker()

            test_case = TestCase(
                url=url,
                method="GET",
                parameter=header_name,
                marker=marker,
                payload=marker,
                context="header",
                headers={header_name: marker},
            )

            test_cases.append(test_case)
            logger.debug(f"Generated header test case for {header_name}")

        return test_cases

    def _build_url_with_marker(self, url: str, param_name: str, marker: str) -> str:
        """Build URL with marker in specific parameter.

        Args:
            url: Original URL.
            param_name: Parameter to replace.
            marker: Marker value.

        Returns:
            Modified URL.
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        # Replace parameter value with marker
        params[param_name] = [marker]

        # Rebuild query string
        new_query = urlencode(params, doseq=True)
        new_parsed = parsed._replace(query=new_query)

        return urlunparse(new_parsed)

    def generate_context_variations(self, base_marker: str) -> List[str]:
        """Generate marker variations for different contexts.

        This creates simple variations to test different injection contexts
        without actual exploitation.

        Args:
            base_marker: Base marker string.

        Returns:
            List of marker variations.
        """
        variations = [
            base_marker,  # Plain
            f"'{base_marker}'",  # In single quotes
            f'"{base_marker}"',  # In double quotes
            f"<{base_marker}>",  # In HTML tag-like format
            f"<!-- {base_marker} -->",  # In HTML comment
            f"/* {base_marker} */",  # In JS comment
        ]

        return variations

    def validate_payload_length(self, payload: str) -> bool:
        """Validate that payload doesn't exceed max length.

        Args:
            payload: Payload to validate.

        Returns:
            True if valid length.
        """
        return len(payload) <= self.max_payload_length

    def get_statistics(self) -> dict:
        """Get generator statistics.

        Returns:
            Statistics dictionary.
        """
        return {
            "marker_prefix": self.marker_prefix,
            "test_query_params": self.test_query_params,
            "test_form_fields": self.test_form_fields,
            "test_headers": self.test_headers,
            "max_payload_length": self.max_payload_length,
        }

    def __repr__(self) -> str:
        """String representation."""
        return (
            f"TestCaseGenerator(query={self.test_query_params}, "
            f"forms={self.test_form_fields}, headers={len(self.test_headers)})"
        )
