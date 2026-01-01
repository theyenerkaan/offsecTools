"""Reflection detector for waX scanner."""

import re
import logging
from typing import List, Optional, Tuple
from enum import Enum

from wax.injector.executor import TestResult

logger = logging.getLogger(__name__)


class ReflectionType(Enum):
    """Types of marker reflection."""

    REFLECTED = "reflected"  # Marker found in response
    NOT_REFLECTED = "not_reflected"  # Marker not found
    ESCAPED = "escaped"  # Marker found but escaped
    ENCODED = "encoded"  # Marker found but encoded
    PARTIAL = "partial"  # Only part of marker found


class ReflectionDetector:
    """
    Detects marker reflection in HTTP responses.
    """

    def __init__(self, case_sensitive: bool = True) -> None:
        """Initialize reflection detector.

        Args:
            case_sensitive: Whether detection should be case-sensitive.
        """
        self.case_sensitive = case_sensitive
        logger.info(f"Reflection detector initialized (case_sensitive={case_sensitive})")

    def detect(self, test_result: TestResult) -> Tuple[ReflectionType, List[int]]:
        """Detect if marker is reflected in response.

        Args:
            test_result: Test result to analyze.

        Returns:
            Tuple of (ReflectionType, list of positions where marker appears).
        """
        marker = test_result.test_case.marker
        response = test_result.response_body

        if not self.case_sensitive:
            marker = marker.lower()
            response = response.lower()

        # Check for exact reflection
        positions = self._find_all_positions(response, marker)

        if positions:
            logger.debug(f"Marker reflected {len(positions)} times in response")
            return ReflectionType.REFLECTED, positions

        # Check for escaped reflection (HTML entities, backslashes, etc.)
        if self._is_escaped(response, marker):
            logger.debug("Marker found but escaped")
            return ReflectionType.ESCAPED, []

        # Check for encoded reflection (URL encoding, base64, etc.)
        if self._is_encoded(response, marker):
            logger.debug("Marker found but encoded")
            return ReflectionType.ENCODED, []

        # Check for partial reflection
        if self._is_partial(response, marker):
            logger.debug("Partial marker reflection detected")
            return ReflectionType.PARTIAL, []

        # Not reflected
        logger.debug("Marker not reflected in response")
        return ReflectionType.NOT_REFLECTED, []

    def _find_all_positions(self, text: str, pattern: str) -> List[int]:
        """Find all positions where pattern appears in text.

        Args:
            text: Text to search.
            pattern: Pattern to find.

        Returns:
            List of starting positions.
        """
        positions = []
        start = 0

        while True:
            pos = text.find(pattern, start)
            if pos == -1:
                break
            positions.append(pos)
            start = pos + 1

        return positions

    def _is_escaped(self, response: str, marker: str) -> bool:
        """Check if marker appears in escaped form.

        Args:
            response: Response body.
            marker: Marker string.

        Returns:
            True if found escaped.
        """
        # Check HTML entity encoding
        html_escaped = self._html_escape(marker)
        if html_escaped in response:
            return True

        # Check backslash escaping
        backslash_escaped = marker.replace("'", "\\'").replace('"', '\\"')
        if backslash_escaped in response:
            return True

        # Check URL encoding
        from urllib.parse import quote
        url_encoded = quote(marker)
        if url_encoded in response:
            return True

        return False

    def _html_escape(self, text: str) -> str:
        """HTML escape a string.

        Args:
            text: Text to escape.

        Returns:
            Escaped text.
        """
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )

    def _is_encoded(self, response: str, marker: str) -> bool:
        """Check if marker appears in encoded form.

        Args:
            response: Response body.
            marker: Marker string.

        Returns:
            True if found encoded.
        """
        import base64
        from urllib.parse import quote, quote_plus

        # Base64
        try:
            b64_encoded = base64.b64encode(marker.encode()).decode()
            if b64_encoded in response:
                return True
        except Exception:
            pass

        # URL encoding variations
        url_encoded = quote(marker)
        url_encoded_plus = quote_plus(marker)

        if url_encoded in response or url_encoded_plus in response:
            return True

        return False

    def _is_partial(self, response: str, marker: str, min_length: int = 5) -> bool:
        """Check if part of the marker appears in response.

        Args:
            response: Response body.
            marker: Marker string.
            min_length: Minimum substring length to consider.

        Returns:
            True if partial match found.
        """
        # Check if significant portion of marker appears
        marker_length = len(marker)

        if marker_length < min_length * 2:
            return False

        # Check first and last portions
        portions = [
            marker[: marker_length // 2],
            marker[marker_length // 2 :],
        ]

        for portion in portions:
            if len(portion) >= min_length and portion in response:
                return True

        return False

    def count_reflections(self, test_result: TestResult) -> int:
        """Count how many times marker appears in response.

        Args:
            test_result: Test result to analyze.

        Returns:
            Number of reflections.
        """
        marker = test_result.test_case.marker
        response = test_result.response_body

        if not self.case_sensitive:
            marker = marker.lower()
            response = response.lower()

        return response.count(marker)

    def extract_reflection_context(
        self, response: str, position: int, context_size: int = 100
    ) -> str:
        """Extract text around a reflection position.

        Args:
            response: Full response body.
            position: Position of reflection.
            context_size: Number of characters before/after to include.

        Returns:
            Context string.
        """
        start = max(0, position - context_size)
        end = min(len(response), position + context_size)

        return response[start:end]

    def __repr__(self) -> str:
        """String representation."""
        return f"ReflectionDetector(case_sensitive={self.case_sensitive})"
