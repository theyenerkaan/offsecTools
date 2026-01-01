"""Detect reflection of marker tokens in responses."""

import logging
import re
from typing import NamedTuple

logger = logging.getLogger(__name__)


class ReflectionLocation(NamedTuple):
    """Location of a reflection in response."""

    position: int  # Character position in response
    line_number: int  # Line number (1-indexed)
    column_number: int  # Column number (1-indexed)
    snippet: str  # Surrounding text (redacted)


class ReflectionFinder:
    """
    Find marker token reflections in HTTP responses.

    Locates where injected markers appear in response bodies.
    """

    def __init__(self, max_snippet_length: int = 200):
        """
        Initialize reflection finder.

        Args:
            max_snippet_length: Maximum length of evidence snippets
        """
        self.max_snippet_length = max_snippet_length

    def find_reflections(self, marker: str, response_body: str) -> list[ReflectionLocation]:
        """
        Find all reflections of marker in response.

        Args:
            marker: Marker token to search for
            response_body: Response body text

        Returns:
            List of ReflectionLocation objects
        """
        reflections = []

        # Find all occurrences
        pattern = re.escape(marker)
        for match in re.finditer(pattern, response_body):
            position = match.start()

            # Calculate line and column
            line_number, column_number = self._get_line_column(response_body, position)

            # Extract snippet
            snippet = self._extract_snippet(response_body, position, len(marker))

            reflections.append(
                ReflectionLocation(
                    position=position,
                    line_number=line_number,
                    column_number=column_number,
                    snippet=snippet,
                )
            )

        logger.debug(f"Found {len(reflections)} reflections of marker '{marker}'")
        return reflections

    def _get_line_column(self, text: str, position: int) -> tuple[int, int]:
        """
        Get line and column number for character position.

        Args:
            text: Full text
            position: Character position

        Returns:
            Tuple of (line_number, column_number) (1-indexed)
        """
        lines_before = text[:position].count("\n")
        line_number = lines_before + 1

        # Find start of current line
        line_start = text.rfind("\n", 0, position) + 1
        column_number = position - line_start + 1

        return line_number, column_number

    def _extract_snippet(self, text: str, position: int, marker_length: int) -> str:
        """
        Extract snippet around reflection point.

        Args:
            text: Full text
            position: Position of marker
            marker_length: Length of marker

        Returns:
            Snippet with marker in context (redacted if needed)
        """
        # Context window
        context_before = 50
        context_after = 50

        start = max(0, position - context_before)
        end = min(len(text), position + marker_length + context_after)

        snippet = text[start:end]

        # Add ellipsis if truncated
        if start > 0:
            snippet = "..." + snippet
        if end < len(text):
            snippet = snippet + "..."

        # Truncate if still too long
        if len(snippet) > self.max_snippet_length:
            snippet = snippet[: self.max_snippet_length] + "..."

        # Escape for safe display
        snippet = snippet.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")

        return snippet

    def has_reflection(self, marker: str, response_body: str) -> bool:
        """
        Quick check if marker is reflected.

        Args:
            marker: Marker token
            response_body: Response body

        Returns:
            True if marker is found
        """
        return marker in response_body

    def count_reflections(self, marker: str, response_body: str) -> int:
        """
        Count number of reflections.

        Args:
            marker: Marker token
            response_body: Response body

        Returns:
            Number of reflections
        """
        return response_body.count(marker)


class ResponseAnalyzer:
    """
    Analyze HTTP responses for reflections.

    Coordinates reflection finding and provides high-level analysis.
    """

    def __init__(self, max_snippet_length: int = 200):
        """
        Initialize analyzer.

        Args:
            max_snippet_length: Maximum snippet length
        """
        self.reflection_finder = ReflectionFinder(max_snippet_length)

    def analyze_response(
        self, marker: str, response_body: str, content_type: str | None = None
    ) -> dict[str, any]:
        """
        Analyze response for marker reflections.

        Args:
            marker: Injected marker
            response_body: Response body
            content_type: Content-Type header value

        Returns:
            Analysis results dictionary
        """
        reflections = self.reflection_finder.find_reflections(marker, response_body)

        return {
            "marker": marker,
            "reflected": len(reflections) > 0,
            "reflection_count": len(reflections),
            "reflections": reflections,
            "content_type": content_type,
            "body_length": len(response_body),
        }

    def is_likely_error_page(self, response_body: str, status_code: int) -> bool:
        """
        Detect if response is likely an error page.

        Error pages often reflect input but aren't necessarily vulnerable.

        Args:
            response_body: Response body
            status_code: HTTP status code

        Returns:
            True if likely error page
        """
        # Check status code
        if status_code >= 400:
            return True

        # Check for common error indicators
        error_indicators = [
            "error",
            "exception",
            "stack trace",
            "traceback",
            "invalid",
            "not found",
            "400 bad request",
            "404 not found",
            "500 internal server error",
        ]

        body_lower = response_body.lower()
        return any(indicator in body_lower for indicator in error_indicators)
