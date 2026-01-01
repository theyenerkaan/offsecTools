"""Context classifier for waX scanner."""

import re
import logging
from typing import Optional, List, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class InjectionContext(Enum):
    """Types of injection contexts."""

    HTML_TEXT = "html_text"  # Plain HTML text
    HTML_ATTRIBUTE = "html_attribute"  # Inside HTML attribute
    HTML_COMMENT = "html_comment"  # Inside HTML comment
    SCRIPT_BLOCK = "script_block"  # Inside <script> tag
    SCRIPT_STRING = "script_string"  # Inside JS string
    STYLE_BLOCK = "style_block"  # Inside <style> tag
    JSON_VALUE = "json_value"  # Inside JSON
    URL_PARAM = "url_param"  # In URL
    HTTP_HEADER = "http_header"  # In HTTP header
    UNKNOWN = "unknown"  # Cannot determine


class ContextClassifier:
    """
    Classifies the context where marker reflection occurs.
    This helps understand potential XSS risk without exploitation.
    """

    def __init__(self) -> None:
        """Initialize context classifier."""
        logger.info("Context classifier initialized")

    def classify(self, response: str, marker_position: int) -> InjectionContext:
        """Classify the context of marker reflection.

        Args:
            response: Full response body.
            marker_position: Position where marker appears.

        Returns:
            InjectionContext enum value.
        """
        # Extract surrounding context
        context_before = response[max(0, marker_position - 200) : marker_position]
        context_after = response[
            marker_position : min(len(response), marker_position + 200)
        ]

        # Check various contexts in order of specificity
        if self._is_in_script_string(context_before, context_after):
            return InjectionContext.SCRIPT_STRING

        if self._is_in_script_block(context_before, context_after):
            return InjectionContext.SCRIPT_BLOCK

        if self._is_in_html_comment(context_before, context_after):
            return InjectionContext.HTML_COMMENT

        if self._is_in_html_attribute(context_before, context_after):
            return InjectionContext.HTML_ATTRIBUTE

        if self._is_in_style_block(context_before, context_after):
            return InjectionContext.STYLE_BLOCK

        if self._is_in_json(response):
            return InjectionContext.JSON_VALUE

        if self._is_in_url(context_before, context_after):
            return InjectionContext.URL_PARAM

        # Check if it's in HTML text (not in tag)
        if not re.search(r"<[^>]*$", context_before):
            return InjectionContext.HTML_TEXT

        return InjectionContext.UNKNOWN

    def _is_in_script_block(self, before: str, after: str) -> bool:
        """Check if position is inside <script> block.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in script block.
        """
        # Find last <script> tag before marker
        script_open = before.rfind("<script")
        script_close = before.rfind("</script>")

        # Check if we're inside a script block
        if script_open > script_close:
            # Make sure we're past the opening tag
            tag_end = before.find(">", script_open)
            if tag_end != -1:
                return True

        return False

    def _is_in_script_string(self, before: str, after: str) -> bool:
        """Check if position is inside JavaScript string.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in JS string.
        """
        # Must be in script block first
        if not self._is_in_script_block(before, after):
            return False

        # Count quotes before marker
        single_quotes = before.count("'") - before.count("\\'")
        double_quotes = before.count('"') - before.count('\\"')

        # If odd number of quotes, we're inside a string
        return (single_quotes % 2 == 1) or (double_quotes % 2 == 1)

    def _is_in_html_attribute(self, before: str, after: str) -> bool:
        """Check if position is inside HTML attribute.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in HTML attribute.
        """
        # Look for attribute pattern: attribute="...MARKER..."
        # or attribute='...MARKER...' or attribute=...MARKER...

        # Find last < before marker
        last_tag_open = before.rfind("<")
        last_tag_close = before.rfind(">")

        # If we found < after last >, we might be in a tag
        if last_tag_open > last_tag_close:
            # Check if there's an = sign nearby
            last_equals = before.rfind("=")
            if last_equals > last_tag_open:
                return True

        return False

    def _is_in_html_comment(self, before: str, after: str) -> bool:
        """Check if position is inside HTML comment.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in HTML comment.
        """
        comment_open = before.rfind("<!--")
        comment_close = before.rfind("-->")

        return comment_open > comment_close

    def _is_in_style_block(self, before: str, after: str) -> bool:
        """Check if position is inside <style> block.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in style block.
        """
        style_open = before.rfind("<style")
        style_close = before.rfind("</style>")

        if style_open > style_close:
            tag_end = before.find(">", style_open)
            if tag_end != -1:
                return True

        return False

    def _is_in_json(self, response: str) -> bool:
        """Check if response appears to be JSON.

        Args:
            response: Full response.

        Returns:
            True if JSON response.
        """
        # Simple heuristic: check if it starts with { or [
        stripped = response.strip()
        return stripped.startswith("{") or stripped.startswith("[")

    def _is_in_url(self, before: str, after: str) -> bool:
        """Check if position is inside URL.

        Args:
            before: Context before marker.
            after: Context after marker.

        Returns:
            True if in URL.
        """
        # Look for URL patterns
        url_patterns = [r"https?://", r"href=['\"]", r"src=['\"]"]

        for pattern in url_patterns:
            if re.search(pattern, before[-50:]):
                return True

        return False

    def assess_risk_level(
        self, context: InjectionContext, is_escaped: bool
    ) -> Tuple[str, float]:
        """Assess risk level based on context and escaping.

        Args:
            context: Injection context.
            is_escaped: Whether marker is escaped.

        Returns:
            Tuple of (severity, confidence_score).
        """
        # If escaped, reduce severity
        if is_escaped:
            return "low", 0.3

        # Risk levels by context
        risk_mapping = {
            InjectionContext.SCRIPT_BLOCK: ("critical", 0.9),
            InjectionContext.SCRIPT_STRING: ("high", 0.8),
            InjectionContext.HTML_ATTRIBUTE: ("high", 0.8),
            InjectionContext.HTML_TEXT: ("medium", 0.6),
            InjectionContext.HTML_COMMENT: ("low", 0.4),
            InjectionContext.STYLE_BLOCK: ("medium", 0.5),
            InjectionContext.JSON_VALUE: ("low", 0.4),
            InjectionContext.URL_PARAM: ("medium", 0.5),
            InjectionContext.HTTP_HEADER: ("medium", 0.6),
            InjectionContext.UNKNOWN: ("low", 0.3),
        }

        return risk_mapping.get(context, ("low", 0.3))

    def get_context_info(self, context: InjectionContext) -> dict:
        """Get detailed information about a context.

        Args:
            context: Injection context.

        Returns:
            Dictionary with context information.
        """
        descriptions = {
            InjectionContext.HTML_TEXT: "Marker appears in plain HTML text content",
            InjectionContext.HTML_ATTRIBUTE: "Marker appears inside an HTML tag attribute",
            InjectionContext.HTML_COMMENT: "Marker appears inside an HTML comment",
            InjectionContext.SCRIPT_BLOCK: "Marker appears inside a <script> block",
            InjectionContext.SCRIPT_STRING: "Marker appears inside a JavaScript string",
            InjectionContext.STYLE_BLOCK: "Marker appears inside a <style> block",
            InjectionContext.JSON_VALUE: "Marker appears in a JSON response",
            InjectionContext.URL_PARAM: "Marker appears in a URL",
            InjectionContext.HTTP_HEADER: "Marker appears in an HTTP header",
            InjectionContext.UNKNOWN: "Context could not be determined",
        }

        return {
            "context": context.value,
            "description": descriptions.get(
                context, "Unknown context"
            ),
        }

    def __repr__(self) -> str:
        """String representation."""
        return "ContextClassifier()"
