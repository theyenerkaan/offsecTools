"""Classify the context where input is reflected."""

import logging
import re

from bs4 import BeautifulSoup

from ewax.core.models import ContextType

logger = logging.getLogger(__name__)


class ContextClassifier:
    """
    Classify the context where marker is reflected.

    Understanding context is critical for assessing XSS risk.
    """

    def classify(self, marker: str, response_body: str, content_type: str | None = None) -> list[ContextType]:
        """
        Classify all contexts where marker appears.

        Args:
            marker: Marker token
            response_body: Response body
            content_type: Content-Type header

        Returns:
            List of ContextType values
        """
        contexts = []

        # Determine response type
        if content_type:
            content_type_lower = content_type.lower()

            if "html" in content_type_lower:
                contexts.extend(self._classify_html(marker, response_body))
            elif "json" in content_type_lower:
                contexts.append(ContextType.JSON_STRING)
            elif "javascript" in content_type_lower or "script" in content_type_lower:
                contexts.extend(self._classify_javascript(marker, response_body))
            else:
                contexts.append(ContextType.UNKNOWN)
        else:
            # Try to detect from content
            if self._looks_like_html(response_body):
                contexts.extend(self._classify_html(marker, response_body))
            elif self._looks_like_json(response_body):
                contexts.append(ContextType.JSON_STRING)
            else:
                contexts.append(ContextType.UNKNOWN)

        return contexts if contexts else [ContextType.UNKNOWN]

    def _looks_like_html(self, text: str) -> bool:
        """Quick heuristic to detect HTML."""
        return "<html" in text.lower() or "<!doctype" in text.lower() or "<body" in text.lower()

    def _looks_like_json(self, text: str) -> bool:
        """Quick heuristic to detect JSON."""
        stripped = text.strip()
        return (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        )

    def _classify_html(self, marker: str, html: str) -> list[ContextType]:
        """
        Classify context within HTML.

        Returns all contexts where marker appears.
        """
        contexts = []

        try:
            soup = BeautifulSoup(html, "lxml")

            # Find all occurrences
            # Check in text nodes
            for text_node in soup.find_all(string=re.compile(re.escape(marker))):
                parent = text_node.parent

                if parent.name in ["script"]:
                    # Inside script tag
                    contexts.append(self._classify_script_context(marker, str(text_node)))
                elif parent.name in ["style"]:
                    contexts.append(ContextType.STYLE_BLOCK)
                elif parent.name in ["comment"]:
                    contexts.append(ContextType.COMMENT)
                else:
                    # Regular HTML text
                    contexts.append(ContextType.HTML_TEXT)

            # Check in attributes
            for tag in soup.find_all(True):
                for attr_name, attr_value in tag.attrs.items():
                    if isinstance(attr_value, str) and marker in attr_value:
                        contexts.append(self._classify_attribute_context(attr_name, attr_value, marker))
                    elif isinstance(attr_value, list):
                        # Some attributes like 'class' can be lists
                        for val in attr_value:
                            if isinstance(val, str) and marker in val:
                                contexts.append(
                                    self._classify_attribute_context(attr_name, val, marker)
                                )

        except Exception as e:
            logger.warning(f"Error parsing HTML for context classification: {e}")
            contexts.append(ContextType.UNKNOWN)

        return contexts if contexts else [ContextType.HTML_TEXT]

    def _classify_script_context(self, marker: str, script_content: str) -> ContextType:
        """
        Classify context within JavaScript.

        Determines if marker is in string literal, variable, etc.
        """
        # Check if inside string literal
        # This is simplified - real JS parsing would be more complex

        # Check for quotes around marker
        marker_pos = script_content.find(marker)
        if marker_pos == -1:
            return ContextType.SCRIPT_BLOCK

        before = script_content[:marker_pos]
        after = script_content[marker_pos + len(marker) :]

        # Count quotes before marker
        single_quotes_before = before.count("'") - before.count("\\'")
        double_quotes_before = before.count('"') - before.count('\\"')

        # If odd number of quotes, likely inside string
        if single_quotes_before % 2 == 1 or double_quotes_before % 2 == 1:
            return ContextType.SCRIPT_STRING

        return ContextType.SCRIPT_BLOCK

    def _classify_attribute_context(
        self, attr_name: str, attr_value: str, marker: str
    ) -> ContextType:
        """
        Classify context within HTML attribute.

        Args:
            attr_name: Attribute name
            attr_value: Attribute value
            marker: Marker token

        Returns:
            ContextType for this attribute
        """
        # Check if attribute is a URL
        url_attrs = ["href", "src", "action", "formaction", "data", "poster"]
        if attr_name.lower() in url_attrs:
            return ContextType.URL_PARAM

        # Event handlers
        if attr_name.lower().startswith("on"):  # onclick, onerror, etc
            return ContextType.SCRIPT_BLOCK

        # Check if quoted
        # In our BeautifulSoup parsing, values are already extracted
        # but original might have been unquoted
        if " " in attr_value or ">" in attr_value or "<" in attr_value:
            # Likely needs quoting
            return ContextType.HTML_ATTRIBUTE_UNQUOTED

        return ContextType.HTML_ATTRIBUTE

    def _classify_javascript(self, marker: str, js_content: str) -> list[ContextType]:
        """Classify context in JavaScript file."""
        return [self._classify_script_context(marker, js_content)]

    def get_risk_level(self, context: ContextType) -> str:
        """
        Get risk level for a context type.

        Args:
            context: Context type

        Returns:
            Risk level: "high", "medium", "low", "info"
        """
        high_risk = [
            ContextType.SCRIPT_BLOCK,
            ContextType.HTML_ATTRIBUTE_UNQUOTED,
        ]
        medium_risk = [
            ContextType.HTML_ATTRIBUTE,
            ContextType.SCRIPT_STRING,
            ContextType.URL_PARAM,
        ]
        low_risk = [
            ContextType.HTML_TEXT,
            ContextType.JSON_STRING,
        ]

        if context in high_risk:
            return "high"
        elif context in medium_risk:
            return "medium"
        elif context in low_risk:
            return "low"
        else:
            return "info"
