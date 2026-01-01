"""Detect sanitization and encoding applied to input."""

import html
import logging
import re
from urllib.parse import quote, unquote

from ewax.core.models import SanitizationType

logger = logging.getLogger(__name__)


class SanitizationDetector:
    """
    Detect what sanitization has been applied to reflected input.

    Understanding sanitization helps assess if a reflection is exploitable.
    """

    def detect(self, original: str, reflected: str) -> SanitizationType:
        """
        Detect sanitization type by comparing original and reflected values.

        Args:
            original: Original input (marker)
            reflected: Reflected value in response

        Returns:
            SanitizationType
        """
        # Exact match - no sanitization
        if original == reflected:
            return SanitizationType.NONE

        # HTML entity encoding
        if self._is_html_encoded(original, reflected):
            return SanitizationType.HTML_ENCODE

        # JavaScript escaping
        if self._is_js_escaped(original, reflected):
            return SanitizationType.JS_ESCAPE

        # URL encoding
        if self._is_url_encoded(original, reflected):
            return SanitizationType.URL_ENCODE

        # Characters filtered/removed
        if self._is_filtered(original, reflected):
            return SanitizationType.FILTERED

        return SanitizationType.UNKNOWN

    def _is_html_encoded(self, original: str, reflected: str) -> bool:
        """
        Check if HTML entity encoding was applied.

        Args:
            original: Original string
            reflected: Reflected string

        Returns:
            True if HTML encoded
        """
        # Encode original and compare
        encoded = html.escape(original)
        if encoded == reflected:
            return True

        # Check for partial encoding
        if "&lt;" in reflected or "&gt;" in reflected or "&amp;" in reflected:
            return True

        return False

    def _is_js_escaped(self, original: str, reflected: str) -> bool:
        """
        Check if JavaScript escaping was applied.

        Args:
            original: Original string
            reflected: Reflected string

        Returns:
            True if JS escaped
        """
        # Check for backslash escaping
        if "\\" in reflected and "\\" not in original:
            # Common JS escapes
            if (
                "\\'" in reflected
                or '\\"' in reflected
                or "\\n" in reflected
                or "\\r" in reflected
            ):
                return True

        return False

    def _is_url_encoded(self, original: str, reflected: str) -> bool:
        """
        Check if URL encoding was applied.

        Args:
            original: Original string
            reflected: Reflected string

        Returns:
            True if URL encoded
        """
        # Try encoding original
        encoded = quote(original, safe="")
        if encoded == reflected:
            return True

        # Check for percent encoding
        if "%" in reflected and re.search(r"%[0-9A-Fa-f]{2}", reflected):
            return True

        return False

    def _is_filtered(self, original: str, reflected: str) -> bool:
        """
        Check if characters were filtered out.

        Args:
            original: Original string
            reflected: Reflected string

        Returns:
            True if filtering detected
        """
        # Reflected is shorter - likely filtered
        if len(reflected) < len(original):
            # Check if all reflected chars are in original
            return all(c in original for c in reflected)

        return False

    def analyze_sanitization(
        self, original: str, reflected: str
    ) -> dict[str, any]:
        """
        Perform detailed sanitization analysis.

        Args:
            original: Original input
            reflected: Reflected value

        Returns:
            Analysis results
        """
        san_type = self.detect(original, reflected)

        analysis = {
            "type": san_type,
            "original": original,
            "reflected": reflected,
            "is_sanitized": san_type != SanitizationType.NONE,
            "details": [],
        }

        # Check specific characters
        dangerous_chars = ["<", ">", '"', "'", "&", "/", "\\"]
        for char in dangerous_chars:
            if char in original:
                if char not in reflected:
                    analysis["details"].append(f"'{char}' was removed")
                elif reflected.count(char) < original.count(char):
                    analysis["details"].append(f"'{char}' was partially removed")
                else:
                    analysis["details"].append(f"'{char}' remains")

        return analysis

    def is_effectively_sanitized(
        self, sanitization_type: SanitizationType, context: str
    ) -> bool:
        """
        Determine if sanitization is effective for the context.

        Args:
            sanitization_type: Type of sanitization detected
            context: Context where reflected (from ContextType)

        Returns:
            True if sanitization is likely effective
        """
        # HTML encoding is effective for most HTML contexts
        if sanitization_type == SanitizationType.HTML_ENCODE:
            if context in ["html_text", "html_attribute"]:
                return True

        # URL encoding is effective for URL contexts
        if sanitization_type == SanitizationType.URL_ENCODE:
            if context == "url_param":
                return True

        # JS escaping is effective in JS string contexts
        if sanitization_type == SanitizationType.JS_ESCAPE:
            if context == "script_string":
                return True

        # Filtering - depends on what was filtered
        if sanitization_type == SanitizationType.FILTERED:
            # Would need more context to determine
            return False

        # No sanitization
        if sanitization_type == SanitizationType.NONE:
            return False

        return False
