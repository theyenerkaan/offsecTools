"""Generate unique, benign marker tokens for reflection testing.

NO EXPLOIT PAYLOADS - only safe marker tokens for detection.
"""

import secrets
import uuid
from datetime import datetime


class MarkerGenerator:
    """
    Generate unique, benign markers for XSS reflection testing.

    Markers are safe strings that can be tracked through the application
    without causing any harm or triggering security filters.
    """

    def __init__(self, prefix: str = "ewax"):
        """
        Initialize marker generator.

        Args:
            prefix: Prefix for all markers (default: "ewax")
        """
        self.prefix = prefix

    def generate(self, context: str = "") -> str:
        """
        Generate a unique marker token.

        Format: {prefix}_{context}_{unique_id}

        Args:
            context: Optional context identifier (e.g., param name)

        Returns:
            Unique marker string
        """
        unique_id = secrets.token_hex(8)  # 16 character hex string

        if context:
            # Sanitize context to alphanumeric
            safe_context = "".join(c for c in context if c.isalnum())[:20]
            return f"{self.prefix}_{safe_context}_{unique_id}"

        return f"{self.prefix}_{unique_id}"

    def generate_uuid(self) -> str:
        """
        Generate UUID-based marker.

        Returns:
            UUID marker string
        """
        return f"{self.prefix}_{uuid.uuid4().hex}"

    def generate_timestamp(self) -> str:
        """
        Generate timestamp-based marker.

        Returns:
            Timestamp marker string
        """
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S%f")
        return f"{self.prefix}_{timestamp}"

    def is_marker(self, text: str) -> bool:
        """
        Check if text contains a marker from this generator.

        Args:
            text: Text to check

        Returns:
            True if marker is present
        """
        return self.prefix in text

    def extract_markers(self, text: str) -> list[str]:
        """
        Extract all markers from text.

        Args:
            text: Text to search

        Returns:
            List of found markers
        """
        markers = []
        words = text.split()

        for word in words:
            if word.startswith(self.prefix):
                markers.append(word)

        return markers


# Common marker patterns for different contexts
class MarkerPatterns:
    """Pre-defined marker patterns for specific contexts."""

    @staticmethod
    def html_safe(prefix: str = "ewax") -> str:
        """Generate marker safe for HTML context."""
        return f"{prefix}_html_{secrets.token_hex(6)}"

    @staticmethod
    def attribute_safe(prefix: str = "ewax") -> str:
        """Generate marker safe for HTML attribute."""
        return f"{prefix}_attr_{secrets.token_hex(6)}"

    @staticmethod
    def script_safe(prefix: str = "ewax") -> str:
        """Generate marker safe for script context."""
        return f"{prefix}_script_{secrets.token_hex(6)}"

    @staticmethod
    def json_safe(prefix: str = "ewax") -> str:
        """Generate marker safe for JSON context."""
        return f"{prefix}_json_{secrets.token_hex(6)}"

    @staticmethod
    def url_safe(prefix: str = "ewax") -> str:
        """Generate marker safe for URL context."""
        return f"{prefix}_url_{secrets.token_hex(6)}"
