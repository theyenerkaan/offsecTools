"""Marker token generation for safe reflection testing."""

import uuid
from typing import Any


class MarkerGenerator:
    """
    Generates unique marker tokens for reflection detection.
    
    Uses benign, unique strings instead of exploit payloads.
    """

    def __init__(self, prefix: str = "ATLASMARKER") -> None:
        """Initialize marker generator with prefix."""
        self.prefix = prefix

    def generate(self) -> str:
        """
        Generate a unique marker token.
        
        Returns:
            Unique marker string like "ATLASMARKER_abc123def456"
        """
        unique_id = uuid.uuid4().hex[:12]
        return f"{self.prefix}_{unique_id}"

    def generate_with_context(self, param_name: str, endpoint: str) -> tuple[str, dict[str, Any]]:
        """
        Generate marker with context information.
        
        Args:
            param_name: Name of the parameter being tested
            endpoint: URL being tested
            
        Returns:
            Tuple of (marker, context_dict)
        """
        marker = self.generate()
        context = {
            "marker": marker,
            "parameter": param_name,
            "endpoint": endpoint,
            "timestamp": uuid.uuid1().hex,
        }
        return marker, context

    def is_marker(self, text: str) -> bool:
        """Check if text contains a marker from this generator."""
        return self.prefix in text

    def extract_markers(self, text: str) -> list[str]:
        """
        Extract all markers from text.
        
        Returns:
            List of found markers
        """
        import re
        pattern = rf"{self.prefix}_[a-f0-9]{{12}}"
        return re.findall(pattern, text)
