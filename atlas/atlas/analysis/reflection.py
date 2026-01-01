"""Reflection detection for marker-based testing."""

import re
from typing import Any

from bs4 import BeautifulSoup

from atlas.core.models import Evidence, ReflectionContext


class ReflectionDetector:
    """Detects marker reflections in HTTP responses."""

    @staticmethod
    def find_reflections(
        response_text: str,
        marker: str,
        content_type: str = "",
    ) -> list[tuple[ReflectionContext, str]]:
        """
        Find all occurrences of marker in response.
        
        Args:
            response_text: HTTP response body
            marker: Marker token to search for
            content_type: Response content type
            
        Returns:
            List of (context, snippet) tuples
        """
        reflections = []
        
        if not marker or marker not in response_text:
            return reflections
        
        # Determine if HTML or JSON response
        is_html = "text/html" in content_type.lower()
        is_json = "application/json" in content_type.lower()
        
        if is_html:
            reflections.extend(
                ReflectionDetector._find_html_reflections(response_text, marker)
            )
        elif is_json:
            reflections.extend(
                ReflectionDetector._find_json_reflections(response_text, marker)
            )
        else:
            # Plain text or unknown
            reflections.append((
                ReflectionContext.UNKNOWN,
                ReflectionDetector._extract_snippet(response_text, marker),
            ))
        
        return reflections

    @staticmethod
    def _find_html_reflections(html: str, marker: str) -> list[tuple[ReflectionContext, str]]:
        """Find reflections in HTML context."""
        reflections = []
        
        try:
            soup = BeautifulSoup(html, "lxml")
            
            # Check in text nodes
            for text in soup.find_all(string=re.compile(re.escape(marker))):
                snippet = ReflectionDetector._extract_snippet(str(text), marker, max_len=100)
                reflections.append((ReflectionContext.HTML_TEXT, snippet))
            
            # Check in attributes
            for tag in soup.find_all(True):
                for attr, value in tag.attrs.items():
                    if isinstance(value, str) and marker in value:
                        snippet = f"{tag.name}[@{attr}={value[:50]}...]"
                        reflections.append((ReflectionContext.HTML_ATTRIBUTE, snippet))
            
            # Check in script tags specifically
            for script in soup.find_all("script"):
                if script.string and marker in script.string:
                    snippet = ReflectionDetector._extract_snippet(script.string, marker, max_len=100)
                    reflections.append((ReflectionContext.SCRIPT_TEXT, snippet))
        
        except Exception:
            # Fallback to simple text search
            if marker in html:
                snippet = ReflectionDetector._extract_snippet(html, marker)
                reflections.append((ReflectionContext.UNKNOWN, snippet))
        
        return reflections

    @staticmethod
    def _find_json_reflections(json_text: str, marker: str) -> list[tuple[ReflectionContext, str]]:
        """Find reflections in JSON context."""
        reflections = []
        
        if marker in json_text:
            snippet = ReflectionDetector._extract_snippet(json_text, marker, max_len=100)
            reflections.append((ReflectionContext.JSON_STRING, snippet))
        
        return reflections

    @staticmethod
    def _extract_snippet(text: str, marker: str, max_len: int = 150) -> str:
        """
        Extract snippet around marker occurrence.
        
        Args:
            text: Full text
            marker: Marker to find
            max_len: Maximum snippet length
            
        Returns:
            Snippet with marker highlighted
        """
        idx = text.find(marker)
        if idx == -1:
            return ""
        
        # Extract context before and after
        start = max(0, idx - 50)
        end = min(len(text), idx + len(marker) + 50)
        
        snippet = text[start:end]
        
        # Truncate if too long
        if len(snippet) > max_len:
            snippet = snippet[:max_len] + "..."
        
        # Add ellipsis if we cut from the beginning
        if start > 0:
            snippet = "..." + snippet
        
        return snippet

    @staticmethod
    def create_evidence(
        reflections: list[tuple[ReflectionContext, str]],
        url: str,
        parameter: str,
    ) -> list[Evidence]:
        """
        Create Evidence objects from reflections.
        
        Args:
            reflections: List of (context, snippet) tuples
            url: URL where reflection was found
            parameter: Parameter that was reflected
            
        Returns:
            List of Evidence objects
        """
        evidence_list = []
        
        for context, snippet in reflections:
            # Redact if snippet is too long
            if len(snippet) > 200:
                snippet = snippet[:200] + "... [redacted]"
            
            evidence = Evidence(
                type="reflection",
                snippet=snippet,
                context=context.value,
                location=url,
            )
            evidence_list.append(evidence)
        
        return evidence_list
