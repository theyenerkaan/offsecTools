"""Tests for context classification."""

import pytest

from ewax.analysis.context import ContextClassifier
from ewax.core.models import ContextType


class TestHTMLContextClassification:
    """Test HTML context classification."""

    def test_html_text_context(self) -> None:
        """Test marker in HTML text."""
        html = "<div>Hello ewax_test_marker World</div>"
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", html, "text/html")
        
        assert ContextType.HTML_TEXT in contexts

    def test_html_attribute_context(self) -> None:
        """Test marker in HTML attribute."""
        html = '<div class="test ewax_test_marker">Content</div>'
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", html, "text/html")
        
        assert ContextType.HTML_ATTRIBUTE in contexts

    def test_script_block_context(self) -> None:
        """Test marker in script block."""
        html = "<script>var x = ewax_test_marker;</script>"
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", html, "text/html")
        
        assert ContextType.SCRIPT_BLOCK in contexts

    def test_script_string_context(self) -> None:
        """Test marker in JavaScript string."""
        html = '<script>var x = "ewax_test_marker";</script>'
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", html, "text/html")
        
        # Should detect as script string
        assert ContextType.SCRIPT_STRING in contexts or ContextType.SCRIPT_BLOCK in contexts

    def test_url_attribute_context(self) -> None:
        """Test marker in URL attribute."""
        html = '<a href="http://example.com?q=ewax_test_marker">Link</a>'
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", html, "text/html")
        
        assert ContextType.URL_PARAM in contexts


class TestJSONContextClassification:
    """Test JSON context classification."""

    def test_json_string_context(self) -> None:
        """Test marker in JSON string."""
        json_data = '{"message": "ewax_test_marker", "status": "ok"}'
        
        classifier = ContextClassifier()
        contexts = classifier.classify("ewax_test_marker", json_data, "application/json")
        
        assert ContextType.JSON_STRING in contexts


class TestRiskLevels:
    """Test risk level assignment."""

    def test_high_risk_contexts(self) -> None:
        """Test high-risk context identification."""
        classifier = ContextClassifier()
        
        assert classifier.get_risk_level(ContextType.SCRIPT_BLOCK) == "high"
        assert classifier.get_risk_level(ContextType.HTML_ATTRIBUTE_UNQUOTED) == "high"

    def test_medium_risk_contexts(self) -> None:
        """Test medium-risk context identification."""
        classifier = ContextClassifier()
        
        assert classifier.get_risk_level(ContextType.HTML_ATTRIBUTE) == "medium"
        assert classifier.get_risk_level(ContextType.URL_PARAM) == "medium"

    def test_low_risk_contexts(self) -> None:
        """Test low-risk context identification."""
        classifier = ContextClassifier()
        
        assert classifier.get_risk_level(ContextType.HTML_TEXT) == "low"
        assert classifier.get_risk_level(ContextType.JSON_STRING) == "low"
