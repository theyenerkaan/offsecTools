"""Unit tests for context classifier."""

import pytest
from wax.analyzer.classifier import ContextClassifier, InjectionContext


class TestContextClassifier:
    """Tests for ContextClassifier."""

    def setup_method(self):
        """Setup for each test."""
        self.classifier = ContextClassifier()

    def test_html_text_context(self):
        """Test detection of HTML text context."""
        response = "<html><body><p>MARKER_test here</p></body></html>"
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.HTML_TEXT

    def test_html_attribute_context(self):
        """Test detection of HTML attribute context."""
        response = '<html><body><input value="MARKER_test"></body></html>'
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.HTML_ATTRIBUTE

    def test_script_block_context(self):
        """Test detection of script block context."""
        response = "<html><script>var x = MARKER_test;</script></html>"
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.SCRIPT_BLOCK

    def test_script_string_context(self):
        """Test detection of script string context."""
        response = '<html><script>var x = "MARKER_test";</script></html>'
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.SCRIPT_STRING

    def test_html_comment_context(self):
        """Test detection of HTML comment context."""
        response = "<!-- MARKER_test -->"
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.HTML_COMMENT

    def test_json_context(self):
        """Test detection of JSON context."""
        response = '{"key": "MARKER_test"}'
        marker_pos = response.index("MARKER_test")
        
        context = self.classifier.classify(response, marker_pos)
        assert context == InjectionContext.JSON_VALUE

    def test_risk_assessment(self):
        """Test risk level assessment."""
        # Script block should be critical
        severity, confidence = self.classifier.assess_risk_level(
            InjectionContext.SCRIPT_BLOCK, False
        )
        assert severity == "critical"
        assert confidence > 0.8
        
        # HTML text should be medium
        severity, confidence = self.classifier.assess_risk_level(
            InjectionContext.HTML_TEXT, False
        )
        assert severity == "medium"
        
        # Escaped should reduce severity
        severity, confidence = self.classifier.assess_risk_level(
            InjectionContext.SCRIPT_BLOCK, True
        )
        assert severity == "low"
