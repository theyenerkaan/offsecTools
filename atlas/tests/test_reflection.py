"""Tests for reflection detection."""

import pytest
from atlas.analysis.reflection import ReflectionDetector
from atlas.core.models import ReflectionContext


def test_simple_reflection():
    """Test simple marker detection."""
    marker = "TESTMARKER123"
    html = f"<html><body>Hello {marker} world</body></html>"
    
    reflections = ReflectionDetector.find_reflections(html, marker, "text/html")
    
    assert len(reflections) > 0
    assert any(marker in snippet for _, snippet in reflections)


def test_html_attribute_reflection():
    """Test reflection in HTML attributes."""
    marker = "TESTMARKER456"
    html = f'<html><body><div data-value="{marker}">Test</div></body></html>'
    
    reflections = ReflectionDetector.find_reflections(html, marker, "text/html")
    
    assert len(reflections) > 0
    contexts = [ctx for ctx, _ in reflections]
    assert ReflectionContext.HTML_ATTRIBUTE in contexts


def test_script_context_reflection():
    """Test reflection in script context."""
    marker = "TESTMARKER789"
    html = f"<html><body><script>var x = '{marker}';</script></body></html>"
    
    reflections = ReflectionDetector.find_reflections(html, marker, "text/html")
    
    assert len(reflections) > 0
    contexts = [ctx for ctx, _ in reflections]
    assert ReflectionContext.SCRIPT_TEXT in contexts


def test_json_reflection():
    """Test reflection in JSON context."""
    marker = "TESTMARKER999"
    json_text = f'{{"key": "{marker}", "other": "value"}}'
    
    reflections = ReflectionDetector.find_reflections(json_text, marker, "application/json")
    
    assert len(reflections) > 0
    contexts = [ctx for ctx, _ in reflections]
    assert ReflectionContext.JSON_STRING in contexts


def test_no_reflection():
    """Test when marker is not reflected."""
    marker = "NOTPRESENT"
    html = "<html><body>Hello world</body></html>"
    
    reflections = ReflectionDetector.find_reflections(html, marker, "text/html")
    
    assert len(reflections) == 0


def test_evidence_creation():
    """Test evidence creation from reflections."""
    marker = "TESTMARKER"
    reflections = [(ReflectionContext.HTML_TEXT, "Hello TESTMARKER world")]
    
    evidence_list = ReflectionDetector.create_evidence(
        reflections,
        "http://test.local",
        "param1"
    )
    
    assert len(evidence_list) == 1
    assert evidence_list[0].type == "reflection"
    assert evidence_list[0].location == "http://test.local"
