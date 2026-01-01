"""Tests for marker generation and test case creation."""

import pytest
from atlas.mutation.marker import MarkerGenerator
from atlas.mutation.cases import TestCaseGenerator, TestCase
from atlas.core.models import Endpoint, Form, FormInput, HTTPMethod


def test_marker_generation():
    """Test marker token generation."""
    gen = MarkerGenerator("TEST")
    
    marker1 = gen.generate()
    marker2 = gen.generate()
    
    assert marker1.startswith("TEST_")
    assert marker2.startswith("TEST_")
    assert marker1 != marker2  # Should be unique


def test_marker_detection():
    """Test marker detection in text."""
    gen = MarkerGenerator("ATLAS")
    marker = gen.generate()
    
    text = f"Hello {marker} world"
    
    assert gen.is_marker(text)
    found = gen.extract_markers(text)
    assert len(found) == 1
    assert found[0] == marker


def test_test_case_generation_for_params():
    """Test case generation for URL parameters."""
    gen = MarkerGenerator()
    test_gen = TestCaseGenerator(gen)
    
    endpoint = Endpoint(
        url="http://test.local/search?q=test",
        method=HTTPMethod.GET,
        parameters=["q"],
    )
    
    test_cases = test_gen.generate_for_endpoint(endpoint)
    
    assert len(test_cases) > 0
    assert all(tc.parameter == "q" for tc in test_cases)
    assert all(tc.marker in tc.endpoint for tc in test_cases)


def test_test_case_generation_for_form():
    """Test case generation for HTML forms."""
    gen = MarkerGenerator()
    test_gen = TestCaseGenerator(gen)
    
    form = Form(
        action="http://test.local/submit",
        method=HTTPMethod.POST,
        inputs=[
            FormInput(name="username", type="text"),
            FormInput(name="password", type="password"),
        ],
    )
    
    test_cases = test_gen.generate_for_form(form, "http://test.local")
    
    assert len(test_cases) == 2
    assert test_cases[0].parameter == "username"
    assert test_cases[1].parameter == "password"
    assert all(tc.method == HTTPMethod.POST for tc in test_cases)


def test_json_test_case():
    """Test JSON test case generation."""
    gen = MarkerGenerator()
    test_gen = TestCaseGenerator(gen)
    
    test_case = test_gen.generate_json_test_case(
        "http://test.local/api/data",
        "field1"
    )
    
    assert test_case.parameter == "field1"
    assert test_case.content_type == "application/json"
    assert "field1" in test_case.data
    assert test_case.marker == test_case.data["field1"]
