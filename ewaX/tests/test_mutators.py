"""Tests for test case generation."""

import pytest

from ewax.injection.marker import MarkerGenerator
from ewax.injection.mutators import TestCaseMutator
from ewax.core.models import DiscoveredInput, HTTPMethod


class TestMarkerGeneration:
    """Test marker token generation."""

    def test_generate_unique_markers(self) -> None:
        """Test that markers are unique."""
        gen = MarkerGenerator(prefix="test")
        
        marker1 = gen.generate()
        marker2 = gen.generate()
        
        assert marker1 != marker2
        assert marker1.startswith("test_")
        assert marker2.startswith("test_")

    def test_generate_with_context(self) -> None:
        """Test marker generation with context."""
        gen = MarkerGenerator(prefix="test")
        
        marker = gen.generate(context="username")
        
        assert "username" in marker
        assert marker.startswith("test_")

    def test_is_marker(self) -> None:
        """Test marker detection."""
        gen = MarkerGenerator(prefix="ewax")
        
        marker = gen.generate()
        
        assert gen.is_marker(marker)
        assert gen.is_marker(f"some text {marker} more text")
        assert not gen.is_marker("no marker here")


class TestMutatorGeneration:
    """Test test case generation."""

    def test_generate_query_test(self) -> None:
        """Test query parameter test case generation."""
        gen = MarkerGenerator(prefix="test")
        mutator = TestCaseMutator(gen)
        
        input = DiscoveredInput(
            name="q",
            input_type="query",
            url="http://example.com/search",
            method=HTTPMethod.GET,
        )
        
        test_cases = mutator.generate_test_cases(input)
        
        assert len(test_cases) > 0
        assert test_cases[0].method == HTTPMethod.GET
        assert "q" in test_cases[0].params

    def test_generate_form_test(self) -> None:
        """Test form field test case generation."""
        gen = MarkerGenerator(prefix="test")
        mutator = TestCaseMutator(gen)
        
        input = DiscoveredInput(
            name="username",
            input_type="form",
            url="http://example.com/login",
            method=HTTPMethod.POST,
            form_action="http://example.com/login",
        )
        
        test_cases = mutator.generate_test_cases(input)
        
        assert len(test_cases) > 0
        assert test_cases[0].method == HTTPMethod.POST
        assert test_cases[0].data is not None

    def test_generate_json_test(self) -> None:
        """Test JSON field test case generation."""
        gen = MarkerGenerator(prefix="test")
        mutator = TestCaseMutator(gen)
        
        input = DiscoveredInput(
            name="message",
            input_type="json",
            url="http://example.com/api/comment",
            method=HTTPMethod.POST,
        )
        
        test_cases = mutator.generate_test_cases(input)
        
        assert len(test_cases) > 0
        assert test_cases[0].method == HTTPMethod.POST
        assert test_cases[0].json is not None
        assert "message" in test_cases[0].json
