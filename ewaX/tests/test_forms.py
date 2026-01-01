"""Tests for form extraction."""

import pytest

from ewax.discovery.forms import FormExtractor
from ewax.core.models import HTTPMethod


class TestFormExtraction:
    """Test HTML form extraction."""

    def test_extract_simple_form(self) -> None:
        """Test extraction of a simple form."""
        html = """
        <form action="/submit" method="post">
            <input type="text" name="username" />
            <input type="password" name="password" />
            <input type="submit" />
        </form>
        """
        
        forms = FormExtractor.extract_forms(html, "http://example.com")
        
        assert len(forms) == 1
        assert forms[0].action == "http://example.com/submit"
        assert forms[0].method == HTTPMethod.POST
        assert len(forms[0].inputs) == 2
        
        input_names = [inp.name for inp in forms[0].inputs]
        assert "username" in input_names
        assert "password" in input_names

    def test_extract_form_with_textarea(self) -> None:
        """Test extraction of form with textarea."""
        html = """
        <form action="/comment" method="post">
            <textarea name="message"></textarea>
            <input type="submit" />
        </form>
        """
        
        forms = FormExtractor.extract_forms(html, "http://example.com")
        
        assert len(forms) == 1
        assert len(forms[0].inputs) == 1
        assert forms[0].inputs[0].name == "message"

    def test_extract_form_with_select(self) -> None:
        """Test extraction of form with select."""
        html = """
        <form action="/filter" method="get">
            <select name="category">
                <option value="all">All</option>
                <option value="tech" selected>Tech</option>
            </select>
        </form>
        """
        
        forms = FormExtractor.extract_forms(html, "http://example.com")
        
        assert len(forms) == 1
        assert len(forms[0].inputs) == 1
        assert forms[0].inputs[0].name == "category"
        assert forms[0].inputs[0].default_value == "tech"

    def test_skip_submit_buttons(self) -> None:
        """Test that submit buttons are not included."""
        html = """
        <form action="/test" method="post">
            <input type="text" name="data" />
            <input type="submit" value="Submit" />
            <button type="submit">Send</button>
        </form>
        """
        
        forms = FormExtractor.extract_forms(html, "http://example.com")
        
        assert len(forms) == 1
        assert len(forms[0].inputs) == 1  # Only 'data' input

    def test_extract_query_params(self) -> None:
        """Test extraction of query parameters from URL."""
        url = "http://example.com/search?q=test&page=1&filter=active"
        
        inputs = FormExtractor.extract_query_params(url)
        
        assert len(inputs) == 3
        
        param_names = [inp.name for inp in inputs]
        assert "q" in param_names
        assert "page" in param_names
        assert "filter" in param_names
        
        # Check default values
        q_input = next(inp for inp in inputs if inp.name == "q")
        assert q_input.default_value == "test"


class TestFormActionResolution:
    """Test form action URL resolution."""

    def test_absolute_action(self) -> None:
        """Test form with absolute action URL."""
        html = '<form action="http://other.com/submit"></form>'
        
        forms = FormExtractor.extract_forms(html, "http://example.com")
        
        assert forms[0].action == "http://other.com/submit"

    def test_relative_action(self) -> None:
        """Test form with relative action URL."""
        html = '<form action="/api/submit"></form>'
        
        forms = FormExtractor.extract_forms(html, "http://example.com/page")
        
        assert forms[0].action == "http://example.com/api/submit"

    def test_empty_action(self) -> None:
        """Test form with empty action (submits to same page)."""
        html = '<form action=""></form>'
        
        forms = FormExtractor.extract_forms(html, "http://example.com/page")
        
        assert forms[0].action == "http://example.com/page"
