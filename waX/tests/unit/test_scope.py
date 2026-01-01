"""Unit tests for scope manager."""

import pytest
from wax.targets.scope import ScopeManager


class TestScopeManager:
    """Tests for ScopeManager class."""

    def test_same_domain_in_scope(self):
        """Test that same domain URLs are in scope."""
        scope = ScopeManager("http://example.com/start")
        
        assert scope.is_in_scope("http://example.com/page1")
        assert scope.is_in_scope("http://example.com/path/page2")
        assert scope.is_in_scope("https://example.com/secure")

    def test_different_domain_out_of_scope(self):
        """Test that different domains are out of scope."""
        scope = ScopeManager("http://example.com/start")
        
        assert not scope.is_in_scope("http://other.com/page")
        assert not scope.is_in_scope("http://subdomain.other.com/page")

    def test_subdomain_out_of_scope(self):
        """Test that subdomains are out of scope by default."""
        scope = ScopeManager("http://example.com/start")
        
        # Subdomain should be out of scope
        assert not scope.is_in_scope("http://sub.example.com/page")

    def test_normalize_url(self):
        """Test URL normalization."""
        scope = ScopeManager("http://example.com/start")
        
        # Should add trailing slash to path
        normalized = scope.normalize_url("http://example.com")
        assert normalized == "http://example.com/"
        
        # Should sort query parameters
        normalized = scope.normalize_url("http://example.com/?z=1&a=2")
        assert "a=2" in normalized
        
        # Should remove fragment
        normalized = scope.normalize_url("http://example.com/page#section")
        assert "#" not in normalized

    def test_static_resources_excluded(self):
        """Test that static resources are excluded."""
        scope = ScopeManager("http://example.com/")
        
        assert not scope.is_in_scope("http://example.com/image.jpg")
        assert not scope.is_in_scope("http://example.com/style.css")
        assert not scope.is_in_scope("http://example.com/script.js")
        assert not scope.is_in_scope("http://example.com/file.pdf")

    def test_include_patterns(self):
        """Test include patterns."""
        scope = ScopeManager(
            "http://example.com/",
            include_patterns=[r"/api/.*"]
        )
        
        # Only /api/ paths should be in scope
        assert scope.is_in_scope("http://example.com/api/users")
        assert not scope.is_in_scope("http://example.com/other")

    def test_exclude_patterns(self):
        """Test exclude patterns."""
        scope = ScopeManager(
            "http://example.com/",
            exclude_patterns=[r"/admin/.*"]
        )
        
        assert scope.is_in_scope("http://example.com/page")
        assert not scope.is_in_scope("http://example.com/admin/panel")
