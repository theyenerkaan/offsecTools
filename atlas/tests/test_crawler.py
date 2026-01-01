"""Tests for URL normalization and crawler utilities."""

import pytest
from atlas.discovery.crawler import URLNormalizer


def test_url_normalization():
    """Test URL normalization for deduplication."""
    url1 = "http://example.com/path?b=2&a=1#fragment"
    url2 = "http://example.com/path?a=1&b=2"
    
    norm1 = URLNormalizer.normalize(url1)
    norm2 = URLNormalizer.normalize(url2)
    
    # Should be identical after normalization
    assert norm1 == norm2
    # Fragment should be removed
    assert "#fragment" not in norm1


def test_query_parameter_sorting():
    """Test that query parameters are sorted."""
    url = "http://example.com/search?z=3&a=1&m=2"
    normalized = URLNormalizer.normalize(url)
    
    # Parameters should be in sorted order
    assert "a=1" in normalized
    # The order should be consistent
    assert normalized.index("a=1") < normalized.index("m=2")
    assert normalized.index("m=2") < normalized.index("z=3")
