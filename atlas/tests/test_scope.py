"""Tests for scope enforcement."""

import pytest
from atlas.core.scope import ScopeGuard, ScopeViolationError
from atlas.core.config import ScopeConfig


def test_localhost_allowed():
    """Test that localhost is allowed by default."""
    config = ScopeConfig()
    guard = ScopeGuard(config)
    
    assert guard.check_url("http://localhost:3000")
    assert guard.check_url("http://127.0.0.1:8080")


def test_private_networks_allowed():
    """Test that RFC1918 private networks are allowed."""
    config = ScopeConfig()
    guard = ScopeGuard(config)
    
    assert guard.check_url("http://192.168.1.1")
    assert guard.check_url("http://10.0.0.1")
    assert guard.check_url("http://172.16.0.1")


def test_external_blocked_by_default():
    """Test that external hosts are blocked without explicit allowlist."""
    config = ScopeConfig(allowed_hosts=[], allowed_networks=[])
    guard = ScopeGuard(config)
    
    with pytest.raises(ScopeViolationError):
        guard.check_url("http://example.com")


def test_allowlist_works():
    """Test that allowlisted hosts are permitted."""
    config = ScopeConfig(allowed_hosts=["example.com", "test.local"])
    guard = ScopeGuard(config)
    
    assert guard.check_url("http://example.com")
    assert guard.check_url("https://example.com/path")


def test_invalid_url():
    """Test handling of invalid URLs."""
    config = ScopeConfig()
    guard = ScopeGuard(config)
    
    with pytest.raises(ScopeViolationError):
        guard.check_url("not-a-url")


def test_filter_urls():
    """Test bulk URL filtering."""
    config = ScopeConfig(allowed_hosts=["safe.com"])
    guard = ScopeGuard(config)
    
    urls = [
        "http://safe.com/page1",
        "http://unsafe.com/page2",
        "http://safe.com/page3",
    ]
    
    filtered = guard.filter_urls(urls)
    assert len(filtered) == 2
    assert all("safe.com" in url for url in filtered)
