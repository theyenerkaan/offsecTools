"""Unit tests for authorization gate."""

import pytest
from wax.core.authorization import AuthorizationGate


class TestAuthorizationGate:
    """Tests for AuthorizationGate class."""

    def test_localhost_always_authorized(self):
        """Test that localhost is always authorized."""
        gate = AuthorizationGate()
        
        assert gate.is_authorized("http://localhost/test")
        assert gate.is_authorized("http://127.0.0.1/test")
        assert gate.is_authorized("http://[::1]/test")

    def test_private_ips_authorized_when_enabled(self):
        """Test that private IPs are authorized when enabled."""
        gate = AuthorizationGate(allow_private_ips=True)
        
        assert gate.is_authorized("http://192.168.1.1/test")
        assert gate.is_authorized("http://10.0.0.1/test")
        assert gate.is_authorized("http://172.16.0.1/test")

    def test_private_ips_not_authorized_when_disabled(self):
        """Test that private IPs are not authorized when disabled."""
        gate = AuthorizationGate(allow_private_ips=False)
        
        # Localhost still authorized
        assert gate.is_authorized("http://localhost/test")
        
        # But other private IPs not authorized
        assert not gate.is_authorized("http://192.168.1.1/test")

    def test_public_domains_not_authorized(self):
        """Test that public domains are not authorized by default."""
        gate = AuthorizationGate()
        
        assert not gate.is_authorized("http://example.com/test")
        assert not gate.is_authorized("https://google.com/test")

    def test_explicit_allowlist(self):
        """Test that explicitly allowed targets work."""
        gate = AuthorizationGate(
            allowed_targets=["example.com", "myapp.local"]
        )
        
        assert gate.is_authorized("http://example.com/test")
        assert gate.is_authorized("http://myapp.local/test")
        assert not gate.is_authorized("http://notallowed.com/test")

    def test_add_allowed_target(self):
        """Test adding targets to allowlist."""
        gate = AuthorizationGate()
        
        assert not gate.is_authorized("http://newsite.com/test")
        
        gate.add_allowed_target("newsite.com")
        assert gate.is_authorized("http://newsite.com/test")

    def test_validate_batch(self):
        """Test batch validation of URLs."""
        gate = AuthorizationGate(allowed_targets=["allowed.com"])
        
        urls = [
            "http://localhost/test",
            "http://allowed.com/test",
            "http://notallowed.com/test",
        ]
        
        authorized, unauthorized = gate.validate_batch(urls)
        
        assert len(authorized) == 2
        assert len(unauthorized) == 1
