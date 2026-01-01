"""Tests for scope enforcement."""

import pytest

from ewax.core.config import ScopeConfig
from ewax.core.scope import (
    is_cloud_metadata_ip,
    is_in_scope,
    is_private_ip,
    matches_allowlist_pattern,
    normalize_url,
)


class TestPrivateIPDetection:
    """Test private IP detection."""

    def test_detect_localhost(self) -> None:
        """Test localhost detection."""
        assert is_private_ip("127.0.0.1")
        assert is_private_ip("::1")

    def test_detect_rfc1918(self) -> None:
        """Test RFC1918 private range detection."""
        assert is_private_ip("192.168.1.1")
        assert is_private_ip("10.0.0.1")
        assert is_private_ip("172.16.0.1")

    def test_detect_public_ip(self) -> None:
        """Test public IP is not private."""
        assert not is_private_ip("8.8.8.8")
        assert not is_private_ip("1.1.1.1")


class TestCloudMetadata:
    """Test cloud metadata IP detection."""

    def test_detect_aws_metadata(self) -> None:
        """Test AWS metadata endpoint detection."""
        assert is_cloud_metadata_ip("169.254.169.254")

    def test_normal_ip_not_metadata(self) -> None:
        """Test normal IPs are not metadata."""
        assert not is_cloud_metadata_ip("8.8.8.8")
        assert not is_cloud_metadata_ip("192.168.1.1")


class TestURLNormalization:
    """Test URL normalization."""

    def test_normalize_simple_url(self) -> None:
        """Test basic URL normalization."""
        assert normalize_url("http://example.com") == "http://example.com/"
        assert normalize_url("https://example.com/path") == "https://example.com/path"

    def test_remove_default_ports(self) -> None:
        """Test default port removal."""
        assert normalize_url("http://example.com:80/") == "http://example.com/"
        assert normalize_url("https://example.com:443/") == "https://example.com/"

    def test_preserve_custom_ports(self) -> None:
        """Test custom ports are preserved."""
        assert normalize_url("http://example.com:8080/") == "http://example.com:8080/"

    def test_lowercase_hostname(self) -> None:
        """Test hostname is lowercased."""
        assert normalize_url("http://EXAMPLE.COM/") == "http://example.com/"


class TestAllowlistMatching:
    """Test allowlist pattern matching."""

    def test_exact_match(self) -> None:
        """Test exact URL matching."""
        pattern = "http://example.com"
        assert matches_allowlist_pattern("http://example.com", pattern)
        assert matches_allowlist_pattern("http://example.com/path", pattern)

    def test_wildcard_subdomain(self) -> None:
        """Test wildcard subdomain matching."""
        pattern = "http://*.example.com"
        assert matches_allowlist_pattern("http://sub.example.com", pattern)
        assert matches_allowlist_pattern("http://deep.sub.example.com", pattern)
        assert not matches_allowlist_pattern("http://example.com", pattern)

    def test_path_restriction(self) -> None:
        """Test path-based matching."""
        pattern = "http://example.com/api/*"
        assert matches_allowlist_pattern("http://example.com/api/test", pattern)
        assert not matches_allowlist_pattern("http://example.com/other", pattern)


class TestScopeValidation:
    """Test scope validation."""

    def test_in_scope_url(self) -> None:
        """Test URL in scope."""
        scope = ScopeConfig(
            allowlist=["http://localhost:3000"],
            block_private=False,
        )
        assert is_in_scope("http://localhost:3000/path", scope)

    def test_out_of_scope_url(self) -> None:
        """Test URL out of scope."""
        scope = ScopeConfig(
            allowlist=["http://localhost:3000"],
        )
        assert not is_in_scope("http://example.com", scope)

    def test_block_private_enforced(self) -> None:
        """Test private IP blocking."""
        scope = ScopeConfig(
            allowlist=["http://192.168.1.1"],
            block_private=True,
        )
        # Even though in allowlist, private blocking prevents it
        assert not is_in_scope("http://192.168.1.1", scope)

    def test_allow_private_when_disabled(self) -> None:
        """Test private IPs allowed when blocking disabled."""
        scope = ScopeConfig(
            allowlist=["http://192.168.1.1"],
            block_private=False,
        )
        assert is_in_scope("http://192.168.1.1", scope)

    def test_block_cloud_metadata(self) -> None:
        """Test cloud metadata blocking."""
        scope = ScopeConfig(
            allowlist=["http://169.254.169.254"],
            block_cloud_metadata=True,
        )
        assert not is_in_scope("http://169.254.169.254", scope)
