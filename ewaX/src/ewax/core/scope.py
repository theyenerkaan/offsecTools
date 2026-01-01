"""Strict scope enforcement to prevent unauthorized scanning."""

import ipaddress
import re
from urllib.parse import urlparse

from ewax.core.config import ScopeConfig


def is_private_ip(ip_str: str) -> bool:
    """
    Check if an IP address is private (RFC1918) or localhost.

    Args:
        ip_str: IP address string

    Returns:
        True if private/localhost, False otherwise
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def is_cloud_metadata_ip(ip_str: str) -> bool:
    """
    Check if an IP is a cloud metadata endpoint.

    Common metadata IPs:
    - 169.254.169.254 (AWS, Azure, GCP)
    - fd00:ec2::254 (AWS IPv6)

    Args:
        ip_str: IP address string

    Returns:
        True if cloud metadata IP, False otherwise
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        # AWS/Azure/GCP metadata
        if str(ip) == "169.254.169.254":
            return True
        # AWS IPv6 metadata
        if str(ip).startswith("fd00:ec2:"):
            return True
        return False
    except ValueError:
        return False


def normalize_url(url: str) -> str:
    """
    Normalize URL for consistent comparison.

    Args:
        url: URL to normalize

    Returns:
        Normalized URL
    """
    parsed = urlparse(url)

    # Ensure scheme is present
    if not parsed.scheme:
        url = f"http://{url}"
        parsed = urlparse(url)

    # Normalize hostname to lowercase
    hostname = parsed.hostname
    if hostname:
        hostname = hostname.lower()

    # Remove default ports
    port = parsed.port
    if port:
        if (parsed.scheme == "http" and port == 80) or (
            parsed.scheme == "https" and port == 443
        ):
            port = None

    # Reconstruct netloc
    netloc = hostname or ""
    if port:
        netloc = f"{netloc}:{port}"
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo = f"{userinfo}:{parsed.password}"
        netloc = f"{userinfo}@{netloc}"

    # Reconstruct URL
    normalized = f"{parsed.scheme}://{netloc}{parsed.path or '/'}"
    if parsed.query:
        normalized += f"?{parsed.query}"

    return normalized


def is_subdomain(url: str, parent: str) -> bool:
    """
    Check if url is a subdomain of parent.

    Args:
        url: URL to check
        parent: Parent domain

    Returns:
        True if url is subdomain of parent
    """
    url_parsed = urlparse(url)
    parent_parsed = urlparse(parent)

    url_host = (url_parsed.hostname or "").lower()
    parent_host = (parent_parsed.hostname or "").lower()

    # Exact match
    if url_host == parent_host:
        return True

    # Subdomain match
    if url_host.endswith(f".{parent_host}"):
        return True

    return False


def matches_allowlist_pattern(url: str, pattern: str) -> bool:
    """
    Check if URL matches an allowlist pattern.

    Patterns can be:
    - Exact URL: http://example.com
    - Wildcard subdomain: *.example.com
    - Wildcard path: http://example.com/*
    - CIDR notation: 192.168.1.0/24

    Args:
        url: URL to check
        pattern: Allowlist pattern

    Returns:
        True if URL matches pattern
    """
    # Handle CIDR notation
    if "/" in pattern and not pattern.startswith(("http://", "https://")):
        try:
            network = ipaddress.ip_network(pattern, strict=False)
            parsed = urlparse(url)
            if parsed.hostname:
                try:
                    ip = ipaddress.ip_address(parsed.hostname)
                    return ip in network
                except ValueError:
                    pass
        except ValueError:
            pass

    # Normalize both URL and pattern
    url_normalized = normalize_url(url)
    pattern_normalized = normalize_url(pattern)

    url_parsed = urlparse(url_normalized)
    pattern_parsed = urlparse(pattern_normalized)

    # Scheme must match
    if url_parsed.scheme != pattern_parsed.scheme:
        return False

    # Handle wildcard subdomain
    if (pattern_parsed.hostname or "").startswith("*."):
        parent_domain = (pattern_parsed.hostname or "")[2:]
        url_host = (url_parsed.hostname or "").lower()
        if url_host == parent_domain or url_host.endswith(f".{parent_domain}"):
            # Check path if specified
            if pattern_parsed.path and pattern_parsed.path != "/":
                if not url_parsed.path.startswith(pattern_parsed.path):
                    return False
            return True
        return False

    # Hostname must match
    if (url_parsed.hostname or "").lower() != (pattern_parsed.hostname or "").lower():
        return False

    # Port must match if specified
    url_port = url_parsed.port or (80 if url_parsed.scheme == "http" else 443)
    pattern_port = pattern_parsed.port or (
        80 if pattern_parsed.scheme == "http" else 443
    )
    if url_port != pattern_port:
        return False

    # Handle wildcard path
    pattern_path = pattern_parsed.path or "/"
    url_path = url_parsed.path or "/"

    if pattern_path.endswith("/*"):
        if not url_path.startswith(pattern_path[:-1]):
            return False
    elif pattern_path != "/" and pattern_path != url_path:
        # Exact path match required if specified
        if not url_path.startswith(pattern_path):
            return False

    return True


def is_in_scope(url: str, scope_config: ScopeConfig) -> bool:
    """
    Check if a URL is within the configured scope.

    This is the CRITICAL safety check - must pass to proceed.

    Args:
        url: URL to check
        scope_config: Scope configuration

    Returns:
        True if URL is in scope, False otherwise

    Raises:
        ValueError: If URL is malformed
    """
    try:
        parsed = urlparse(url)
    except Exception as e:
        raise ValueError(f"Invalid URL: {url}") from e

    # Scheme validation
    if parsed.scheme not in scope_config.allowed_schemes:
        return False

    # Hostname is required
    if not parsed.hostname:
        raise ValueError(f"URL missing hostname: {url}")

    hostname = parsed.hostname.lower()

    # Check for private IPs if blocking is enabled
    if scope_config.block_private:
        try:
            # Try to parse as IP
            if is_private_ip(hostname):
                # Allow only if explicitly in allowlist
                if not any(
                    hostname in pattern or f"{hostname}:" in pattern
                    for pattern in scope_config.allowlist
                ):
                    return False
        except ValueError:
            pass  # Not an IP, continue

    # Check for cloud metadata endpoints
    if scope_config.block_cloud_metadata:
        try:
            if is_cloud_metadata_ip(hostname):
                return False
        except ValueError:
            pass

    # Check against allowlist
    url_normalized = normalize_url(url)
    for pattern in scope_config.allowlist:
        if matches_allowlist_pattern(url_normalized, pattern):
            # Path restrictions (if configured)
            if scope_config.path_restrictions:
                url_path = parsed.path or "/"
                if not any(
                    url_path.startswith(prefix) for prefix in scope_config.path_restrictions
                ):
                    return False
            return True

    return False


def validate_target(url: str, scope_config: ScopeConfig) -> None:
    """
    Validate target URL against scope - raises exception if invalid.

    This should be called before ANY scanning operation.

    Args:
        url: Target URL
        scope_config: Scope configuration

    Raises:
        ValueError: If URL is out of scope or invalid
    """
    if not is_in_scope(url, scope_config):
        raise ValueError(
            f"Target URL '{url}' is NOT in configured scope.\n"
            f"Allowlist: {scope_config.allowlist}\n"
            "Add target to allowlist in config.yml before scanning."
        )
