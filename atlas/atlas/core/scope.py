"""Scope enforcement for ATLAS - critical security component."""

import ipaddress
import socket
from urllib.parse import urlparse

from atlas.core.config import ScopeConfig


class ScopeViolationError(Exception):
    """Raised when a URL is out of scope."""

    pass


class ScopeGuard:
    """Enforces scope restrictions to prevent unauthorized scanning."""

    def __init__(self, config: ScopeConfig) -> None:
        """Initialize scope guard with configuration."""
        self.config = config
        self._allowed_networks = [
            ipaddress.ip_network(net) for net in config.allowed_networks
        ]

    def is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range."""
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private or addr.is_loopback
        except ValueError:
            return False

    def resolve_hostname(self, hostname: str) -> str | None:
        """Resolve hostname to IP address."""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return None

    def is_ip_in_allowed_networks(self, ip: str) -> bool:
        """Check if IP is in allowed networks."""
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in network for network in self._allowed_networks)
        except ValueError:
            return False

    def check_url(self, url: str) -> bool:
        """
        Check if URL is in scope.
        
        Returns True if URL is allowed, False otherwise.
        Raises ScopeViolationError with details if blocked.
        """
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ScopeViolationError(f"Invalid URL: {url}")

        # Check if hostname is explicitly allowed
        if hostname in self.config.allowed_hosts:
            return True

        # If no allowed hosts configured and not blocking private IPs,
        # deny by default for safety
        if not self.config.allowed_hosts and not self.config.allowed_networks:
            raise ScopeViolationError(
                "No allowed hosts or networks configured. "
                "Add target to allowed_hosts in config.yml for authorization."
            )

        # Resolve hostname to IP
        ip = self.resolve_hostname(hostname)
        if not ip:
            raise ScopeViolationError(f"Cannot resolve hostname: {hostname}")

        # Check if IP is in allowed networks
        if self.is_ip_in_allowed_networks(ip):
            if self.config.block_private and self.is_private_ip(ip):
                raise ScopeViolationError(
                    f"Private IP {ip} blocked by configuration"
                )
            return True

        raise ScopeViolationError(
            f"Host {hostname} ({ip}) is not in allowed scope. "
            f"Add to allowed_hosts or allowed_networks in config.yml."
        )

    def filter_urls(self, urls: list[str]) -> list[str]:
        """Filter list of URLs to only those in scope."""
        allowed = []
        for url in urls:
            try:
                if self.check_url(url):
                    allowed.append(url)
            except ScopeViolationError:
                continue
        return allowed
