"""Authorization gate for waX scanner - ensures ethical use only."""

import ipaddress
import re
import logging
from typing import List, Set, Optional
from urllib.parse import urlparse
import tldextract

logger = logging.getLogger(__name__)


class AuthorizationGate:
    """
    Authorization gate that enforces ethical scanning boundaries.
    Only allows scanning of localhost, private IPs, and explicitly allowlisted domains.
    """

    # RFC1918 private IP ranges
    PRIVATE_IP_RANGES = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]

    # Localhost patterns
    LOCALHOST_PATTERNS = [
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
    ]

    def __init__(
        self,
        allowed_targets: Optional[List[str]] = None,
        allow_private_ips: bool = True,
        allowlist_file: Optional[str] = None,
    ) -> None:
        """Initialize authorization gate.

        Args:
            allowed_targets: List of explicitly allowed hostnames/IPs.
            allow_private_ips: Whether to allow RFC1918 private IPs.
            allowlist_file: Path to file containing additional allowed domains (one per line).
        """
        self.allowed_targets: Set[str] = set(allowed_targets or [])
        self.allow_private_ips = allow_private_ips
        self.allowlist_file = allowlist_file

        # Always allow localhost
        self.allowed_targets.update(self.LOCALHOST_PATTERNS)

        # Load allowlist file if provided
        if allowlist_file:
            self._load_allowlist_file(allowlist_file)

        logger.info(f"Authorization gate initialized with {len(self.allowed_targets)} allowed targets")

    def _load_allowlist_file(self, path: str) -> None:
        """Load allowed domains from file.

        Args:
            path: Path to allowlist file.
        """
        try:
            with open(path, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.allowed_targets.add(line.lower())
            logger.info(f"Loaded {len(self.allowed_targets)} targets from allowlist file")
        except FileNotFoundError:
            logger.warning(f"Allowlist file not found: {path}")
        except Exception as e:
            logger.error(f"Error loading allowlist file: {e}")

    def is_authorized(self, url: str) -> bool:
        """Check if URL is authorized for scanning.

        Args:
            url: Target URL to check.

        Returns:
            True if authorized, False otherwise.
        """
        try:
            parsed = urlparse(url)
            host = parsed.hostname or parsed.netloc

            if not host:
                logger.warning(f"Could not extract hostname from URL: {url}")
                return False

            host = host.lower()

            # Check localhost patterns
            if self._is_localhost(host):
                logger.debug(f"Authorized (localhost): {host}")
                return True

            # Check if IP address
            if self._is_ip_address(host):
                return self._check_ip_authorization(host)

            # Check allowlist
            if self._is_in_allowlist(host):
                logger.debug(f"Authorized (allowlist): {host}")
                return True

            logger.warning(f"UNAUTHORIZED: {host} is not in allowed targets")
            return False

        except Exception as e:
            logger.error(f"Error checking authorization for {url}: {e}")
            return False

    def _is_localhost(self, host: str) -> bool:
        """Check if host is localhost."""
        return host in self.LOCALHOST_PATTERNS

    def _is_ip_address(self, host: str) -> bool:
        """Check if host is an IP address."""
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _check_ip_authorization(self, ip_str: str) -> bool:
        """Check if IP address is authorized.

        Args:
            ip_str: IP address string.

        Returns:
            True if authorized.
        """
        try:
            ip = ipaddress.ip_address(ip_str)

            # Check if loopback
            if ip.is_loopback:
                logger.debug(f"Authorized (loopback): {ip_str}")
                return True

            # Check if private IP and allowed
            if self.allow_private_ips and ip.is_private:
                logger.debug(f"Authorized (private IP): {ip_str}")
                return True

            # Check explicit allowlist
            if ip_str in self.allowed_targets:
                logger.debug(f"Authorized (explicit allowlist): {ip_str}")
                return True

            logger.warning(f"UNAUTHORIZED IP: {ip_str}")
            return False

        except ValueError:
            return False

    def _is_in_allowlist(self, host: str) -> bool:
        """Check if host or its domain is in allowlist.

        Args:
            host: Hostname to check.

        Returns:
            True if in allowlist.
        """
        # Direct match
        if host in self.allowed_targets:
            return True

        # Extract domain and check
        try:
            ext = tldextract.extract(host)
            domain = f"{ext.domain}.{ext.suffix}"
            registered_domain = f"{ext.domain}.{ext.suffix}"

            if domain in self.allowed_targets or registered_domain in self.allowed_targets:
                return True

            # Check subdomain wildcard (e.g., *.example.com)
            wildcard = f"*.{domain}"
            if wildcard in self.allowed_targets:
                return True

        except Exception as e:
            logger.error(f"Error extracting domain from {host}: {e}")

        return False

    def add_allowed_target(self, target: str) -> None:
        """Add a target to the allowlist.

        Args:
            target: Hostname, IP, or domain to allow.
        """
        self.allowed_targets.add(target.lower())
        logger.info(f"Added to allowlist: {target}")

    def remove_allowed_target(self, target: str) -> None:
        """Remove a target from the allowlist.

        Args:
            target: Target to remove.
        """
        self.allowed_targets.discard(target.lower())
        logger.info(f"Removed from allowlist: {target}")

    def get_allowed_targets(self) -> Set[str]:
        """Get all allowed targets.

        Returns:
            Set of allowed targets.
        """
        return self.allowed_targets.copy()

    def validate_batch(self, urls: List[str]) -> tuple[List[str], List[str]]:
        """Validate a batch of URLs.

        Args:
            urls: List of URLs to validate.

        Returns:
            Tuple of (authorized_urls, unauthorized_urls).
        """
        authorized = []
        unauthorized = []

        for url in urls:
            if self.is_authorized(url):
                authorized.append(url)
            else:
                unauthorized.append(url)

        return authorized, unauthorized

    def __repr__(self) -> str:
        """String representation."""
        return f"AuthorizationGate(targets={len(self.allowed_targets)}, private_ips={self.allow_private_ips})"
