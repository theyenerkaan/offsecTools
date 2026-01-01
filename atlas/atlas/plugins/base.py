"""Base plugin interface for ATLAS extensibility."""

from abc import ABC, abstractmethod
from typing import Any

from atlas.core.models import Endpoint, Finding, ScanResult


class PluginHook:
    """Defines plugin hook points in the scan lifecycle."""

    PRE_SCAN = "pre_scan"
    POST_DISCOVERY = "post_discovery"
    PRE_ANALYSIS = "pre_analysis"
    POST_ANALYSIS = "post_analysis"
    POST_SCAN = "post_scan"


class BasePlugin(ABC):
    """
    Base class for ATLAS plugins.
    
    Plugins can hook into various stages of the scan lifecycle
    to add custom functionality.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        """
        Initialize plugin with configuration.
        
        Args:
            config: Plugin-specific configuration dict
        """
        self.config = config or {}
        self.enabled = self.config.get("enabled", True)

    @property
    @abstractmethod
    def name(self) -> str:
        """Plugin name."""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Plugin description."""
        pass

    @property
    def version(self) -> str:
        """Plugin version."""
        return "1.0.0"

    def on_pre_scan(self, target: str, config: Any) -> None:
        """
        Hook called before scan starts.
        
        Args:
            target: Target URL
            config: Scan configuration
        """
        pass

    def on_post_discovery(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        """
        Hook called after endpoint discovery.
        
        Args:
            endpoints: Discovered endpoints
            
        Returns:
            Modified or augmented list of endpoints
        """
        return endpoints

    def on_pre_analysis(self, endpoints: list[Endpoint]) -> None:
        """
        Hook called before analysis starts.
        
        Args:
            endpoints: Endpoints to be analyzed
        """
        pass

    def on_post_analysis(self, findings: list[Finding]) -> list[Finding]:
        """
        Hook called after analysis completes.
        
        Args:
            findings: Analysis findings
            
        Returns:
            Modified or augmented list of findings
        """
        return findings

    def on_post_scan(self, scan_result: ScanResult) -> ScanResult:
        """
        Hook called after scan completes.
        
        Args:
            scan_result: Complete scan result
            
        Returns:
            Modified scan result
        """
        return scan_result

    def analyze_custom(self, endpoint: Endpoint, http_client: Any) -> list[Finding]:
        """
        Perform custom analysis on an endpoint.
        
        Args:
            endpoint: Endpoint to analyze
            http_client: HTTP client for making requests
            
        Returns:
            List of custom findings
        """
        return []
