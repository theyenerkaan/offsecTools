"""Plugin base classes for waX scanner."""

import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List

logger = logging.getLogger(__name__)


class BasePlugin(ABC):
    """Base class for all waX plugins."""

    def __init__(self, name: str, version: str = "1.0.0") -> None:
        """Initialize plugin.

        Args:
            name: Plugin name.
            version: Plugin version.
        """
        self.name = name
        self.version = version
        self.enabled = True
        logger.info(f"Plugin loaded: {name} v{version}")

    @abstractmethod
    def execute(self, context: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Execute plugin logic.

        Args:
            context: Execution context with scanner state.

        Returns:
            Optional result dictionary.
        """
        pass

    def on_init(self) -> None:
        """Called when plugin is initialized."""
        pass

    def on_scan_start(self, target_url: str) -> None:
        """Called when scan starts.

        Args:
            target_url: Target URL being scanned.
        """
        pass

    def on_scan_complete(self, results: Dict[str, Any]) -> None:
        """Called when scan completes.

        Args:
            results: Scan results.
        """
        pass

    def get_info(self) -> Dict[str, str]:
        """Get plugin information.

        Returns:
            Dictionary with plugin details.
        """
        return {
            "name": self.name,
            "version": self.version,
            "enabled": str(self.enabled),
        }

    def __repr__(self) -> str:
        """String representation."""
        return f"{self.__class__.__name__}(name={self.name}, version={self.version})"


class DiscoveryPlugin(BasePlugin):
    """Base class for discovery plugins (find new targets)."""

    @abstractmethod
    def discover(self, base_url: str) -> List[str]:
        """Discover new targets.

        Args:
            base_url: Base URL to start discovery.

        Returns:
            List of discovered URLs.
        """
        pass


class AnalyzerPlugin(BasePlugin):
    """Base class for analyzer plugins (analyze responses)."""

    @abstractmethod
    def analyze(self, response: str, test_case: Any) -> Optional[Dict[str, Any]]:
        """Analyze response.

        Args:
            response: HTTP response body.
            test_case: Test case that generated this response.

        Returns:
            Analysis results or None.
        """
        pass


class ReporterPlugin(BasePlugin):
    """Base class for reporter plugins (custom report formats)."""

    @abstractmethod
    def generate_report(self, findings: List[Any], output_path: str) -> str:
        """Generate custom report.

        Args:
            findings: List of findings.
            output_path: Output file path.

        Returns:
            Path to generated report.
        """
        pass
