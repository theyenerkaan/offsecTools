"""Target management for waX scanner."""

import logging
from typing import Set, List, Dict, Optional
from urllib.parse import urlparse, parse_qs
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class Target:
    """Represents a scan target (URL with parameters)."""

    url: str
    method: str = "GET"
    parameters: Dict[str, List[str]] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    data: Optional[Dict[str, str]] = None
    found_at: Optional[str] = None  # URL where this target was discovered
    depth: int = 0
    discovered_at: datetime = field(default_factory=datetime.now)

    def __hash__(self) -> int:
        """Make Target hashable for set operations."""
        # Create unique identifier based on URL, method, and parameters
        param_str = str(sorted(self.parameters.items()))
        data_str = str(sorted(self.data.items())) if self.data else ""
        return hash((self.url, self.method, param_str, data_str))

    def __eq__(self, other: object) -> bool:
        """Check equality based on URL, method, and parameters."""
        if not isinstance(other, Target):
            return False
        return (
            self.url == other.url
            and self.method == other.method
            and self.parameters == other.parameters
            and self.data == other.data
        )

    def get_base_url(self) -> str:
        """Get URL without query parameters.

        Returns:
            Base URL string.
        """
        parsed = urlparse(self.url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

    def to_dict(self) -> dict:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "url": self.url,
            "method": self.method,
            "parameters": self.parameters,
            "headers": self.headers,
            "data": self.data,
            "found_at": self.found_at,
            "depth": self.depth,
            "discovered_at": self.discovered_at.isoformat(),
        }


class TargetManager:
    """
    Manages discovered targets, handles deduplication and filtering.
    """

    def __init__(self, max_targets: int = 1000) -> None:
        """Initialize target manager.

        Args:
            max_targets: Maximum number of targets to track.
        """
        self.max_targets = max_targets
        self.targets: Set[Target] = set()
        self.visited_urls: Set[str] = set()
        self.pending_targets: List[Target] = []

        logger.info(f"Target manager initialized (max: {max_targets})")

    def add_target(self, target: Target) -> bool:
        """Add a target if not duplicate.

        Args:
            target: Target to add.

        Returns:
            True if target was added, False if duplicate or limit reached.
        """
        # Check limit
        if len(self.targets) >= self.max_targets:
            logger.warning(f"Target limit reached ({self.max_targets})")
            return False

        # Check if already exists
        if target in self.targets:
            logger.debug(f"Duplicate target: {target.url}")
            return False

        self.targets.add(target)
        self.pending_targets.append(target)
        logger.debug(f"Added target: {target.url} (total: {len(self.targets)})")
        return True

    def add_url(
        self,
        url: str,
        method: str = "GET",
        found_at: Optional[str] = None,
        depth: int = 0,
        data: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Add a URL as a target.

        Args:
            url: URL to add.
            method: HTTP method.
            found_at: URL where this was discovered.
            depth: Crawl depth.
            data: POST data if applicable.

        Returns:
            True if added successfully.
        """
        # Parse query parameters
        parsed = urlparse(url)
        parameters = parse_qs(parsed.query, keep_blank_values=True)

        target = Target(
            url=url,
            method=method,
            parameters=parameters,
            found_at=found_at,
            depth=depth,
            data=data,
        )

        return self.add_target(target)

    def mark_visited(self, url: str) -> None:
        """Mark a URL as visited.

        Args:
            url: URL to mark.
        """
        self.visited_urls.add(url)

    def is_visited(self, url: str) -> bool:
        """Check if URL has been visited.

        Args:
            url: URL to check.

        Returns:
            True if visited.
        """
        return url in self.visited_urls

    def get_next_target(self) -> Optional[Target]:
        """Get the next pending target for scanning.

        Returns:
            Next Target or None if no pending targets.
        """
        if self.pending_targets:
            return self.pending_targets.pop(0)
        return None

    def has_pending(self) -> bool:
        """Check if there are pending targets.

        Returns:
            True if pending targets exist.
        """
        return len(self.pending_targets) > 0

    def get_targets_by_depth(self, depth: int) -> List[Target]:
        """Get all targets at a specific depth.

        Args:
            depth: Crawl depth.

        Returns:
            List of targets at that depth.
        """
        return [t for t in self.targets if t.depth == depth]

    def get_targets_by_method(self, method: str) -> List[Target]:
        """Get all targets with specific HTTP method.

        Args:
            method: HTTP method (GET, POST, etc.).

        Returns:
            List of targets with that method.
        """
        return [t for t in self.targets if t.method.upper() == method.upper()]

    def get_form_targets(self) -> List[Target]:
        """Get all form-based targets (POST with data).

        Returns:
            List of form targets.
        """
        return [t for t in self.targets if t.data is not None]

    def get_statistics(self) -> dict:
        """Get target statistics.

        Returns:
            Dictionary with statistics.
        """
        methods = {}
        depths = {}

        for target in self.targets:
            methods[target.method] = methods.get(target.method, 0) + 1
            depths[target.depth] = depths.get(target.depth, 0) + 1

        return {
            "total_targets": len(self.targets),
            "pending_targets": len(self.pending_targets),
            "visited_urls": len(self.visited_urls),
            "by_method": methods,
            "by_depth": depths,
            "form_targets": len(self.get_form_targets()),
        }

    def export_targets(self) -> List[dict]:
        """Export all targets as dictionaries.

        Returns:
            List of target dictionaries.
        """
        return [target.to_dict() for target in self.targets]

    def clear(self) -> None:
        """Clear all targets and state."""
        self.targets.clear()
        self.visited_urls.clear()
        self.pending_targets.clear()
        logger.info("Target manager cleared")

    def __len__(self) -> int:
        """Get number of targets."""
        return len(self.targets)

    def __repr__(self) -> str:
        """String representation."""
        stats = self.get_statistics()
        return (
            f"TargetManager(total={stats['total_targets']}, "
            f"pending={stats['pending_targets']}, "
            f"visited={stats['visited_urls']})"
        )
