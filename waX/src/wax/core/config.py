"""Configuration management for waX scanner."""

import os
import yaml
from typing import Dict, Any, List, Optional
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


class Config:
    """Configuration manager for waX scanner."""

    DEFAULT_CONFIG = {
        "authorization": {
            "allowed_targets": ["localhost", "127.0.0.1", "::1"],
            "allow_private_ips": True,  # RFC1918
            "allowlist_file": None,
        },
        "crawler": {
            "max_depth": 3,
            "max_urls": 100,
            "timeout": 10,
            "respect_robots_txt": True,
            "follow_redirects": True,
            "user_agent": "waX-Scanner/0.1.0 (Authorized Security Testing)",
        },
        "injector": {
            "test_query_params": True,
            "test_form_fields": True,
            "test_headers": ["Referer", "User-Agent"],
            "marker_prefix": "MARKER_",
            "max_payload_length": 200,
        },
        "concurrency": {
            "max_concurrent_requests": 5,
            "request_delay": 0.5,  # seconds
            "rate_limit_per_minute": 60,
        },
        "analyzer": {
            "detect_context": True,
            "detect_escaping": True,
            "min_confidence": 0.5,
        },
        "verifier": {
            "enabled": False,
            "browser": "chromium",
            "headless": True,
            "timeout": 30,
        },
        "reporting": {
            "output_dir": "./reports",
            "formats": ["json", "markdown"],
            "include_evidence": True,
            "max_evidence_length": 500,
        },
        "logging": {
            "level": "INFO",
            "file": None,
        },
    }

    def __init__(self, config_path: Optional[str] = None) -> None:
        """Initialize configuration.

        Args:
            config_path: Path to YAML config file. If None, uses defaults.
        """
        self.config: Dict[str, Any] = self.DEFAULT_CONFIG.copy()

        if config_path:
            self.load_from_file(config_path)

        self._setup_logging()

    def load_from_file(self, path: str) -> None:
        """Load configuration from YAML file.

        Args:
            path: Path to config file.

        Raises:
            FileNotFoundError: If config file doesn't exist.
            yaml.YAMLError: If config file is invalid.
        """
        config_file = Path(path)
        if not config_file.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        with open(config_file, "r") as f:
            user_config = yaml.safe_load(f)

        if user_config:
            self._merge_config(user_config)

        logger.info(f"Loaded configuration from {path}")

    def _merge_config(self, user_config: Dict[str, Any]) -> None:
        """Recursively merge user config with defaults."""
        def merge(base: Dict, override: Dict) -> Dict:
            result = base.copy()
            for key, value in override.items():
                if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                    result[key] = merge(result[key], value)
                else:
                    result[key] = value
            return result

        self.config = merge(self.config, user_config)

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value using dot notation.

        Args:
            key: Configuration key (e.g., 'crawler.max_depth').
            default: Default value if key not found.

        Returns:
            Configuration value or default.
        """
        keys = key.split(".")
        value = self.config

        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default

        return value

    def set(self, key: str, value: Any) -> None:
        """Set configuration value using dot notation.

        Args:
            key: Configuration key (e.g., 'crawler.max_depth').
            value: Value to set.
        """
        keys = key.split(".")
        config = self.config

        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]

        config[keys[-1]] = value

    def save_to_file(self, path: str) -> None:
        """Save current configuration to YAML file.

        Args:
            path: Output file path.
        """
        output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w") as f:
            yaml.dump(self.config, f, default_flow_style=False, sort_keys=False)

        logger.info(f"Saved configuration to {path}")

    def _setup_logging(self) -> None:
        """Configure logging based on config."""
        level = self.get("logging.level", "INFO")
        log_file = self.get("logging.file")

        logging.basicConfig(
            level=getattr(logging, level.upper()),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            handlers=[logging.StreamHandler()]
            + ([logging.FileHandler(log_file)] if log_file else []),
        )

    def validate(self) -> List[str]:
        """Validate configuration and return list of errors.

        Returns:
            List of validation error messages.
        """
        errors = []

        # Validate concurrency settings
        max_concurrent = self.get("concurrency.max_concurrent_requests", 0)
        if max_concurrent < 1 or max_concurrent > 50:
            errors.append("concurrency.max_concurrent_requests must be between 1 and 50")

        request_delay = self.get("concurrency.request_delay", 0)
        if request_delay < 0:
            errors.append("concurrency.request_delay must be non-negative")

        # Validate crawler settings
        max_depth = self.get("crawler.max_depth", 0)
        if max_depth < 1:
            errors.append("crawler.max_depth must be at least 1")

        timeout = self.get("crawler.timeout", 0)
        if timeout < 1:
            errors.append("crawler.timeout must be at least 1 second")

        # Validate authorization
        allowed_targets = self.get("authorization.allowed_targets", [])
        if not isinstance(allowed_targets, list):
            errors.append("authorization.allowed_targets must be a list")

        return errors

    def __repr__(self) -> str:
        """String representation of config."""
        return f"Config(keys={list(self.config.keys())})"
