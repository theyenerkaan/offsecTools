"""Configuration management with strict safety constraints."""

import ipaddress
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings


class AuthConfig(BaseSettings):
    """Authentication configuration."""

    type: str = "none"  # none, basic, bearer, cookie
    username: str | None = None
    password: str | None = None
    token: str | None = None
    cookies: dict[str, str] = Field(default_factory=dict)

    @field_validator("type")
    @classmethod
    def validate_auth_type(cls, v: str) -> str:
        """Validate authentication type."""
        allowed = ["none", "basic", "bearer", "cookie"]
        if v not in allowed:
            raise ValueError(f"Auth type must be one of {allowed}")
        return v


class ScopeConfig(BaseSettings):
    """Scope configuration with allowlist enforcement."""

    allowlist: list[str] = Field(default_factory=list)
    block_private: bool = True  # Block RFC1918 and localhost
    block_cloud_metadata: bool = True  # Block 169.254.169.254 etc
    allowed_schemes: list[str] = Field(default_factory=lambda: ["http", "https"])
    path_restrictions: list[str] | None = None  # Restrict to specific paths

    @field_validator("allowlist")
    @classmethod
    def validate_allowlist(cls, v: list[str]) -> list[str]:
        """Ensure allowlist is not empty."""
        if not v:
            raise ValueError("Allowlist cannot be empty - scope must be explicitly defined")
        return v


class RateLimitConfig(BaseSettings):
    """Rate limiting configuration."""

    requests_per_second: float = 5.0
    concurrent_requests: int = 3
    request_timeout: int = 30
    retry_count: int = 2
    backoff_factor: float = 1.5


class DiscoveryConfig(BaseSettings):
    """Discovery phase configuration."""

    crawl_depth: int = 2
    max_urls: int = 100
    extract_forms: bool = True
    extract_links: bool = True
    guess_params: bool = False  # Conservative: off by default
    follow_redirects: bool = True
    max_redirects: int = 5


class InjectionConfig(BaseSettings):
    """Injection configuration - SAFE MARKERS ONLY."""

    test_query_params: bool = True
    test_form_fields: bool = True
    test_json_fields: bool = True
    test_headers: bool = False  # Headers off by default (more invasive)
    tested_headers: list[str] = Field(
        default_factory=lambda: ["User-Agent", "Referer"]
    )  # Only if test_headers=True
    marker_prefix: str = "ewax"  # Prefix for markers
    # NO payload lists, NO bypass techniques


class VerificationConfig(BaseSettings):
    """Verification configuration."""

    enable_dom_check: bool = False  # Optional, requires Playwright
    dom_timeout: int = 10  # seconds
    # NO JAVASCRIPT EXECUTION - only DOM reading


class ReportingConfig(BaseSettings):
    """Reporting configuration."""

    output_dir: Path = Field(default_factory=lambda: Path("./reports"))
    formats: list[str] = Field(default_factory=lambda: ["json", "markdown"])
    include_evidence: bool = True
    redact_sensitive: bool = True
    max_evidence_length: int = 200  # Truncate long snippets


class ConsentConfig(BaseSettings):
    """Consent and safety confirmation."""

    required: bool = True
    message: str = (
        "You are about to scan {target}. "
        "Ensure you have explicit written authorization. Continue? (yes/no): "
    )
    require_typed_confirmation: bool = True  # Must type "yes" explicitly


class Config(BaseSettings):
    """Main configuration class."""

    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    rate: RateLimitConfig = Field(default_factory=RateLimitConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    injection: InjectionConfig = Field(default_factory=InjectionConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    consent: ConsentConfig = Field(default_factory=ConsentConfig)

    # Global settings
    user_agent: str = "ewaX/1.0 (Authorized Security Scanner)"
    custom_headers: dict[str, str] = Field(default_factory=dict)
    log_level: str = "INFO"
    log_file: Path | None = None

    @classmethod
    def from_yaml(cls, path: Path) -> "Config":
        """Load configuration from YAML file."""
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data)

    def to_yaml(self, path: Path) -> None:
        """Save configuration to YAML file."""
        data = self.model_dump(mode="python")
        # Convert Path objects to strings
        data["reporting"]["output_dir"] = str(data["reporting"]["output_dir"])
        if data.get("log_file"):
            data["log_file"] = str(data["log_file"])

        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)

    def validate_target(self, url: str) -> None:
        """
        Validate that a target URL is within configured scope.
        Raises ValueError if out of scope.
        """
        from ewax.core.scope import is_in_scope

        if not is_in_scope(url, self.scope):
            raise ValueError(
                f"Target {url} is not in configured scope. "
                "Add to allowlist in config before scanning."
            )


def generate_example_config() -> Config:
    """Generate an example configuration with safe defaults."""
    config = Config(
        scope=ScopeConfig(
            allowlist=["http://localhost:3000", "https://testapp.example.com"],
            block_private=True,
            block_cloud_metadata=True,
        ),
        auth=AuthConfig(type="none"),
        rate=RateLimitConfig(requests_per_second=5.0, concurrent_requests=3),
        discovery=DiscoveryConfig(crawl_depth=2, max_urls=100),
        injection=InjectionConfig(test_headers=False),
        verification=VerificationConfig(enable_dom_check=False),
        consent=ConsentConfig(required=True),
    )
    return config
