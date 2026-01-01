"""Configuration management for ATLAS."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class ScopeConfig(BaseModel):
    """Scope configuration."""

    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_networks: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]
    )
    block_private: bool = False  # If True, block private IPs even if in allowed_hosts


class RateLimitConfig(BaseModel):
    """Rate limiting configuration."""

    requests_per_second: float = 10.0
    max_concurrent: int = 10
    timeout_seconds: float = 30.0
    max_retries: int = 3


class CrawlerConfig(BaseModel):
    """Crawler configuration."""

    max_depth: int = 3
    max_pages: int = 500
    follow_redirects: bool = True
    respect_robots_txt: bool = True
    user_agent: str = "ATLAS/0.1.0 (Security Research Tool)"


class MutationConfig(BaseModel):
    """Mutation testing configuration."""

    marker_prefix: str = "ATLASMARKER"
    max_mutations_per_param: int = 5
    test_methods: list[str] = Field(default_factory=lambda: ["GET", "POST"])


class AnalysisConfig(BaseModel):
    """Analysis configuration."""

    check_reflection: bool = True
    check_headers: bool = True
    check_cors: bool = True
    check_exposure: bool = True
    check_cookies: bool = True
    min_confidence: str = "low"


class ReportingConfig(BaseModel):
    """Reporting configuration."""

    output_dir: Path = Field(default_factory=lambda: Path("./reports"))
    formats: list[str] = Field(default_factory=lambda: ["json", "markdown"])
    redact_secrets: bool = True
    max_evidence_length: int = 200


class ATLASConfig(BaseModel):
    """Main ATLAS configuration."""

    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    crawler: CrawlerConfig = Field(default_factory=CrawlerConfig)
    mutation: MutationConfig = Field(default_factory=MutationConfig)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    
    @field_validator("reporting", mode="before")
    @classmethod
    def convert_path(cls, v: Any) -> Any:
        """Convert string paths to Path objects."""
        if isinstance(v, dict) and "output_dir" in v:
            if isinstance(v["output_dir"], str):
                v["output_dir"] = Path(v["output_dir"])
        return v

    @classmethod
    def from_file(cls, path: Path) -> "ATLASConfig":
        """Load configuration from YAML file."""
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data)

    def to_file(self, path: Path) -> None:
        """Save configuration to YAML file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            # Convert Path objects to strings for YAML serialization
            data = self.model_dump(mode="json")
            if "reporting" in data and "output_dir" in data["reporting"]:
                data["reporting"]["output_dir"] = str(data["reporting"]["output_dir"])
            yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False)

    @staticmethod
    def create_default(path: Path) -> "ATLASConfig":
        """Create and save a default configuration file."""
        config = ATLASConfig()
        config.to_file(path)
        return config
