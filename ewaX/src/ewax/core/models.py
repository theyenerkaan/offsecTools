"""Data models for scanning operations."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class HTTPMethod(str, Enum):
    """HTTP methods."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ContextType(str, Enum):
    """Context where input is reflected."""

    HTML_TEXT = "html_text"  # Between HTML tags
    HTML_ATTRIBUTE = "html_attribute"  # Inside an attribute value
    HTML_ATTRIBUTE_UNQUOTED = "html_attribute_unquoted"  # Unquoted attribute
    SCRIPT_BLOCK = "script_block"  # Inside <script> tag
    SCRIPT_STRING = "script_string"  # Inside JS string literal
    STYLE_BLOCK = "style_block"  # Inside <style> tag
    JSON_STRING = "json_string"  # Inside JSON string
    URL_PARAM = "url_param"  # In URL parameter
    URL_PATH = "url_path"  # In URL path
    COMMENT = "comment"  # Inside HTML/JS comment
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    """Confidence level of finding."""

    HIGH = "high"  # Clear reflection in dangerous context
    MEDIUM = "medium"  # Reflection with some sanitization
    LOW = "low"  # Reflection in safe context or heavy filtering
    INFO = "info"  # Informational only


class SanitizationType(str, Enum):
    """Types of sanitization detected."""

    NONE = "none"
    HTML_ENCODE = "html_encode"  # &lt; &gt; etc
    JS_ESCAPE = "js_escape"  # Backslash escaping
    URL_ENCODE = "url_encode"  # Percent encoding
    FILTERED = "filtered"  # Characters removed
    UNKNOWN = "unknown"


class Target(BaseModel):
    """Target information."""

    url: str
    method: HTTPMethod = HTTPMethod.GET
    headers: dict[str, str] = Field(default_factory=dict)
    description: str | None = None


class Evidence(BaseModel):
    """Evidence of a potential vulnerability."""

    context_type: ContextType
    reflection_snippet: str  # Redacted snippet showing reflection
    line_number: int | None = None
    column_number: int | None = None
    surrounding_code: str | None = None  # Context around reflection
    sanitization: SanitizationType = SanitizationType.UNKNOWN
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A potential XSS finding."""

    id: str  # Unique identifier
    url: str
    method: HTTPMethod
    parameter_name: str
    parameter_type: str  # query, form, json, header
    marker_used: str  # The benign marker token
    confidence: Confidence
    evidence: list[Evidence] = Field(default_factory=list)
    risk_score: float = Field(ge=0.0, le=10.0, default=0.0)
    title: str
    description: str
    remediation: str
    created_at: datetime = Field(default_factory=datetime.now)
    dom_verified: bool = False  # If DOM check was performed

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return self.model_dump(mode="python")


class RequestSpec(BaseModel):
    """Specification for an HTTP request."""

    url: str
    method: HTTPMethod = HTTPMethod.GET
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, str] = Field(default_factory=dict)  # Query params
    data: dict[str, Any] | str | None = None  # Form/JSON body
    json: dict[str, Any] | None = None  # JSON body
    timeout: int = 30


class ScanResult(BaseModel):
    """Results from a scan."""

    target: Target
    findings: list[Finding] = Field(default_factory=list)
    total_requests: int = 0
    total_reflections: int = 0
    scan_duration: float = 0.0  # seconds
    started_at: datetime = Field(default_factory=datetime.now)
    completed_at: datetime | None = None
    errors: list[str] = Field(default_factory=list)
    config_used: dict[str, Any] = Field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        """Add a finding to results."""
        self.findings.append(finding)

    def get_high_confidence_findings(self) -> list[Finding]:
        """Get only high confidence findings."""
        return [f for f in self.findings if f.confidence == Confidence.HIGH]

    def get_findings_by_confidence(self, confidence: Confidence) -> list[Finding]:
        """Get findings by confidence level."""
        return [f for f in self.findings if f.confidence == confidence]

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return self.model_dump(mode="python")


class DiscoveredInput(BaseModel):
    """A discovered input point (param, form field, etc)."""

    name: str
    input_type: str  # query, form, json, header
    url: str
    method: HTTPMethod = HTTPMethod.GET
    form_action: str | None = None
    default_value: str | None = None
    attributes: dict[str, str] = Field(default_factory=dict)


class FormInfo(BaseModel):
    """Information about an HTML form."""

    action: str  # Form action URL
    method: HTTPMethod = HTTPMethod.GET
    encoding: str = "application/x-www-form-urlencoded"
    inputs: list[DiscoveredInput] = Field(default_factory=list)
    source_url: str  # URL where form was found
