"""Core data models for ATLAS."""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, HttpUrl


class SeverityLevel(str, Enum):
    """Severity levels for findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ConfidenceLevel(str, Enum):
    """Confidence levels for findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class ReflectionContext(str, Enum):
    """Context where reflection was found."""

    HTML_TEXT = "html_text"
    HTML_ATTRIBUTE = "html_attribute"
    SCRIPT_TEXT = "script_text"
    JSON_STRING = "json_string"
    URL = "url"
    HEADER = "header"
    UNKNOWN = "unknown"


class HTTPMethod(str, Enum):
    """HTTP methods."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class FormInput(BaseModel):
    """Represents a form input field."""

    name: str
    type: str = "text"
    value: str = ""
    required: bool = False


class Form(BaseModel):
    """Represents an HTML form."""

    action: str
    method: HTTPMethod = HTTPMethod.GET
    inputs: list[FormInput] = Field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"


class Endpoint(BaseModel):
    """Represents a discovered endpoint."""

    url: str
    method: HTTPMethod = HTTPMethod.GET
    parameters: list[str] = Field(default_factory=list)
    forms: list[Form] = Field(default_factory=list)
    source: str = "crawler"  # crawler, js, openapi, etc.


class Evidence(BaseModel):
    """Evidence snippet for a finding."""

    type: str  # reflection, header_missing, cors_misconfiguration, etc.
    snippet: str  # Redacted snippet
    context: str = ""
    location: str = ""  # URL or header name


class Finding(BaseModel):
    """Security finding."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    description: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    endpoint: str
    parameter: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Complete scan result."""

    target: str
    started_at: datetime
    completed_at: datetime | None = None
    endpoints_discovered: int = 0
    findings: list[Finding] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    config_used: dict[str, Any] = Field(default_factory=dict)
