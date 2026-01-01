"""Sensitive information exposure detection."""

import re

from atlas.core.models import Evidence, Finding, SeverityLevel, ConfidenceLevel


class ExposureDetector:
    """Detects sensitive information exposure in responses."""

    # Patterns for detecting sensitive information
    PATTERNS = {
        "stack_trace": {
            "patterns": [
                r"at\s+[\w\.$]+\([^)]+\.java:\d+\)",  # Java stack trace
                r"File\s+\"[^\"]+\.py\",\s+line\s+\d+",  # Python traceback
                r"at\s+[\w\.$]+\s+\([^)]+\.cs:\d+\)",  # C# stack trace
                r"Error\s+in\s+.*?:\d+",  # Generic error with line number
            ],
            "description": "Stack trace or error message with file paths exposed",
            "severity": SeverityLevel.MEDIUM,
        },
        "debug_info": {
            "patterns": [
                r"DEBUG:\s*True",
                r"DEVELOPMENT\s*MODE",
                r"<debug>.*?</debug>",
                r"print_r\s*\(",
                r"var_dump\s*\(",
            ],
            "description": "Debug mode enabled or debug information exposed",
            "severity": SeverityLevel.LOW,
        },
        "server_info": {
            "patterns": [
                r"Server:\s*Apache/[\d.]+",
                r"Server:\s*nginx/[\d.]+",
                r"X-Powered-By:\s*PHP/[\d.]+",
                r"X-AspNet-Version:\s*[\d.]+",
            ],
            "description": "Detailed server version information exposed",
            "severity": SeverityLevel.LOW,
        },
        "database_error": {
            "patterns": [
                r"SQL\s+syntax.*?MySQL",
                r"PostgreSQL.*?ERROR",
                r"Microsoft\s+SQL\s+Server.*?error",
                r"ORA-\d{5}",  # Oracle error codes
                r"sqlite3\.OperationalError",
            ],
            "description": "Database error message exposed",
            "severity": SeverityLevel.MEDIUM,
        },
        "api_key": {
            "patterns": [
                r"api[_-]?key['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
                r"access[_-]?token['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
            ],
            "description": "Potential API key or token exposed",
            "severity": SeverityLevel.HIGH,
        },
        "internal_ip": {
            "patterns": [
                r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
                r"\b172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}\b",
                r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
            ],
            "description": "Internal/private IP address exposed",
            "severity": SeverityLevel.LOW,
        },
        "comments": {
            "patterns": [
                r"<!--.*?TODO.*?-->",
                r"<!--.*?FIXME.*?-->",
                r"<!--.*?XXX.*?-->",
                r"<!--.*?password.*?-->",
            ],
            "description": "Sensitive information in HTML comments",
            "severity": SeverityLevel.LOW,
        },
    }

    @staticmethod
    def detect(url: str, response_text: str, headers: dict[str, str] | None = None) -> list[Finding]:
        """
        Detect sensitive information exposure.
        
        Args:
            url: URL of the response
            response_text: Response body
            headers: Response headers (optional)
            
        Returns:
            List of Finding objects
        """
        findings = []
        
        # Check response body
        for exposure_type, config in ExposureDetector.PATTERNS.items():
            for pattern in config["patterns"]:
                matches = re.finditer(pattern, response_text, re.IGNORECASE | re.DOTALL)
                for match in matches:
                    snippet = ExposureDetector._extract_snippet(response_text, match)
                    
                    # Redact potential secrets
                    if exposure_type == "api_key":
                        snippet = ExposureDetector._redact_secret(snippet)
                    
                    finding = Finding(
                        title=f"Sensitive Information Exposure: {exposure_type.replace('_', ' ').title()}",
                        description=config["description"],
                        severity=config["severity"],
                        confidence=ConfidenceLevel.HIGH,
                        endpoint=url,
                        evidence=[
                            Evidence(
                                type=f"exposure_{exposure_type}",
                                snippet=snippet,
                                location=url,
                            )
                        ],
                        remediation=ExposureDetector._get_remediation(exposure_type),
                    )
                    findings.append(finding)
                    break  # Only report first occurrence per type
        
        # Check headers
        if headers:
            header_findings = ExposureDetector._check_headers(url, headers)
            findings.extend(header_findings)
        
        return findings

    @staticmethod
    def _extract_snippet(text: str, match: re.Match, context: int = 50) -> str:
        """Extract snippet around match with context."""
        start = max(0, match.start() - context)
        end = min(len(text), match.end() + context)
        snippet = text[start:end]
        
        # Truncate and add ellipsis
        if start > 0:
            snippet = "..." + snippet
        if end < len(text):
            snippet = snippet + "..."
        
        # Limit total length
        if len(snippet) > 200:
            snippet = snippet[:200] + "... [truncated]"
        
        return snippet

    @staticmethod
    def _redact_secret(text: str) -> str:
        """Redact potential secrets from text."""
        # Replace potential API keys with [REDACTED]
        redacted = re.sub(
            r"[a-zA-Z0-9_-]{20,}",
            "[REDACTED]",
            text
        )
        return redacted

    @staticmethod
    def _check_headers(url: str, headers: dict[str, str]) -> list[Finding]:
        """Check headers for information exposure."""
        findings = []
        
        # Check for verbose Server header
        server = headers.get("Server", "")
        if re.search(r"[\d.]+", server):  # Contains version numbers
            finding = Finding(
                title="Information Disclosure: Server Version in Header",
                description="Server header exposes version information",
                severity=SeverityLevel.LOW,
                confidence=ConfidenceLevel.CONFIRMED,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="header_disclosure",
                        snippet=f"Server: {server}",
                        location=url,
                    )
                ],
                remediation="Remove or generalize the Server header to not disclose version information.",
            )
            findings.append(finding)
        
        # Check for X-Powered-By
        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            finding = Finding(
                title="Information Disclosure: X-Powered-By Header",
                description="X-Powered-By header exposes technology stack",
                severity=SeverityLevel.LOW,
                confidence=ConfidenceLevel.CONFIRMED,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="header_disclosure",
                        snippet=f"X-Powered-By: {powered_by}",
                        location=url,
                    )
                ],
                remediation="Remove the X-Powered-By header.",
            )
            findings.append(finding)
        
        return findings

    @staticmethod
    def _get_remediation(exposure_type: str) -> str:
        """Get remediation advice for exposure type."""
        remediations = {
            "stack_trace": (
                "Disable detailed error messages in production. "
                "Implement custom error pages. "
                "Log errors server-side instead of displaying to users."
            ),
            "debug_info": (
                "Disable debug mode in production. "
                "Remove debug output from responses."
            ),
            "server_info": (
                "Remove or generalize server version headers. "
                "Configure web server to not disclose version information."
            ),
            "database_error": (
                "Implement proper error handling. "
                "Show generic error messages to users. "
                "Log detailed errors server-side only."
            ),
            "api_key": (
                "Remove hardcoded API keys from client-side code. "
                "Use environment variables and secure key management. "
                "Rotate exposed keys immediately."
            ),
            "internal_ip": (
                "Avoid exposing internal IP addresses. "
                "Use public IPs or domain names in responses."
            ),
            "comments": (
                "Remove sensitive comments from production code. "
                "Strip HTML comments during build process."
            ),
        }
        return remediations.get(exposure_type, "Remove or sanitize sensitive information.")
