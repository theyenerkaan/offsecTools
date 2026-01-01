"""Security headers analysis."""

from typing import Any

from atlas.core.models import Evidence, Finding, SeverityLevel, ConfidenceLevel


class SecurityHeadersAnalyzer:
    """Analyzes HTTP security headers."""

    # Critical security headers to check
    SECURITY_HEADERS = {
        "Content-Security-Policy": {
            "description": "Prevents XSS and data injection attacks",
            "severity": SeverityLevel.HIGH,
        },
        "X-Content-Type-Options": {
            "description": "Prevents MIME-sniffing attacks",
            "severity": SeverityLevel.MEDIUM,
        },
        "X-Frame-Options": {
            "description": "Prevents clickjacking attacks",
            "severity": SeverityLevel.MEDIUM,
        },
        "Strict-Transport-Security": {
            "description": "Enforces HTTPS connections",
            "severity": SeverityLevel.HIGH,
        },
        "Referrer-Policy": {
            "description": "Controls referrer information leakage",
            "severity": SeverityLevel.LOW,
        },
        "Permissions-Policy": {
            "description": "Controls browser feature access",
            "severity": SeverityLevel.LOW,
        },
    }

    @staticmethod
    def analyze(url: str, headers: dict[str, str]) -> list[Finding]:
        """
        Analyze response headers for security issues.
        
        Args:
            url: URL of the response
            headers: HTTP response headers (case-insensitive)
            
        Returns:
            List of Finding objects for missing/misconfigured headers
        """
        findings = []
        
        # Normalize headers to lowercase for case-insensitive comparison
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        
        for header_name, config in SecurityHeadersAnalyzer.SECURITY_HEADERS.items():
            header_lower = header_name.lower()
            
            if header_lower not in normalized_headers:
                # Header is missing
                finding = Finding(
                    title=f"Missing Security Header: {header_name}",
                    description=(
                        f"The response does not include the {header_name} header. "
                        f"{config['description']}."
                    ),
                    severity=config["severity"],
                    confidence=ConfidenceLevel.CONFIRMED,
                    endpoint=url,
                    evidence=[
                        Evidence(
                            type="missing_header",
                            snippet=f"Header '{header_name}' not found in response",
                            location=url,
                        )
                    ],
                    remediation=SecurityHeadersAnalyzer._get_remediation(header_name),
                    references=SecurityHeadersAnalyzer._get_references(header_name),
                )
                findings.append(finding)
            else:
                # Header exists, check for weak configurations
                header_value = normalized_headers[header_lower]
                weak_config = SecurityHeadersAnalyzer._check_weak_config(
                    header_name, header_value
                )
                if weak_config:
                    finding = Finding(
                        title=f"Weak Security Header: {header_name}",
                        description=weak_config["description"],
                        severity=SeverityLevel.MEDIUM,
                        confidence=ConfidenceLevel.HIGH,
                        endpoint=url,
                        evidence=[
                            Evidence(
                                type="weak_header",
                                snippet=f"{header_name}: {header_value}",
                                location=url,
                            )
                        ],
                        remediation=weak_config["remediation"],
                        references=SecurityHeadersAnalyzer._get_references(header_name),
                    )
                    findings.append(finding)
        
        return findings

    @staticmethod
    def _check_weak_config(header_name: str, value: str) -> dict[str, str] | None:
        """Check for weak/insecure header configurations."""
        value_lower = value.lower()
        
        if header_name == "Content-Security-Policy":
            if "unsafe-inline" in value_lower or "unsafe-eval" in value_lower:
                return {
                    "description": (
                        "Content-Security-Policy contains 'unsafe-inline' or 'unsafe-eval', "
                        "which weakens XSS protection."
                    ),
                    "remediation": (
                        "Remove 'unsafe-inline' and 'unsafe-eval' directives. "
                        "Use nonces or hashes for inline scripts."
                    ),
                }
        
        elif header_name == "X-Frame-Options":
            if value_lower in ["allow", "allowall"]:
                return {
                    "description": "X-Frame-Options allows framing, which may enable clickjacking.",
                    "remediation": "Set X-Frame-Options to DENY or SAMEORIGIN.",
                }
        
        elif header_name == "Strict-Transport-Security":
            # Check if max-age is too short
            if "max-age" in value_lower:
                import re
                match = re.search(r"max-age=(\d+)", value_lower)
                if match:
                    max_age = int(match.group(1))
                    if max_age < 31536000:  # Less than 1 year
                        return {
                            "description": (
                                f"Strict-Transport-Security max-age is {max_age} seconds, "
                                "which is less than the recommended 1 year (31536000)."
                            ),
                            "remediation": "Set max-age to at least 31536000 (1 year).",
                        }
        
        return None

    @staticmethod
    def _get_remediation(header_name: str) -> str:
        """Get remediation advice for missing header."""
        remediations = {
            "Content-Security-Policy": (
                "Implement a strict Content-Security-Policy. "
                "Example: default-src 'self'; script-src 'self'; object-src 'none';"
            ),
            "X-Content-Type-Options": (
                "Add 'X-Content-Type-Options: nosniff' header to all responses."
            ),
            "X-Frame-Options": (
                "Add 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' header."
            ),
            "Strict-Transport-Security": (
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                "for HTTPS sites."
            ),
            "Referrer-Policy": (
                "Add 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin'."
            ),
            "Permissions-Policy": (
                "Add 'Permissions-Policy' to restrict browser features. "
                "Example: geolocation=(), camera=(), microphone=()"
            ),
        }
        return remediations.get(header_name, f"Add {header_name} header.")

    @staticmethod
    def _get_references(header_name: str) -> list[str]:
        """Get reference URLs for header."""
        base_mdn = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
        return [
            f"{base_mdn}{header_name}",
            "https://owasp.org/www-project-secure-headers/",
        ]
