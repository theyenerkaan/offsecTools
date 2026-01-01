"""Technology fingerprinting plugin."""

import re
from typing import Any

from atlas.core.models import Endpoint, Finding, SeverityLevel, ConfidenceLevel, Evidence
from atlas.plugins.base import BasePlugin


class TechFingerprintPlugin(BasePlugin):
    """
    Plugin for identifying technologies and frameworks.
    
    Provides information about the technology stack for better
    understanding of the attack surface.
    """

    @property
    def name(self) -> str:
        """Plugin name."""
        return "tech_fingerprint"

    @property
    def description(self) -> str:
        """Plugin description."""
        return "Identifies technologies and frameworks used by the target"

    def analyze_custom(self, endpoint: Endpoint, http_client: Any) -> list[Finding]:
        """
        Fingerprint technologies used by endpoint.
        
        Args:
            endpoint: Endpoint to analyze
            http_client: HTTP client for making requests
            
        Returns:
            List of findings about detected technologies
        """
        findings = []
        
        try:
            response = http_client.get(endpoint.url)
            
            # Analyze headers
            tech_findings = self._analyze_headers(
                endpoint.url,
                dict(response.headers)
            )
            findings.extend(tech_findings)
            
            # Analyze response body
            body_findings = self._analyze_body(
                endpoint.url,
                response.text,
                response.headers.get("content-type", "")
            )
            findings.extend(body_findings)
            
        except Exception as e:
            # Silently skip on error
            pass
        
        return findings

    def _analyze_headers(self, url: str, headers: dict[str, str]) -> list[Finding]:
        """Detect technologies from headers."""
        findings = []
        
        # Technology signatures in headers
        tech_signatures = {
            "X-Powered-By": "Server technology",
            "X-AspNet-Version": "ASP.NET version",
            "X-AspNetMvc-Version": "ASP.NET MVC version",
            "Server": "Web server",
        }
        
        detected_tech = []
        
        for header, description in tech_signatures.items():
            if header in headers:
                detected_tech.append(f"{description}: {headers[header]}")
        
        if detected_tech:
            finding = Finding(
                title="Technology Stack Fingerprint",
                description="Detected technologies from HTTP headers",
                severity=SeverityLevel.INFO,
                confidence=ConfidenceLevel.CONFIRMED,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="technology_fingerprint",
                        snippet="; ".join(detected_tech),
                        location=url,
                    )
                ],
                remediation="This is informational. Consider hiding version information in production.",
                metadata={"technologies": detected_tech},
            )
            findings.append(finding)
        
        return findings

    def _analyze_body(self, url: str, body: str, content_type: str) -> list[Finding]:
        """Detect technologies from response body."""
        findings = []
        detected = []
        
        # Framework signatures
        signatures = {
            r"<meta[^>]*generator[^>]*WordPress": "WordPress CMS",
            r"<meta[^>]*generator[^>]*Drupal": "Drupal CMS",
            r"wp-content": "WordPress",
            r"ng-app": "AngularJS",
            r"react-root": "React",
            r"__NEXT_DATA__": "Next.js",
            r"_nuxt": "Nuxt.js",
            r"Laravel": "Laravel Framework",
            r"django": "Django Framework",
            r"X-CSRF-TOKEN": "CSRF Protection Enabled",
        }
        
        for pattern, tech_name in signatures.items():
            if re.search(pattern, body, re.IGNORECASE):
                detected.append(tech_name)
        
        # JavaScript libraries
        js_libs = {
            r"jquery[.-][\d.]+\.js": "jQuery",
            r"bootstrap[.-][\d.]+\.js": "Bootstrap",
            r"vue[.-][\d.]+\.js": "Vue.js",
            r"angular[.-][\d.]+\.js": "Angular",
        }
        
        for pattern, lib_name in js_libs.items():
            if re.search(pattern, body, re.IGNORECASE):
                detected.append(lib_name)
        
        if detected:
            # Remove duplicates
            detected = list(set(detected))
            
            finding = Finding(
                title="Frontend Technologies Detected",
                description="Identified frontend frameworks and libraries",
                severity=SeverityLevel.INFO,
                confidence=ConfidenceLevel.HIGH,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="technology_fingerprint",
                        snippet=", ".join(detected),
                        location=url,
                    )
                ],
                metadata={"technologies": detected},
            )
            findings.append(finding)
        
        return findings
