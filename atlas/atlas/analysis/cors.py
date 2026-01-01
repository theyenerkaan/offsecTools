"""CORS misconfiguration detection."""

from atlas.core.models import Evidence, Finding, SeverityLevel, ConfidenceLevel


class CORSAnalyzer:
    """Analyzes CORS configuration for security issues."""

    @staticmethod
    def analyze(url: str, headers: dict[str, str], origin_tested: str | None = None) -> list[Finding]:
        """
        Analyze CORS headers for misconfigurations.
        
        Args:
            url: URL of the response
            headers: HTTP response headers
            origin_tested: Origin header sent in request (if any)
            
        Returns:
            List of Finding objects for CORS issues
        """
        findings = []
        
        # Normalize headers
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        
        acao = normalized_headers.get("access-control-allow-origin")
        acac = normalized_headers.get("access-control-allow-credentials")
        
        if not acao:
            # No CORS headers - not necessarily a finding
            return findings
        
        # Check for wildcard with credentials
        if acao == "*" and acac and acac.lower() == "true":
            finding = Finding(
                title="CORS Misconfiguration: Wildcard Origin with Credentials",
                description=(
                    "The application allows any origin (*) to make credentialed requests. "
                    "This is a dangerous configuration that can lead to data theft."
                ),
                severity=SeverityLevel.HIGH,
                confidence=ConfidenceLevel.CONFIRMED,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="cors_misconfiguration",
                        snippet=f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                        location=url,
                    )
                ],
                remediation=(
                    "Never use wildcard (*) origin with credentials. "
                    "Implement a strict allowlist of trusted origins."
                ),
                references=[
                    "https://owasp.org/www-community/attacks/cors-misconfiguration",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                ],
            )
            findings.append(finding)
        
        # Check if origin is reflected
        elif origin_tested and acao == origin_tested:
            finding = Finding(
                title="CORS: Origin Reflection Detected",
                description=(
                    "The application reflects the Origin header in Access-Control-Allow-Origin. "
                    "If not properly validated, this could allow any origin to access resources."
                ),
                severity=SeverityLevel.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="cors_reflection",
                        snippet=f"Origin: {origin_tested} -> Access-Control-Allow-Origin: {acao}",
                        location=url,
                    )
                ],
                remediation=(
                    "Implement strict origin validation against an allowlist. "
                    "Do not blindly reflect the Origin header."
                ),
                references=[
                    "https://owasp.org/www-community/attacks/cors-misconfiguration",
                ],
            )
            findings.append(finding)
        
        # Check for overly permissive wildcard without credentials
        elif acao == "*":
            finding = Finding(
                title="CORS: Wildcard Origin Allowed",
                description=(
                    "The application allows requests from any origin (*). "
                    "While credentials are not allowed, public resources may still be exposed."
                ),
                severity=SeverityLevel.INFO,
                confidence=ConfidenceLevel.CONFIRMED,
                endpoint=url,
                evidence=[
                    Evidence(
                        type="cors_wildcard",
                        snippet=f"Access-Control-Allow-Origin: {acao}",
                        location=url,
                    )
                ],
                remediation=(
                    "Consider restricting CORS to specific trusted origins if sensitive "
                    "information is exposed."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                ],
            )
            findings.append(finding)
        
        return findings

    @staticmethod
    def test_origin_reflection(http_client: Any, url: str, test_origin: str = "https://evil.com") -> list[Finding]:
        """
        Test if application reflects arbitrary origins.
        
        Args:
            http_client: HTTP client instance
            url: URL to test
            test_origin: Origin to test with
            
        Returns:
            List of findings
        """
        try:
            response = http_client.get(url, headers={"Origin": test_origin})
            return CORSAnalyzer.analyze(
                url,
                dict(response.headers),
                origin_tested=test_origin,
            )
        except Exception:
            return []
