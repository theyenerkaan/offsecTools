"""Context classification for reflections."""

from enum import Enum

from atlas.core.models import ReflectionContext


class RiskLevel(str, Enum):
    """Risk level based on reflection context."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ContextClassifier:
    """
    Classifies reflection contexts and assigns risk levels.
    
    Does NOT provide exploit payloads, only risk assessment.
    """

    CONTEXT_RISK_MAP = {
        ReflectionContext.HTML_TEXT: RiskLevel.MEDIUM,
        ReflectionContext.HTML_ATTRIBUTE: RiskLevel.HIGH,
        ReflectionContext.SCRIPT_TEXT: RiskLevel.CRITICAL,
        ReflectionContext.JSON_STRING: RiskLevel.LOW,
        ReflectionContext.URL: RiskLevel.MEDIUM,
        ReflectionContext.HEADER: RiskLevel.MEDIUM,
        ReflectionContext.UNKNOWN: RiskLevel.LOW,
    }

    @staticmethod
    def classify_risk(context: ReflectionContext) -> RiskLevel:
        """
        Classify risk level based on reflection context.
        
        Args:
            context: Where the reflection occurred
            
        Returns:
            Risk level
        """
        return ContextClassifier.CONTEXT_RISK_MAP.get(context, RiskLevel.LOW)

    @staticmethod
    def get_description(context: ReflectionContext) -> str:
        """
        Get human-readable description of context.
        
        Args:
            context: Reflection context
            
        Returns:
            Description string
        """
        descriptions = {
            ReflectionContext.HTML_TEXT: (
                "Reflection in HTML text node. "
                "Could potentially be exploited if not properly encoded."
            ),
            ReflectionContext.HTML_ATTRIBUTE: (
                "Reflection in HTML attribute. "
                "High risk if attribute allows JavaScript execution (e.g., onclick, href)."
            ),
            ReflectionContext.SCRIPT_TEXT: (
                "Reflection inside <script> tag or JavaScript context. "
                "Critical risk - direct code injection possible."
            ),
            ReflectionContext.JSON_STRING: (
                "Reflection in JSON response. "
                "Lower risk unless JSON is interpreted as HTML elsewhere."
            ),
            ReflectionContext.URL: (
                "Reflection in URL parameter or path. "
                "Could enable open redirect or other URL-based attacks."
            ),
            ReflectionContext.HEADER: (
                "Reflection in HTTP header. "
                "Could enable header injection attacks."
            ),
            ReflectionContext.UNKNOWN: (
                "Reflection detected but context unclear. "
                "Further manual analysis recommended."
            ),
        }
        return descriptions.get(context, "Unknown context")

    @staticmethod
    def get_remediation(context: ReflectionContext) -> str:
        """
        Get remediation advice for reflection context.
        
        Args:
            context: Reflection context
            
        Returns:
            Remediation guidance
        """
        remediations = {
            ReflectionContext.HTML_TEXT: (
                "Encode user input using HTML entity encoding before rendering. "
                "Use context-aware output encoding libraries."
            ),
            ReflectionContext.HTML_ATTRIBUTE: (
                "Encode user input for HTML attribute context. "
                "Avoid reflecting user input in event handler attributes. "
                "Use Content Security Policy (CSP) to prevent inline JavaScript."
            ),
            ReflectionContext.SCRIPT_TEXT: (
                "Never reflect user input directly in JavaScript context. "
                "Use JSON encoding and place data in data attributes. "
                "Implement strict Content Security Policy."
            ),
            ReflectionContext.JSON_STRING: (
                "Ensure JSON responses have correct Content-Type header. "
                "Use X-Content-Type-Options: nosniff. "
                "Validate that JSON is not interpreted as HTML."
            ),
            ReflectionContext.URL: (
                "Validate and sanitize URL parameters. "
                "Use allowlist for redirects. "
                "Encode user input in URL context."
            ),
            ReflectionContext.HEADER: (
                "Validate and sanitize header values. "
                "Avoid reflecting user input in security-sensitive headers. "
                "Strip newlines to prevent header injection."
            ),
            ReflectionContext.UNKNOWN: (
                "Perform manual analysis to determine exact context. "
                "Apply appropriate context-specific encoding."
            ),
        }
        return remediations.get(context, "Apply context-appropriate output encoding.")
