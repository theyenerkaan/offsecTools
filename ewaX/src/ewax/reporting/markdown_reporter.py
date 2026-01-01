"""Markdown report generation."""

import logging
from datetime import datetime
from pathlib import Path

from ewax.core.models import Confidence, Finding, ScanResult

logger = logging.getLogger(__name__)


class MarkdownReporter:
    """Generate human-readable Markdown reports."""

    def generate(self, scan_result: ScanResult) -> str:
        """
        Generate Markdown report.

        Args:
            scan_result: Scan results

        Returns:
            Markdown string
        """
        sections = []

        # Header
        sections.append(self._generate_header(scan_result))

        # Summary
        sections.append(self._generate_summary(scan_result))

        # Findings by confidence
        sections.append(self._generate_findings_section(scan_result))

        # Recommendations
        sections.append(self._generate_recommendations())

        # Disclaimer
        sections.append(self._generate_disclaimer())

        return "\n\n".join(sections)

    def save(self, scan_result: ScanResult, output_path: Path | str) -> None:
        """
        Save Markdown report to file.

        Args:
            scan_result: Scan results
            output_path: Output file path
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        markdown = self.generate(scan_result)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(markdown)

        logger.info(f"Markdown report saved to {output_path}")

    def _generate_header(self, scan_result: ScanResult) -> str:
        """Generate report header."""
        return f"""# ewaX Security Scan Report

**Target:** {scan_result.target.url}  
**Scan Date:** {scan_result.started_at.strftime("%Y-%m-%d %H:%M:%S")}  
**Duration:** {scan_result.scan_duration:.2f} seconds  
**Tool Version:** ewaX 1.0.0

---"""

    def _generate_summary(self, scan_result: ScanResult) -> str:
        """Generate executive summary."""
        high = len([f for f in scan_result.findings if f.confidence == Confidence.HIGH])
        medium = len([f for f in scan_result.findings if f.confidence == Confidence.MEDIUM])
        low = len([f for f in scan_result.findings if f.confidence == Confidence.LOW])
        info = len([f for f in scan_result.findings if f.confidence == Confidence.INFO])

        return f"""## Executive Summary

This scan discovered **{len(scan_result.findings)}** potential XSS reflection points in the target application.

### Findings by Confidence

| Confidence | Count | Description |
|-----------|-------|-------------|
| 🔴 High   | {high} | Clear reflection in dangerous context with minimal/no sanitization |
| 🟡 Medium | {medium} | Reflection with partial sanitization or moderate-risk context |
| 🔵 Low    | {low} | Reflection in safer context or with strong sanitization |
| ⚪ Info   | {info} | Informational findings requiring manual review |

### Scan Statistics

- **Total Requests:** {scan_result.total_requests}
- **Reflections Found:** {scan_result.total_reflections}
- **Errors:** {len(scan_result.errors)}"""

    def _generate_findings_section(self, scan_result: ScanResult) -> str:
        """Generate detailed findings section."""
        sections = ["## Detailed Findings\n"]

        # Group by confidence
        for confidence in [Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW, Confidence.INFO]:
            findings = [f for f in scan_result.findings if f.confidence == confidence]

            if not findings:
                continue

            icon = self._get_confidence_icon(confidence)
            sections.append(f"### {icon} {confidence.value.upper()} Confidence\n")

            for idx, finding in enumerate(findings, 1):
                sections.append(self._format_finding(finding, idx))

        if not scan_result.findings:
            sections.append("*No findings to report.*")

        return "\n".join(sections)

    def _format_finding(self, finding: Finding, index: int) -> str:
        """Format a single finding."""
        lines = [f"#### {index}. {finding.title}\n"]

        lines.append(f"**Risk Score:** {finding.risk_score}/10  ")
        lines.append(f"**Parameter:** `{finding.parameter_name}` ({finding.parameter_type})  ")
        lines.append(f"**Method:** {finding.method.value}  ")
        lines.append(f"**URL:** `{finding.url}`\n")

        lines.append(f"**Description:**\n{finding.description}\n")

        # Evidence
        if finding.evidence:
            lines.append("**Evidence:**\n")
            for ev_idx, evidence in enumerate(finding.evidence, 1):
                lines.append(f"{ev_idx}. **Context:** `{evidence.context_type.value}`")
                lines.append(f"   - **Sanitization:** {evidence.sanitization.value}")
                lines.append(f"   - **Snippet:** `{evidence.reflection_snippet}`")
                if evidence.notes:
                    lines.append(f"   - **Notes:** {', '.join(evidence.notes)}")
                lines.append("")

        # Reproduction
        lines.append("**Reproduction Steps:**\n")
        lines.append(f"1. Send a {finding.method.value} request to `{finding.url}`")
        lines.append(f"2. Include parameter `{finding.parameter_name}` with a test value")
        lines.append(f"3. Observe reflection in response")
        lines.append(f"4. Marker used: `{finding.marker_used}`\n")

        # Remediation
        lines.append(f"**Remediation:**\n{finding.remediation}\n")

        lines.append("---\n")

        return "\n".join(lines)

    def _get_confidence_icon(self, confidence: Confidence) -> str:
        """Get emoji icon for confidence level."""
        icons = {
            Confidence.HIGH: "🔴",
            Confidence.MEDIUM: "🟡",
            Confidence.LOW: "🔵",
            Confidence.INFO: "⚪",
        }
        return icons.get(confidence, "⚪")

    def _generate_recommendations(self) -> str:
        """Generate general recommendations."""
        return """## General Recommendations

### Input Validation
- Implement strict input validation on all user-supplied data
- Use allowlists rather than blocklists for input validation
- Validate data type, length, format, and range

### Output Encoding
- Apply context-appropriate output encoding:
  - HTML context: HTML entity encoding
  - JavaScript context: JavaScript escaping
  - URL context: URL encoding
  - CSS context: CSS escaping
- Use framework-provided encoding functions

### Content Security Policy (CSP)
- Implement a strict Content Security Policy
- Avoid `unsafe-inline` and `unsafe-eval` directives
- Use nonces or hashes for inline scripts

### Security Headers
```
Content-Security-Policy: default-src 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
```

### Framework Security Features
- Enable auto-escaping in template engines
- Use framework security features (e.g., React's JSX escaping)
- Keep frameworks and libraries updated"""

    def _generate_disclaimer(self) -> str:
        """Generate disclaimer section."""
        return """## Disclaimer

This report was generated by ewaX, an automated XSS discovery tool. Findings should be **manually verified** before being reported or remediated.

### Important Notes

- **False Positives:** Reflection alone does not confirm exploitability
- **False Negatives:** This tool may miss complex or client-side XSS
- **Context Matters:** Actual exploitability depends on numerous factors
- **Authorization Required:** This scan should only be performed on authorized targets

### Next Steps

1. **Manual Verification:** Attempt to confirm each finding manually
2. **Impact Assessment:** Evaluate the business impact of confirmed findings
3. **Prioritization:** Address high-confidence findings first
4. **Remediation:** Apply appropriate fixes based on context
5. **Re-testing:** Verify fixes with follow-up scans

---

*Report generated by ewaX v1.0.0 on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}*"""

    def _generate_disclaimer(self) -> str:
        """Generate disclaimer section."""
        return f"""## Disclaimer

This report was generated by ewaX, an automated XSS discovery tool. Findings should be **manually verified** before being reported or remediated.

### Important Notes

- **False Positives:** Reflection alone does not confirm exploitability
- **False Negatives:** This tool may miss complex or client-side XSS
- **Context Matters:** Actual exploitability depends on numerous factors
- **Authorization Required:** This scan should only be performed on authorized targets

### Next Steps

1. **Manual Verification:** Attempt to confirm each finding manually
2. **Impact Assessment:** Evaluate the business impact of confirmed findings
3. **Prioritization:** Address high-confidence findings first
4. **Remediation:** Apply appropriate fixes based on context
5. **Re-testing:** Verify fixes with follow-up scans

---

*Report generated by ewaX v1.0.0 on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}*"""
