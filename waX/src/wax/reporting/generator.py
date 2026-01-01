"""Report generator for waX scanner."""

import json
import logging
from typing import List, Dict, Optional
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, asdict

from wax.injector.executor import TestResult
from wax.analyzer.detector import ReflectionType
from wax.analyzer.classifier import InjectionContext

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """Represents a security finding."""

    id: str
    url: str
    parameter: str
    method: str
    context_type: str
    injection_context: str
    severity: str
    confidence: float
    marker: str
    reflection_count: int
    is_escaped: bool
    evidence_snippet: str
    timestamp: str
    reproduction_steps: List[str]

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


class ReportGenerator:
    """
    Generates security reports in multiple formats (JSON, Markdown).
    """

    def __init__(
        self,
        output_dir: str = "./reports",
        include_evidence: bool = True,
        max_evidence_length: int = 500,
    ) -> None:
        """Initialize report generator.

        Args:
            output_dir: Directory for output files.
            include_evidence: Whether to include evidence snippets.
            max_evidence_length: Maximum length of evidence snippets.
        """
        self.output_dir = Path(output_dir)
        self.include_evidence = include_evidence
        self.max_evidence_length = max_evidence_length

        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)

        logger.info(f"Report generator initialized (output: {output_dir})")

    def generate_finding(
        self,
        test_result: TestResult,
        reflection_type: ReflectionType,
        injection_context: InjectionContext,
        severity: str,
        confidence: float,
        evidence_snippet: str = "",
    ) -> Finding:
        """Generate a finding from test result.

        Args:
            test_result: Test result.
            reflection_type: Type of reflection detected.
            injection_context: Context of injection.
            severity: Severity level.
            confidence: Confidence score.
            evidence_snippet: Evidence text.

        Returns:
            Finding object.
        """
        # Generate unique ID
        finding_id = f"WAX-{datetime.now().strftime('%Y%m%d%H%M%S')}-{hash(test_result.test_case.url) % 10000:04d}"

        # Truncate evidence if needed
        if len(evidence_snippet) > self.max_evidence_length:
            evidence_snippet = evidence_snippet[: self.max_evidence_length] + "..."

        # Generate reproduction steps
        repro_steps = self._generate_reproduction_steps(test_result)

        finding = Finding(
            id=finding_id,
            url=test_result.test_case.url,
            parameter=test_result.test_case.parameter,
            method=test_result.test_case.method,
            context_type=test_result.test_case.context,
            injection_context=injection_context.value,
            severity=severity,
            confidence=confidence,
            marker=test_result.test_case.marker,
            reflection_count=test_result.response_body.count(test_result.test_case.marker),
            is_escaped=(reflection_type == ReflectionType.ESCAPED),
            evidence_snippet=evidence_snippet if self.include_evidence else "",
            timestamp=datetime.now().isoformat(),
            reproduction_steps=repro_steps,
        )

        return finding

    def _generate_reproduction_steps(self, test_result: TestResult) -> List[str]:
        """Generate safe reproduction steps.

        Args:
            test_result: Test result.

        Returns:
            List of step descriptions.
        """
        tc = test_result.test_case
        steps = []

        if tc.method == "GET":
            steps.append(f"1. Navigate to: {tc.url}")
            steps.append(f"2. Observe parameter '{tc.parameter}' with marker value")
            steps.append("3. Check response for marker reflection")
        elif tc.method == "POST":
            steps.append(f"1. Navigate to: {tc.url}")
            steps.append(f"2. Submit form with parameter '{tc.parameter}' set to marker value")
            steps.append("3. Check response for marker reflection")
        elif tc.context == "header":
            steps.append(f"1. Send request to: {tc.url}")
            steps.append(f"2. Include header '{tc.parameter}: [marker]'")
            steps.append("3. Check response for marker reflection")

        return steps

    def generate_json_report(
        self, findings: List[Finding], scan_info: Dict, filename: str = "report.json"
    ) -> str:
        """Generate JSON report.

        Args:
            findings: List of findings.
            scan_info: Scan metadata.
            filename: Output filename.

        Returns:
            Path to generated report.
        """
        report = {
            "tool": "waX XSS Scanner",
            "version": "0.1.0",
            "scan_info": scan_info,
            "summary": {
                "total_findings": len(findings),
                "by_severity": self._count_by_severity(findings),
                "by_context": self._count_by_context(findings),
            },
            "findings": [f.to_dict() for f in findings],
        }

        output_path = self.output_dir / filename
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)

        logger.info(f"JSON report generated: {output_path}")
        return str(output_path)

    def generate_markdown_report(
        self, findings: List[Finding], scan_info: Dict, filename: str = "report.md"
    ) -> str:
        """Generate Markdown report.

        Args:
            findings: List of findings.
            scan_info: Scan metadata.
            filename: Output filename.

        Returns:
            Path to generated report.
        """
        lines = []

        # Header
        lines.append("# waX XSS Scanner Report")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Target:** {scan_info.get('target_url', 'N/A')}")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- **Total Findings:** {len(findings)}")
        lines.append(f"- **Pages Scanned:** {scan_info.get('pages_crawled', 0)}")
        lines.append(f"- **Tests Executed:** {scan_info.get('tests_executed', 0)}")
        lines.append("")

        # Severity breakdown
        severity_counts = self._count_by_severity(findings)
        lines.append("### Findings by Severity")
        lines.append("")
        for severity, count in sorted(severity_counts.items(), reverse=True):
            lines.append(f"- **{severity.upper()}:** {count}")
        lines.append("")

        # Detailed findings
        lines.append("## Detailed Findings")
        lines.append("")

        for i, finding in enumerate(findings, 1):
            lines.append(f"### {i}. {finding.id}")
            lines.append("")
            lines.append(f"**Severity:** {finding.severity.upper()} (Confidence: {finding.confidence:.2f})")
            lines.append("")
            lines.append(f"- **URL:** `{finding.url}`")
            lines.append(f"- **Parameter:** `{finding.parameter}`")
            lines.append(f"- **Method:** `{finding.method}`")
            lines.append(f"- **Context:** {finding.injection_context}")
            lines.append(f"- **Reflection Count:** {finding.reflection_count}")
            lines.append(f"- **Escaped:** {'Yes' if finding.is_escaped else 'No'}")
            lines.append("")

            if finding.evidence_snippet:
                lines.append("**Evidence:**")
                lines.append("```")
                lines.append(finding.evidence_snippet)
                lines.append("```")
                lines.append("")

            lines.append("**Reproduction Steps:**")
            for step in finding.reproduction_steps:
                lines.append(f"{step}")
            lines.append("")
            lines.append("---")
            lines.append("")

        # Disclaimer
        lines.append("## Disclaimer")
        lines.append("")
        lines.append("This report was generated by waX scanner for authorized security testing only.")
        lines.append("All findings represent potential security issues that should be verified manually.")
        lines.append("This tool uses benign markers and does not perform exploitation.")
        lines.append("")

        # Write to file
        output_path = self.output_dir / filename
        with open(output_path, "w") as f:
            f.write("\n".join(lines))

        logger.info(f"Markdown report generated: {output_path}")
        return str(output_path)

    def _count_by_severity(self, findings: List[Finding]) -> Dict[str, int]:
        """Count findings by severity.

        Args:
            findings: List of findings.

        Returns:
            Dictionary of severity counts.
        """
        counts = {}
        for finding in findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def _count_by_context(self, findings: List[Finding]) -> Dict[str, int]:
        """Count findings by injection context.

        Args:
            findings: List of findings.

        Returns:
            Dictionary of context counts.
        """
        counts = {}
        for finding in findings:
            counts[finding.injection_context] = counts.get(finding.injection_context, 0) + 1
        return counts

    def __repr__(self) -> str:
        """String representation."""
        return f"ReportGenerator(output_dir={self.output_dir})"
