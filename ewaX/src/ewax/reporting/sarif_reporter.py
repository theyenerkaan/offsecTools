"""SARIF report generation for GitHub Code Scanning."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from ewax.core.models import Confidence, Finding, ScanResult

logger = logging.getLogger(__name__)


class SARIFReporter:
    """
    Generate SARIF (Static Analysis Results Interchange Format) reports.

    SARIF format is used by GitHub Code Scanning and other tools.
    """

    def generate(self, scan_result: ScanResult) -> dict[str, Any]:
        """
        Generate SARIF report.

        Args:
            scan_result: Scan results

        Returns:
            SARIF dictionary
        """
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [self._generate_run(scan_result)],
        }

        return sarif

    def save(self, scan_result: ScanResult, output_path: Path | str) -> None:
        """
        Save SARIF report to file.

        Args:
            scan_result: Scan results
            output_path: Output file path
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        sarif = self.generate(scan_result)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)

        logger.info(f"SARIF report saved to {output_path}")

    def _generate_run(self, scan_result: ScanResult) -> dict[str, Any]:
        """Generate a SARIF run object."""
        return {
            "tool": self._generate_tool(),
            "invocations": [self._generate_invocation(scan_result)],
            "results": [self._convert_finding_to_result(f) for f in scan_result.findings],
        }

    def _generate_tool(self) -> dict[str, Any]:
        """Generate tool information."""
        return {
            "driver": {
                "name": "ewaX",
                "version": "1.0.0",
                "informationUri": "https://github.com/yourusername/ewax",
                "semanticVersion": "1.0.0",
                "rules": self._generate_rules(),
            }
        }

    def _generate_rules(self) -> list[dict[str, Any]]:
        """Generate SARIF rule definitions."""
        return [
            {
                "id": "EWAX001",
                "name": "PotentialXSSReflection",
                "shortDescription": {
                    "text": "Potential XSS via input reflection",
                },
                "fullDescription": {
                    "text": "User input is reflected in the response without proper sanitization, potentially allowing Cross-Site Scripting (XSS) attacks."
                },
                "help": {
                    "text": "Apply context-appropriate output encoding to all user-controlled data before including it in HTML, JavaScript, or other contexts. Use framework-provided encoding functions and implement Content Security Policy (CSP).",
                    "markdown": "## Remediation\n\n1. Apply context-appropriate output encoding\n2. Implement strict Content Security Policy\n3. Use auto-escaping template engines\n4. Validate and sanitize all user input",
                },
                "defaultConfiguration": {
                    "level": "warning",
                },
                "properties": {
                    "tags": ["security", "xss", "injection"],
                    "precision": "medium",
                },
            }
        ]

    def _generate_invocation(self, scan_result: ScanResult) -> dict[str, Any]:
        """Generate invocation information."""
        return {
            "executionSuccessful": len(scan_result.errors) == 0,
            "startTimeUtc": scan_result.started_at.isoformat(),
            "endTimeUtc": (scan_result.completed_at or datetime.now()).isoformat(),
        }

    def _convert_finding_to_result(self, finding: Finding) -> dict[str, Any]:
        """Convert a Finding to a SARIF result."""
        level = self._confidence_to_level(finding.confidence)

        result = {
            "ruleId": "EWAX001",
            "level": level,
            "message": {
                "text": finding.description,
            },
            "locations": [
                {
                    "logicalLocations": [
                        {
                            "name": finding.parameter_name,
                            "kind": "parameter",
                        }
                    ],
                    "properties": {
                        "url": finding.url,
                        "method": finding.method.value,
                        "parameterType": finding.parameter_type,
                    },
                }
            ],
            "properties": {
                "confidence": finding.confidence.value,
                "riskScore": finding.risk_score,
                "markerUsed": finding.marker_used,
                "domVerified": finding.dom_verified,
            },
        }

        # Add evidence as related locations
        if finding.evidence:
            result["relatedLocations"] = [
                {
                    "message": {
                        "text": f"Reflected in {ev.context_type.value} context",
                    },
                    "properties": {
                        "contextType": ev.context_type.value,
                        "sanitization": ev.sanitization.value,
                        "snippet": ev.reflection_snippet,
                    },
                }
                for ev in finding.evidence
            ]

        return result

    def _confidence_to_level(self, confidence: Confidence) -> str:
        """Convert Confidence to SARIF level."""
        mapping = {
            Confidence.HIGH: "error",
            Confidence.MEDIUM: "warning",
            Confidence.LOW: "note",
            Confidence.INFO: "note",
        }
        return mapping.get(confidence, "note")
