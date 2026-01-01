"""JSON report generation."""

import json
from datetime import datetime
from pathlib import Path

from atlas.core.models import ScanResult


class JSONReporter:
    """Generates JSON reports from scan results."""

    @staticmethod
    def generate(scan_result: ScanResult, output_path: Path) -> None:
        """
        Generate JSON report.
        
        Args:
            scan_result: Scan result object
            output_path: Path to write JSON file
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Convert to dict with proper serialization
        report_data = scan_result.model_dump(mode="json")
        
        with open(output_path, "w") as f:
            json.dump(report_data, f, indent=2, default=str)

    @staticmethod
    def generate_summary(scan_result: ScanResult) -> dict:
        """
        Generate summary statistics.
        
        Args:
            scan_result: Scan result object
            
        Returns:
            Summary dictionary
        """
        severity_counts = {}
        for finding in scan_result.findings:
            severity = finding.severity.value
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            "target": scan_result.target,
            "total_findings": len(scan_result.findings),
            "endpoints_discovered": scan_result.endpoints_discovered,
            "severity_breakdown": severity_counts,
            "scan_duration": (
                (scan_result.completed_at - scan_result.started_at).total_seconds()
                if scan_result.completed_at
                else 0
            ),
        }
