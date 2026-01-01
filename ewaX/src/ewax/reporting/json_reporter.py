"""JSON report generation."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from ewax.core.models import ScanResult

logger = logging.getLogger(__name__)


class JSONReporter:
    """Generate JSON reports from scan results."""

    def __init__(self, pretty: bool = True):
        """
        Initialize JSON reporter.

        Args:
            pretty: Whether to format output with indentation
        """
        self.pretty = pretty

    def generate(self, scan_result: ScanResult) -> str:
        """
        Generate JSON report.

        Args:
            scan_result: Scan results

        Returns:
            JSON string
        """
        # Convert to dictionary
        data = self._prepare_data(scan_result)

        # Serialize
        if self.pretty:
            return json.dumps(data, indent=2, default=str, ensure_ascii=False)
        else:
            return json.dumps(data, default=str, ensure_ascii=False)

    def save(self, scan_result: ScanResult, output_path: Path | str) -> None:
        """
        Save JSON report to file.

        Args:
            scan_result: Scan results
            output_path: Output file path
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        json_str = self.generate(scan_result)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(json_str)

        logger.info(f"JSON report saved to {output_path}")

    def _prepare_data(self, scan_result: ScanResult) -> dict[str, Any]:
        """
        Prepare data dictionary from scan result.

        Args:
            scan_result: Scan results

        Returns:
            Dictionary ready for JSON serialization
        """
        data = scan_result.to_dict()

        # Add metadata
        data["report_generated_at"] = datetime.now().isoformat()
        data["report_format"] = "ewaX-JSON-v1.0"

        # Add summary statistics
        data["summary"] = {
            "total_findings": len(scan_result.findings),
            "high_confidence": len(
                [f for f in scan_result.findings if f.confidence.value == "high"]
            ),
            "medium_confidence": len(
                [f for f in scan_result.findings if f.confidence.value == "medium"]
            ),
            "low_confidence": len(
                [f for f in scan_result.findings if f.confidence.value == "low"]
            ),
            "info_only": len([f for f in scan_result.findings if f.confidence.value == "info"]),
            "total_requests": scan_result.total_requests,
            "scan_duration_seconds": round(scan_result.scan_duration, 2),
        }

        return data

    @staticmethod
    def load(input_path: Path | str) -> ScanResult:
        """
        Load scan results from JSON file.

        Args:
            input_path: Path to JSON file

        Returns:
            ScanResult object
        """
        with open(input_path, encoding="utf-8") as f:
            data = json.load(f)

        # Remove report-specific fields
        data.pop("report_generated_at", None)
        data.pop("report_format", None)
        data.pop("summary", None)

        return ScanResult(**data)
