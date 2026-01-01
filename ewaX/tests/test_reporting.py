"""Tests for reporting modules."""

import json
from pathlib import Path

import pytest

from ewax.core.models import (
    Confidence,
    ContextType,
    Evidence,
    Finding,
    HTTPMethod,
    SanitizationType,
    ScanResult,
    Target,
)
from ewax.reporting.json_reporter import JSONReporter
from ewax.reporting.markdown_reporter import MarkdownReporter
from ewax.reporting.sarif_reporter import SARIFReporter


@pytest.fixture
def sample_finding() -> Finding:
    """Create a sample finding for testing."""
    evidence = Evidence(
        context_type=ContextType.HTML_TEXT,
        reflection_snippet="...test ewax_marker test...",
        sanitization=SanitizationType.NONE,
    )
    
    return Finding(
        id="EWAX-0001",
        url="http://localhost:3000/test",
        method=HTTPMethod.GET,
        parameter_name="q",
        parameter_type="query",
        marker_used="ewax_marker_abc123",
        confidence=Confidence.HIGH,
        evidence=[evidence],
        risk_score=8.5,
        title="Potential XSS in q parameter",
        description="Input reflected in HTML context",
        remediation="Apply HTML encoding",
    )


@pytest.fixture
def sample_scan_result(sample_finding: Finding) -> ScanResult:
    """Create a sample scan result."""
    target = Target(url="http://localhost:3000", method=HTTPMethod.GET)
    
    result = ScanResult(
        target=target,
        total_requests=10,
        total_reflections=2,
        scan_duration=5.5,
    )
    
    result.add_finding(sample_finding)
    
    return result


class TestJSONReporter:
    """Test JSON report generation."""

    def test_generate_json_report(self, sample_scan_result: ScanResult) -> None:
        """Test JSON report generation."""
        reporter = JSONReporter(pretty=True)
        
        report = reporter.generate(sample_scan_result)
        
        assert report
        
        # Validate JSON structure
        data = json.loads(report)
        assert "target" in data
        assert "findings" in data
        assert "summary" in data
        assert len(data["findings"]) == 1

    def test_save_and_load_json_report(
        self, sample_scan_result: ScanResult, tmp_path: Path
    ) -> None:
        """Test saving and loading JSON report."""
        reporter = JSONReporter()
        output_file = tmp_path / "report.json"
        
        reporter.save(sample_scan_result, output_file)
        
        assert output_file.exists()
        
        # Load and verify
        loaded = reporter.load(output_file)
        assert len(loaded.findings) == len(sample_scan_result.findings)


class TestMarkdownReporter:
    """Test Markdown report generation."""

    def test_generate_markdown_report(self, sample_scan_result: ScanResult) -> None:
        """Test Markdown report generation."""
        reporter = MarkdownReporter()
        
        report = reporter.generate(sample_scan_result)
        
        assert report
        assert "# ewaX Security Scan Report" in report
        assert "Executive Summary" in report
        assert "Detailed Findings" in report
        assert sample_scan_result.findings[0].title in report

    def test_save_markdown_report(
        self, sample_scan_result: ScanResult, tmp_path: Path
    ) -> None:
        """Test saving Markdown report."""
        reporter = MarkdownReporter()
        output_file = tmp_path / "report.md"
        
        reporter.save(sample_scan_result, output_file)
        
        assert output_file.exists()
        
        content = output_file.read_text()
        assert "# ewaX Security Scan Report" in content


class TestSARIFReporter:
    """Test SARIF report generation."""

    def test_generate_sarif_report(self, sample_scan_result: ScanResult) -> None:
        """Test SARIF report generation."""
        reporter = SARIFReporter()
        
        report = reporter.generate(sample_scan_result)
        
        assert report
        assert report["version"] == "2.1.0"
        assert "runs" in report
        assert len(report["runs"]) == 1
        
        run = report["runs"][0]
        assert "tool" in run
        assert "results" in run
        assert len(run["results"]) == 1

    def test_save_sarif_report(
        self, sample_scan_result: ScanResult, tmp_path: Path
    ) -> None:
        """Test saving SARIF report."""
        reporter = SARIFReporter()
        output_file = tmp_path / "report.sarif"
        
        reporter.save(sample_scan_result, output_file)
        
        assert output_file.exists()
        
        # Validate JSON structure
        with open(output_file) as f:
            data = json.load(f)
        
        assert data["version"] == "2.1.0"

    def test_sarif_confidence_mapping(self, sample_scan_result: ScanResult) -> None:
        """Test confidence to SARIF level mapping."""
        reporter = SARIFReporter()
        
        assert reporter._confidence_to_level(Confidence.HIGH) == "error"
        assert reporter._confidence_to_level(Confidence.MEDIUM) == "warning"
        assert reporter._confidence_to_level(Confidence.LOW) == "note"
