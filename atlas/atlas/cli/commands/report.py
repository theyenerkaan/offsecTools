"""Report generation command."""

import json
from pathlib import Path
from rich.console import Console

from atlas.core.models import ScanResult
from atlas.reporting.json_report import JSONReporter
from atlas.reporting.markdown import MarkdownReporter
from atlas.reporting.sarif import SARIFReporter

console = Console()


def report_command(
    input_file: Path,
    format: str,
    output_path: Path | None,
) -> None:
    """
    Generate a report from scan results.
    
    Args:
        input_file: Input JSON file with scan results
        format: Output format (markdown, json, sarif)
        output_path: Optional output path
    """
    console.print(f"\n[bold]Generating {format.upper()} report...[/bold]\n")
    
    # Load scan results
    try:
        with open(input_file) as f:
            data = json.load(f)
        scan_result = ScanResult(**data)
    except Exception as e:
        console.print(f"[red]Error loading scan results:[/red] {e}")
        return
    
    # Determine output path
    if not output_path:
        output_path = input_file.parent / f"report.{format}"
        if format == "markdown":
            output_path = input_file.parent / "report.md"
        elif format == "sarif":
            output_path = input_file.parent / "report.sarif"
    
    # Generate report
    try:
        if format == "markdown":
            MarkdownReporter.generate(scan_result, output_path)
        elif format == "json":
            JSONReporter.generate(scan_result, output_path)
        elif format == "sarif":
            SARIFReporter.generate(scan_result, output_path)
        
        console.print(f"[green]✓[/green] Report generated: {output_path}")
        
        # Print summary
        console.print(f"\n[bold]Summary:[/bold]")
        console.print(f"  • Target: {scan_result.target}")
        console.print(f"  • Findings: {len(scan_result.findings)}")
        console.print(f"  • Endpoints: {scan_result.endpoints_discovered}")
        
    except Exception as e:
        console.print(f"[red]Error generating report:[/red] {e}")
        import traceback
        traceback.print_exc()
