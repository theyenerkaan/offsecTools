"""Full security scan command implementation."""

from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from atlas.core.config import ATLASConfig
from atlas.core.scope import ScopeGuard, ScopeViolationError
from atlas.core.http_client import ATLASHttpClient
from atlas.core.models import ScanResult, Finding
from atlas.discovery.crawler import Crawler
from atlas.discovery.forms import FormExtractor
from atlas.discovery.js_endpoints import JSEndpointExtractor
from atlas.mutation.marker import MarkerGenerator
from atlas.mutation.cases import TestCaseGenerator
from atlas.analysis.reflection import ReflectionDetector
from atlas.analysis.context import ContextClassifier
from atlas.analysis.headers import SecurityHeadersAnalyzer
from atlas.analysis.cors import CORSAnalyzer
from atlas.analysis.exposure import ExposureDetector
from atlas.reporting.json_report import JSONReporter
from atlas.reporting.markdown import MarkdownReporter
from atlas.reporting.sarif import SARIFReporter
from atlas.plugins.registry import get_registry
from atlas.plugins.builtins.tech_fingerprint import TechFingerprintPlugin

console = Console()


def scan_command(
    url: str,
    config_path: Path,
    output_dir: Path,
    formats: list[str],
) -> None:
    """
    Run a complete security scan.
    
    Args:
        url: Target URL
        config_path: Configuration file path
        output_dir: Output directory for reports
        formats: List of report formats
    """
    console.print(f"\n[bold cyan]═══ ATLAS Security Scan ═══[/bold cyan]\n")
    console.print(f"[bold]Target:[/bold] {url}")
    
    # Load configuration
    try:
        config = ATLASConfig.from_file(config_path)
    except Exception as e:
        console.print(f"[red]Error loading config:[/red] {e}")
        return
    
    # Initialize scope guard
    scope_guard = ScopeGuard(config.scope)
    
    # Verify scope
    try:
        scope_guard.check_url(url)
        console.print("[green]✓[/green] Target is in authorized scope")
    except ScopeViolationError as e:
        console.print(f"[red]✗ Scope violation:[/red] {e}")
        return
    
    # Initialize scan result
    scan_result = ScanResult(
        target=url,
        started_at=datetime.utcnow(),
        config_used=config.model_dump(mode="json"),
    )
    
    # Initialize HTTP client
    http_client = ATLASHttpClient(
        scope_guard=scope_guard,
        rate_config=config.rate_limit,
        user_agent=config.crawler.user_agent,
    )
    
    # Register plugins
    plugin_registry = get_registry()
    plugin_registry.register(TechFingerprintPlugin())
    
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            
            # Phase 1: Discovery
            progress.add_task("[cyan]Phase 1: Discovery", total=None)
            endpoints = run_discovery_phase(url, config, http_client, plugin_registry)
            console.print(f"[green]✓[/green] Discovered {len(endpoints)} endpoints\n")
            scan_result.endpoints_discovered = len(endpoints)
            
            # Phase 2: Mutation & Analysis
            progress.add_task("[cyan]Phase 2: Analysis", total=None)
            findings = run_analysis_phase(endpoints, config, http_client, plugin_registry)
            console.print(f"[green]✓[/green] Generated {len(findings)} findings\n")
            scan_result.findings = findings
            
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
    except Exception as e:
        console.print(f"\n[red]Error during scan:[/red] {e}")
        import traceback
        traceback.print_exc()
    finally:
        http_client.close()
    
    # Complete scan
    scan_result.completed_at = datetime.utcnow()
    
    # Execute post-scan hooks
    scan_result = plugin_registry.execute_hook("post_scan", scan_result)
    
    # Generate reports
    console.print("\n[bold]Generating reports...[/bold]")
    generate_reports(scan_result, output_dir, formats)
    
    # Print summary
    print_summary(scan_result)


def run_discovery_phase(url, config, http_client, plugin_registry):
    """Run discovery phase."""
    console.print("[bold]Phase 1: Attack Surface Discovery[/bold]")
    
    # Crawl
    crawler = Crawler(
        http_client=http_client,
        max_depth=config.crawler.max_depth,
        max_pages=config.crawler.max_pages,
    )
    endpoints = crawler.crawl(url)
    console.print(f"  • Crawled {len(crawler.visited)} pages")
    
    # Extract forms
    for endpoint in endpoints:
        try:
            response = http_client.get(endpoint.url)
            if "text/html" in response.headers.get("content-type", ""):
                forms = FormExtractor.extract_forms(response.text, endpoint.url)
                endpoint.forms = forms
                
                # Extract JS endpoints
                js_endpoints = JSEndpointExtractor.extract_from_html(response.text, endpoint.url)
                # Add to crawler if in scope
                # (simplified - would normally dedupe and check scope)
        except Exception:
            pass
    
    # Plugin hook
    endpoints = plugin_registry.execute_hook("post_discovery", endpoints)
    
    return endpoints


def run_analysis_phase(endpoints, config, http_client, plugin_registry):
    """Run analysis phase."""
    console.print("[bold]Phase 2: Security Analysis[/bold]")
    
    findings = []
    
    marker_gen = MarkerGenerator(config.mutation.marker_prefix)
    test_gen = TestCaseGenerator(marker_gen)
    
    analyzed_count = 0
    max_to_analyze = min(50, len(endpoints))  # Limit for demo
    
    for endpoint in endpoints[:max_to_analyze]:
        analyzed_count += 1
        
        try:
            # Security headers check
            if config.analysis.check_headers:
                response = http_client.get(endpoint.url)
                header_findings = SecurityHeadersAnalyzer.analyze(
                    endpoint.url,
                    dict(response.headers)
                )
                findings.extend(header_findings)
                
                # CORS check
                if config.analysis.check_cors:
                    cors_findings = CORSAnalyzer.analyze(
                        endpoint.url,
                        dict(response.headers)
                    )
                    findings.extend(cors_findings)
                
                # Exposure check
                if config.analysis.check_exposure:
                    exposure_findings = ExposureDetector.detect(
                        endpoint.url,
                        response.text,
                        dict(response.headers)
                    )
                    findings.extend(exposure_findings)
            
            # Reflection testing (simplified)
            if config.analysis.check_reflection and endpoint.parameters:
                test_cases = test_gen.generate_for_endpoint(endpoint, max_per_param=1)
                for test_case in test_cases[:2]:  # Limit test cases
                    try:
                        if test_case.method.value == "GET":
                            resp = http_client.get(test_case.endpoint)
                        else:
                            resp = http_client.post(
                                test_case.endpoint,
                                data=test_case.data
                            )
                        
                        # Check for reflection
                        reflections = ReflectionDetector.find_reflections(
                            resp.text,
                            test_case.marker,
                            resp.headers.get("content-type", "")
                        )
                        
                        if reflections:
                            from atlas.core.models import ConfidenceLevel, SeverityLevel
                            context, snippet = reflections[0]
                            risk = ContextClassifier.classify_risk(context)
                            
                            finding = Finding(
                                title=f"Reflection Detected: {test_case.parameter}",
                                description=ContextClassifier.get_description(context),
                                severity=SeverityLevel(risk.value),
                                confidence=ConfidenceLevel.HIGH,
                                endpoint=endpoint.url,
                                parameter=test_case.parameter,
                                evidence=ReflectionDetector.create_evidence(
                                    reflections,
                                    endpoint.url,
                                    test_case.parameter
                                ),
                                remediation=ContextClassifier.get_remediation(context),
                            )
                            findings.append(finding)
                    except Exception:
                        pass
            
            # Plugin custom analyzers
            plugin_findings = plugin_registry.run_custom_analyzers(endpoint, http_client)
            findings.extend(plugin_findings)
            
        except Exception as e:
            pass
    
    console.print(f"  • Analyzed {analyzed_count} endpoints")
    
    # Plugin hook
    findings = plugin_registry.execute_hook("post_analysis", findings)
    
    return findings


def generate_reports(scan_result, output_dir, formats):
    """Generate reports in specified formats."""
    output_dir.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    for fmt in formats:
        if fmt == "json":
            path = output_dir / f"atlas-report-{timestamp}.json"
            JSONReporter.generate(scan_result, path)
            console.print(f"  • JSON report: {path}")
        elif fmt == "markdown":
            path = output_dir / f"atlas-report-{timestamp}.md"
            MarkdownReporter.generate(scan_result, path)
            console.print(f"  • Markdown report: {path}")
        elif fmt == "sarif":
            path = output_dir / f"atlas-report-{timestamp}.sarif"
            SARIFReporter.generate(scan_result, path)
            console.print(f"  • SARIF report: {path}")


def print_summary(scan_result):
    """Print scan summary."""
    console.print("\n[bold cyan]═══ Scan Summary ═══[/bold cyan]\n")
    
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Target", scan_result.target)
    table.add_row("Endpoints Discovered", str(scan_result.endpoints_discovered))
    table.add_row("Total Findings", str(len(scan_result.findings)))
    
    # Count by severity
    from collections import Counter
    severity_counts = Counter(f.severity.value for f in scan_result.findings)
    
    for severity in ["critical", "high", "medium", "low", "info"]:
        count = severity_counts.get(severity, 0)
        table.add_row(f"{severity.title()} Severity", str(count))
    
    if scan_result.completed_at:
        duration = (scan_result.completed_at - scan_result.started_at).total_seconds()
        table.add_row("Duration", f"{duration:.2f}s")
    
    console.print(table)
    console.print()
