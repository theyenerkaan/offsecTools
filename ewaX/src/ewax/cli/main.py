"""Main CLI interface for ewaX."""

import asyncio
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.logging import RichHandler
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm

from ewax import __version__
from ewax.analysis.context import ContextClassifier
from ewax.analysis.reflection import ResponseAnalyzer
from ewax.analysis.sanitization import SanitizationDetector
from ewax.analysis.scoring import FindingScorer
from ewax.core.config import Config, generate_example_config
from ewax.core.http_client import HTTPClient
from ewax.core.models import (
    Confidence,
    ContextType,
    Evidence,
    Finding,
    HTTPMethod,
    ScanResult,
    Target,
)
from ewax.core.scope import validate_target
from ewax.discovery.crawler import Crawler
from ewax.discovery.forms import FormExtractor
from ewax.injection.mutators import TestCaseGenerator
from ewax.reporting.json_reporter import JSONReporter
from ewax.reporting.markdown_reporter import MarkdownReporter
from ewax.reporting.sarif_reporter import SARIFReporter

console = Console()


def setup_logging(log_level: str, log_file: Path | None = None) -> None:
    """Setup logging configuration."""
    handlers: list[logging.Handler] = [
        RichHandler(console=console, rich_tracebacks=True, show_time=False)
    ]

    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        )
        handlers.append(file_handler)

    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format="%(message)s",
        handlers=handlers,
    )


def show_consent_banner(config: Config, target_url: str) -> bool:
    """
    Show consent banner and get user confirmation.

    Returns True if user consents, False otherwise.
    """
    if not config.consent.required:
        return True

    console.print("\n[bold red]⚠️  AUTHORIZATION REQUIRED ⚠️[/bold red]\n")

    message = config.consent.message.format(target=target_url)
    console.print(f"[yellow]{message}[/yellow]\n")

    if config.consent.require_typed_confirmation:
        response = Confirm.ask("Do you have explicit authorization to scan this target?")
        return response
    else:
        return Confirm.ask("Continue?")


@click.group()
@click.version_option(version=__version__)
def cli() -> None:
    """ewaX - Responsible XSS Discovery Framework

    A safety-first tool for discovering potential XSS vulnerabilities
    with explicit authorization only.
    """
    pass


@cli.command()
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Configuration file path",
)
@click.option("--url", "-u", required=True, help="Target URL to scan")
@click.option("--output", "-o", type=click.Path(path_type=Path), help="Output file path")
@click.option("--verify-dom", is_flag=True, help="Enable DOM verification (requires Playwright)")
@click.option("--forms-only", is_flag=True, help="Only scan forms, skip crawling")
def scan(
    config: Path, url: str, output: Path | None, verify_dom: bool, forms_only: bool
) -> None:
    """Perform XSS discovery scan on target URL."""
    asyncio.run(async_scan(config, url, output, verify_dom, forms_only))


async def async_scan(
    config_path: Path,
    target_url: str,
    output_path: Path | None,
    verify_dom: bool,
    forms_only: bool,
) -> None:
    """Async scan implementation."""
    # Load configuration
    try:
        config = Config.from_yaml(config_path)
    except Exception as e:
        console.print(f"[red]Error loading config: {e}[/red]")
        sys.exit(1)

    # Setup logging
    setup_logging(config.log_level, config.log_file)
    logger = logging.getLogger(__name__)

    # Show consent banner
    if not show_consent_banner(config, target_url):
        console.print("[yellow]Scan cancelled by user.[/yellow]")
        sys.exit(0)

    # Validate target is in scope
    try:
        validate_target(target_url, config.scope)
    except ValueError as e:
        console.print(f"[red]Scope validation failed: {e}[/red]")
        sys.exit(1)

    console.print(f"\n[bold green]Starting scan of {target_url}[/bold green]\n")

    # Initialize components
    scan_result = ScanResult(
        target=Target(url=target_url, method=HTTPMethod.GET),
        started_at=datetime.now(),
        config_used=config.model_dump(mode="python"),
    )

    start_time = datetime.now()

    try:
        async with HTTPClient(config) as http_client:
            # Phase 1: Discovery
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                task = progress.add_task("Discovering inputs...", total=None)

                discovered_inputs = []

                if not forms_only:
                    # Crawl site
                    crawler = Crawler(config, http_client)
                    discovered_urls = await crawler.crawl(target_url)

                    # Extract inputs from discovered pages
                    for discovered_url in discovered_urls:
                        try:
                            response = await http_client.get(discovered_url)
                            forms = FormExtractor.extract_forms(response.text, discovered_url)

                            for form in forms:
                                discovered_inputs.extend(form.inputs)

                            # Extract query params
                            query_inputs = FormExtractor.extract_query_params(discovered_url)
                            discovered_inputs.extend(query_inputs)

                        except Exception as e:
                            logger.warning(f"Error processing {discovered_url}: {e}")
                else:
                    # Just scan the target URL
                    try:
                        response = await http_client.get(target_url)
                        forms = FormExtractor.extract_forms(response.text, target_url)

                        for form in forms:
                            discovered_inputs.extend(form.inputs)

                        query_inputs = FormExtractor.extract_query_params(target_url)
                        discovered_inputs.extend(query_inputs)

                    except Exception as e:
                        console.print(f"[red]Error fetching target: {e}[/red]")
                        sys.exit(1)

                progress.update(task, description=f"Found {len(discovered_inputs)} inputs")

            console.print(f"[green]✓[/green] Discovered {len(discovered_inputs)} input points\n")

            if not discovered_inputs:
                console.print("[yellow]No inputs discovered. Nothing to test.[/yellow]")
                return

            # Phase 2: Generate test cases
            test_gen = TestCaseGenerator(marker_prefix=config.injection.marker_prefix)
            all_tests = test_gen.generate_all_tests(discovered_inputs)

            total_tests = sum(len(cases) for cases in all_tests.values())
            console.print(f"[green]✓[/green] Generated {total_tests} test cases\n")

            # Phase 3: Execute tests and analyze
            analyzer = ResponseAnalyzer()
            context_classifier = ContextClassifier()
            san_detector = SanitizationDetector()
            scorer = FindingScorer()

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                task = progress.add_task("Testing inputs...", total=total_tests)

                test_count = 0
                reflection_count = 0

                for input_key, test_cases in all_tests.items():
                    for test_case in test_cases:
                        try:
                            # Execute test
                            response = await http_client.execute_request_spec(test_case)
                            test_count += 1

                            # Get marker from request
                            marker = None
                            if test_case.params:
                                marker = list(test_case.params.values())[0]
                            elif test_case.json:
                                marker = list(test_case.json.values())[0]
                            elif test_case.data:
                                if isinstance(test_case.data, dict):
                                    marker = list(test_case.data.values())[0]

                            if not marker:
                                continue

                            # Analyze response
                            analysis = analyzer.analyze_response(
                                marker, response.text, response.headers.get("content-type")
                            )

                            if analysis["reflected"]:
                                reflection_count += 1

                                # Classify contexts
                                contexts = context_classifier.classify(
                                    marker, response.text, response.headers.get("content-type")
                                )

                                # Build evidence
                                evidence_list = []
                                for reflection_loc in analysis["reflections"]:
                                    for context in contexts:
                                        # Detect sanitization
                                        san_type = san_detector.detect(marker, marker)

                                        evidence = Evidence(
                                            context_type=context,
                                            reflection_snippet=reflection_loc.snippet,
                                            line_number=reflection_loc.line_number,
                                            column_number=reflection_loc.column_number,
                                            sanitization=san_type,
                                        )
                                        evidence_list.append(evidence)

                                # Score finding
                                risk_score, confidence = scorer.aggregate_scores(evidence_list)

                                # Create finding
                                if scorer.should_report(confidence, min_confidence=Confidence.LOW):
                                    # Extract parameter name
                                    param_name = ""
                                    param_type = "query"
                                    if test_case.params:
                                        param_name = list(test_case.params.keys())[0]
                                        param_type = "query"
                                    elif test_case.json:
                                        param_name = list(test_case.json.keys())[0]
                                        param_type = "json"
                                    elif test_case.data:
                                        if isinstance(test_case.data, dict):
                                            param_name = list(test_case.data.keys())[0]
                                            param_type = "form"

                                    finding = Finding(
                                        id=f"EWAX-{len(scan_result.findings) + 1:04d}",
                                        url=test_case.url,
                                        method=test_case.method,
                                        parameter_name=param_name,
                                        parameter_type=param_type,
                                        marker_used=marker,
                                        confidence=confidence,
                                        evidence=evidence_list,
                                        risk_score=risk_score,
                                        title=f"Potential XSS in {param_name} parameter",
                                        description=f"Input parameter '{param_name}' is reflected in the response in a {contexts[0].value} context.",
                                        remediation="Apply context-appropriate output encoding. Implement Content Security Policy (CSP). Use auto-escaping template engines.",
                                    )

                                    scan_result.add_finding(finding)

                        except Exception as e:
                            logger.error(f"Error testing {test_case.url}: {e}")
                            scan_result.errors.append(str(e))

                        progress.update(task, advance=1)

            console.print(
                f"\n[green]✓[/green] Completed {test_count} requests, "
                f"found {reflection_count} reflections\n"
            )

            # Update scan result
            scan_result.total_requests = test_count
            scan_result.total_reflections = reflection_count
            scan_result.completed_at = datetime.now()
            scan_result.scan_duration = (datetime.now() - start_time).total_seconds()

            # Display summary
            display_summary(scan_result)

            # Save results
            if output_path:
                json_reporter = JSONReporter()
                json_reporter.save(scan_result, output_path)
                console.print(f"\n[green]✓[/green] Results saved to {output_path}")

    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
        sys.exit(130)
    except Exception as e:
        console.print(f"\n[red]Error during scan: {e}[/red]")
        logger.exception("Scan error")
        sys.exit(1)


def display_summary(scan_result: ScanResult) -> None:
    """Display scan summary."""
    high = len([f for f in scan_result.findings if f.confidence == Confidence.HIGH])
    medium = len([f for f in scan_result.findings if f.confidence == Confidence.MEDIUM])
    low = len([f for f in scan_result.findings if f.confidence == Confidence.LOW])
    info = len([f for f in scan_result.findings if f.confidence == Confidence.INFO])

    console.print("[bold]Scan Summary[/bold]")
    console.print(f"  Total Findings: {len(scan_result.findings)}")
    console.print(f"  🔴 High:   {high}")
    console.print(f"  🟡 Medium: {medium}")
    console.print(f"  🔵 Low:    {low}")
    console.print(f"  ⚪ Info:   {info}")


@cli.command()
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Configuration file path",
)
@click.option("--url", "-u", required=True, help="Base URL to crawl")
@click.option("--depth", "-d", type=int, help="Crawl depth (overrides config)")
@click.option("--output", "-o", type=click.Path(path_type=Path), help="Output file path")
def crawl(config: Path, url: str, depth: int | None, output: Path | None) -> None:
    """Crawl website and discover URLs."""
    asyncio.run(async_crawl(config, url, depth, output))


async def async_crawl(
    config_path: Path, target_url: str, depth: int | None, output_path: Path | None
) -> None:
    """Async crawl implementation."""
    try:
        config = Config.from_yaml(config_path)
    except Exception as e:
        console.print(f"[red]Error loading config: {e}[/red]")
        sys.exit(1)

    if depth:
        config.discovery.crawl_depth = depth

    setup_logging(config.log_level)

    # Validate scope
    try:
        validate_target(target_url, config.scope)
    except ValueError as e:
        console.print(f"[red]Scope validation failed: {e}[/red]")
        sys.exit(1)

    console.print(f"\n[bold green]Crawling {target_url}[/bold green]\n")

    async with HTTPClient(config) as http_client:
        crawler = Crawler(config, http_client)
        discovered_urls = await crawler.crawl(target_url)

    console.print(f"\n[green]✓[/green] Discovered {len(discovered_urls)} URLs")

    if output_path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w") as f:
            for url in sorted(discovered_urls):
                f.write(url + "\n")

        console.print(f"[green]✓[/green] URLs saved to {output_path}")
    else:
        for url in sorted(discovered_urls):
            console.print(f"  {url}")


@cli.command()
@click.option(
    "--input",
    "-i",
    "input_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Input JSON results file",
)
@click.option(
    "--format",
    "-f",
    type=click.Choice(["json", "markdown", "sarif"], case_sensitive=False),
    default="markdown",
    help="Output format",
)
@click.option("--output", "-o", type=click.Path(path_type=Path), required=True, help="Output file path")
def report(input_path: Path, format: str, output: Path) -> None:
    """Generate report from scan results."""
    try:
        # Load results
        json_reporter = JSONReporter()
        scan_result = json_reporter.load(input_path)

        # Generate report
        if format == "json":
            json_reporter.save(scan_result, output)
        elif format == "markdown":
            md_reporter = MarkdownReporter()
            md_reporter.save(scan_result, output)
        elif format == "sarif":
            sarif_reporter = SARIFReporter()
            sarif_reporter.save(scan_result, output)

        console.print(f"[green]✓[/green] Report generated: {output}")

    except Exception as e:
        console.print(f"[red]Error generating report: {e}[/red]")
        sys.exit(1)


@cli.command("init-config")
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default="config.yml",
    help="Output configuration file path",
)
def init_config(output: Path) -> None:
    """Generate example configuration file."""
    try:
        config = generate_example_config()
        config.to_yaml(output)

        console.print(f"[green]✓[/green] Configuration template created: {output}")
        console.print("\n[yellow]⚠️  Important:[/yellow]")
        console.print("  1. Edit the 'allowlist' section with your authorized targets")
        console.print("  2. Review and adjust rate limiting settings")
        console.print("  3. Configure authentication if needed")
        console.print("  4. Never scan without explicit authorization!\n")

    except Exception as e:
        console.print(f"[red]Error creating config: {e}[/red]")
        sys.exit(1)


if __name__ == "__main__":
    cli()
