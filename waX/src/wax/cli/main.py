"""Main CLI interface for waX scanner."""

import click
import logging
import sys
from pathlib import Path
from colorama import init, Fore, Style

from wax.core.config import Config
from wax.core.authorization import AuthorizationGate
from wax.core.rate_limiter import RateLimiter
from wax.targets.manager import TargetManager
from wax.targets.scope import ScopeManager
from wax.crawler.spider import Spider
from wax.injector.generator import TestCaseGenerator
from wax.injector.executor import TestExecutor
from wax.analyzer.detector import ReflectionDetector, ReflectionType
from wax.analyzer.classifier import ContextClassifier
from wax.reporting.generator import ReportGenerator

# Initialize colorama
init(autoreset=True)

logger = logging.getLogger(__name__)


def print_banner() -> None:
    """Print waX banner."""
    banner = f"""
{Fore.CYAN}╦ ╦╔═╗═╗ ╦
║║║╠═╣╔╩╦╝
╚╩╝╩ ╩╩ ╚═
{Style.RESET_ALL}
{Fore.GREEN}Web Application XSS Scanner{Style.RESET_ALL}
{Fore.YELLOW}Authorized Testing Only | Version 0.1.0{Style.RESET_ALL}
"""
    print(banner)


def print_warning() -> None:
    """Print authorization warning."""
    warning = f"""
{Fore.RED}{'=' * 70}
WARNING: AUTHORIZED USE ONLY
{'=' * 70}{Style.RESET_ALL}

This tool is designed EXCLUSIVELY for:
  • Systems you own
  • Systems you have explicit written permission to test
  • Local lab environments (localhost, private IPs, allowlist)

{Fore.RED}Unauthorized scanning is ILLEGAL and UNETHICAL.{Style.RESET_ALL}

The tool will REFUSE to scan:
  • Public websites without authorization
  • Production systems
  • Any target not in your allowlist

{Fore.YELLOW}Press Ctrl+C now if you do not have authorization.{Style.RESET_ALL}
"""
    print(warning)


@click.group()
@click.version_option(version="0.1.0")
def cli() -> None:
    """waX - Web Application XSS Scanner for authorized security testing."""
    pass


@cli.command()
@click.argument("target_url")
@click.option("--config", "-c", type=click.Path(exists=True), help="Config file path")
@click.option("--depth", "-d", type=int, default=3, help="Maximum crawl depth")
@click.option("--output", "-o", type=click.Path(), default="./reports", help="Output directory")
@click.option("--no-verify-ssl", is_flag=True, help="Disable SSL verification")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def scan(
    target_url: str,
    config: str,
    depth: int,
    output: str,
    no_verify_ssl: bool,
    verbose: bool,
) -> None:
    """Perform a full scan: crawl + test + report."""
    print_banner()
    print_warning()

    # Setup logging
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    try:
        # Load config
        print(f"\n{Fore.CYAN}[*] Loading configuration...{Style.RESET_ALL}")
        cfg = Config(config) if config else Config()
        cfg.set("crawler.max_depth", depth)
        cfg.set("reporting.output_dir", output)

        # Validate config
        errors = cfg.validate()
        if errors:
            print(f"\n{Fore.RED}[!] Configuration errors:{Style.RESET_ALL}")
            for error in errors:
                print(f"  - {error}")
            sys.exit(1)

        # Initialize components
        print(f"{Fore.CYAN}[*] Initializing scanner components...{Style.RESET_ALL}")

        auth_gate = AuthorizationGate(
            allowed_targets=cfg.get("authorization.allowed_targets"),
            allow_private_ips=cfg.get("authorization.allow_private_ips"),
            allowlist_file=cfg.get("authorization.allowlist_file"),
        )

        # Authorization check
        if not auth_gate.is_authorized(target_url):
            print(
                f"\n{Fore.RED}[!] UNAUTHORIZED TARGET: {target_url}{Style.RESET_ALL}"
            )
            print(
                f"{Fore.YELLOW}[!] Target is not in allowed list. "
                f"Add to allowlist or use localhost/private IPs.{Style.RESET_ALL}"
            )
            sys.exit(1)

        print(f"{Fore.GREEN}[✓] Target authorized: {target_url}{Style.RESET_ALL}")

        rate_limiter = RateLimiter(
            requests_per_minute=cfg.get("concurrency.rate_limit_per_minute"),
            request_delay=cfg.get("concurrency.request_delay"),
            max_concurrent=cfg.get("concurrency.max_concurrent_requests"),
        )

        target_manager = TargetManager(max_targets=cfg.get("crawler.max_urls"))
        scope_manager = ScopeManager(target_url)

        # Crawl phase
        print(f"\n{Fore.CYAN}[*] Starting crawl phase...{Style.RESET_ALL}")
        spider = Spider(
            base_url=target_url,
            auth_gate=auth_gate,
            target_manager=target_manager,
            scope_manager=scope_manager,
            rate_limiter=rate_limiter,
            max_depth=depth,
            timeout=cfg.get("crawler.timeout"),
            user_agent=cfg.get("crawler.user_agent"),
            respect_robots_txt=cfg.get("crawler.respect_robots_txt"),
        )

        spider.crawl()
        crawl_stats = spider.get_statistics()

        print(f"{Fore.GREEN}[✓] Crawl complete:{Style.RESET_ALL}")
        print(f"  - Pages: {crawl_stats['pages_crawled']}")
        print(f"  - Forms: {crawl_stats['forms_found']}")
        print(f"  - Links: {crawl_stats['links_found']}")
        print(f"  - Targets: {crawl_stats['targets']['total_targets']}")

        # Test generation phase
        print(f"\n{Fore.CYAN}[*] Generating test cases...{Style.RESET_ALL}")
        test_generator = TestCaseGenerator(
            marker_prefix=cfg.get("injector.marker_prefix"),
            test_query_params=cfg.get("injector.test_query_params"),
            test_form_fields=cfg.get("injector.test_form_fields"),
            test_headers=cfg.get("injector.test_headers"),
        )

        all_test_cases = []
        for target in target_manager.targets:
            # Generate for query params
            if target.parameters:
                test_cases = test_generator.generate_for_url(target.url, target.method)
                all_test_cases.extend(test_cases)

            # Generate for forms
            if target.data:
                test_cases = test_generator.generate_for_form(
                    target.url, target.method, target.data
                )
                all_test_cases.extend(test_cases)

        print(
            f"{Fore.GREEN}[✓] Generated {len(all_test_cases)} test cases{Style.RESET_ALL}"
        )

        # Execution phase
        print(f"\n{Fore.CYAN}[*] Executing tests...{Style.RESET_ALL}")
        test_executor = TestExecutor(
            auth_gate=auth_gate,
            rate_limiter=rate_limiter,
            timeout=cfg.get("crawler.timeout"),
            verify_ssl=not no_verify_ssl,
        )

        test_results = test_executor.execute_batch(all_test_cases)
        exec_stats = test_executor.get_statistics()

        print(f"{Fore.GREEN}[✓] Tests executed: {exec_stats['successful']}{Style.RESET_ALL}")
        if exec_stats["failed"] > 0:
            print(
                f"{Fore.YELLOW}[!] Failed tests: {exec_stats['failed']}{Style.RESET_ALL}"
            )

        # Analysis phase
        print(f"\n{Fore.CYAN}[*] Analyzing results...{Style.RESET_ALL}")
        detector = ReflectionDetector()
        classifier = ContextClassifier()
        findings = []

        for result in test_results:
            if not result.success:
                continue

            # Detect reflection
            reflection_type, positions = detector.detect(result)

            if reflection_type == ReflectionType.REFLECTED:
                # Classify context
                context = classifier.classify(result.response_body, positions[0])
                severity, confidence = classifier.assess_risk_level(
                    context, reflection_type == ReflectionType.ESCAPED
                )

                # Extract evidence
                evidence = detector.extract_reflection_context(
                    result.response_body, positions[0], 150
                )

                # Create finding
                report_gen = ReportGenerator(output_dir=output)
                finding = report_gen.generate_finding(
                    result, reflection_type, context, severity, confidence, evidence
                )
                findings.append(finding)

        print(f"{Fore.GREEN}[✓] Analysis complete: {len(findings)} findings{Style.RESET_ALL}")

        # Report generation
        print(f"\n{Fore.CYAN}[*] Generating reports...{Style.RESET_ALL}")
        report_gen = ReportGenerator(
            output_dir=output,
            include_evidence=cfg.get("reporting.include_evidence"),
            max_evidence_length=cfg.get("reporting.max_evidence_length"),
        )

        scan_info = {
            "target_url": target_url,
            "scan_start": crawl_stats.get("start_time", "N/A"),
            "pages_crawled": crawl_stats["pages_crawled"],
            "tests_executed": exec_stats["successful"],
        }

        json_path = report_gen.generate_json_report(findings, scan_info)
        md_path = report_gen.generate_markdown_report(findings, scan_info)

        print(f"{Fore.GREEN}[✓] Reports generated:{Style.RESET_ALL}")
        print(f"  - JSON: {json_path}")
        print(f"  - Markdown: {md_path}")

        # Summary
        print(f"\n{Fore.CYAN}{'=' * 70}")
        print(f"SCAN COMPLETE")
        print(f"{'=' * 70}{Style.RESET_ALL}")
        print(f"Total Findings: {len(findings)}")

        if findings:
            severity_counts = {}
            for f in findings:
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

            for severity, count in sorted(severity_counts.items()):
                color = {
                    "critical": Fore.RED,
                    "high": Fore.RED,
                    "medium": Fore.YELLOW,
                    "low": Fore.GREEN,
                }.get(severity, Fore.WHITE)
                print(f"  {color}{severity.upper()}: {count}{Style.RESET_ALL}")

    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Scan interrupted by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")
        if verbose:
            import traceback

            traceback.print_exc()
        sys.exit(1)


@cli.command()
@click.argument("output_path", type=click.Path())
def init_config(output_path: str) -> None:
    """Generate a default configuration file."""
    print_banner()

    try:
        cfg = Config()
        cfg.save_to_file(output_path)
        print(
            f"{Fore.GREEN}[✓] Configuration file created: {output_path}{Style.RESET_ALL}"
        )
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")
        sys.exit(1)


@cli.command()
@click.argument("target_url")
@click.option("--config", "-c", type=click.Path(exists=True), help="Config file path")
@click.option("--depth", "-d", type=int, default=3, help="Maximum crawl depth")
@click.option("--output", "-o", type=click.Path(), default="./crawl_results.json", help="Output file")
def crawl(target_url: str, config: str, depth: int, output: str) -> None:
    """Crawl target and save discovered URLs."""
    print_banner()

    print(f"\n{Fore.CYAN}[*] Crawling {target_url}...{Style.RESET_ALL}")

    try:
        cfg = Config(config) if config else Config()

        auth_gate = AuthorizationGate(
            allowed_targets=cfg.get("authorization.allowed_targets"),
            allow_private_ips=cfg.get("authorization.allow_private_ips"),
        )

        if not auth_gate.is_authorized(target_url):
            print(f"{Fore.RED}[!] UNAUTHORIZED TARGET{Style.RESET_ALL}")
            sys.exit(1)

        rate_limiter = RateLimiter()
        target_manager = TargetManager()
        scope_manager = ScopeManager(target_url)

        spider = Spider(
            base_url=target_url,
            auth_gate=auth_gate,
            target_manager=target_manager,
            scope_manager=scope_manager,
            rate_limiter=rate_limiter,
            max_depth=depth,
        )

        spider.crawl()

        # Save results
        import json

        results = {
            "target": target_url,
            "targets": target_manager.export_targets(),
            "stats": spider.get_statistics(),
        }

        with open(output, "w") as f:
            json.dump(results, f, indent=2)

        print(f"{Fore.GREEN}[✓] Crawl complete: {output}{Style.RESET_ALL}")

    except Exception as e:
        print(f"{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == "__main__":
    cli()
