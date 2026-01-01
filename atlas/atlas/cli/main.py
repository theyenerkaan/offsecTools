"""Main CLI entry point for ATLAS."""

import sys
from pathlib import Path

import click
from rich.console import Console

console = Console()


def print_banner() -> None:
    """Print ATLAS banner."""
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║     ▄▀█ ▀█▀ █   ▄▀█ █▀                                   ║
    ║     █▀█  █  █▄▄ █▀█ ▄█                                   ║
    ║                                                           ║
    ║     Attack Surface Mapper & Security Findings Framework  ║
    ║     Evidence-Based | Non-Exploitative | Portfolio-Grade  ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def print_disclaimer() -> None:
    """Print usage disclaimer and consent."""
    disclaimer = """
    [bold yellow]⚠️  AUTHORIZATION REQUIRED ⚠️[/bold yellow]
    
    ATLAS is designed for authorized security testing only.
    
    • Only scan systems you own or have explicit permission to test
    • Unauthorized scanning may be illegal in your jurisdiction
    • ATLAS enforces scope restrictions but you are responsible for proper use
    • All findings should be manually verified before remediation
    
    [bold green]By continuing, you acknowledge:[/bold green]
    1. You have authorization to scan the target
    2. You understand the legal implications
    3. You accept responsibility for your actions
    """
    console.print(disclaimer)


@click.group()
@click.version_option(version="0.1.0")
def cli() -> None:
    """
    ATLAS - Attack Surface Mapper & Security Findings Framework.
    
    Evidence-based security testing tool for authorized targets.
    """
    print_banner()


@cli.command()
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=Path("atlas-config.yml"),
    help="Output path for configuration file",
)
def config_init(output: Path) -> None:
    """Create a default configuration file."""
    from atlas.cli.commands.config_init import config_init_command
    
    config_init_command(output)


@cli.command()
@click.argument("url")
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    help="Configuration file path",
)
@click.option(
    "--depth",
    "-d",
    type=int,
    default=3,
    help="Maximum crawl depth",
)
@click.option(
    "--max-pages",
    "-m",
    type=int,
    default=500,
    help="Maximum pages to crawl",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=Path("crawl-results.json"),
    help="Output file for crawl results",
)
def crawl(url: str, config: Path | None, depth: int, max_pages: int, output: Path) -> None:
    """Crawl a website to discover endpoints."""
    from atlas.cli.commands.crawl import crawl_command
    
    print_disclaimer()
    if not click.confirm("\nDo you have authorization to scan this target?"):
        console.print("[bold red]Scan cancelled.[/bold red]")
        sys.exit(1)
    
    crawl_command(url, config, depth, max_pages, output)


@cli.command()
@click.argument("url")
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Configuration file path (required for scope enforcement)",
)
@click.option(
    "--output-dir",
    "-o",
    type=click.Path(path_type=Path),
    default=Path("./reports"),
    help="Output directory for reports",
)
@click.option(
    "--formats",
    "-f",
    multiple=True,
    default=["json", "markdown"],
    help="Report formats (json, markdown, sarif)",
)
def scan(url: str, config: Path, output_dir: Path, formats: tuple[str, ...]) -> None:
    """Run a complete security scan on a target."""
    from atlas.cli.commands.scan import scan_command
    
    print_disclaimer()
    if not click.confirm("\nDo you have authorization to scan this target?"):
        console.print("[bold red]Scan cancelled.[/bold red]")
        sys.exit(1)
    
    scan_command(url, config, output_dir, list(formats))


@cli.command()
@click.argument("input_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--format",
    "-f",
    type=click.Choice(["markdown", "json", "sarif"]),
    default="markdown",
    help="Output format",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    help="Output file path",
)
def report(input_file: Path, format: str, output: Path | None) -> None:
    """Generate a report from scan results."""
    from atlas.cli.commands.report import report_command
    
    report_command(input_file, format, output)


if __name__ == "__main__":
    cli()
