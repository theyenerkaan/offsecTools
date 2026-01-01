"""Crawl command implementation."""

import json
from pathlib import Path
from rich.console import Console
from rich.progress import Progress

from atlas.core.config import ATLASConfig, ScopeConfig, RateLimitConfig, CrawlerConfig
from atlas.core.scope import ScopeGuard, ScopeViolationError
from atlas.core.http_client import ATLASHttpClient
from atlas.discovery.crawler import Crawler

console = Console()


def crawl_command(
    url: str,
    config_path: Path | None,
    depth: int,
    max_pages: int,
    output_path: Path,
) -> None:
    """
    Crawl a website to discover endpoints.
    
    Args:
        url: Target URL to crawl
        config_path: Optional configuration file
        depth: Maximum crawl depth
        max_pages: Maximum pages to crawl
        output_path: Output file for results
    """
    console.print(f"\n[bold]Starting crawl:[/bold] {url}\n")
    
    # Load or create config
    if config_path:
        try:
            config = ATLASConfig.from_file(config_path)
        except Exception as e:
            console.print(f"[red]Error loading config:[/red] {e}")
            return
    else:
        console.print("[yellow]Warning:[/yellow] No config provided, using defaults with strict scope.")
        config = ATLASConfig()
    
    # Override crawler settings
    config.crawler.max_depth = depth
    config.crawler.max_pages = max_pages
    
    # Initialize scope guard
    scope_guard = ScopeGuard(config.scope)
    
    # Check if URL is in scope
    try:
        scope_guard.check_url(url)
    except ScopeViolationError as e:
        console.print(f"[red]Scope violation:[/red] {e}")
        console.print("\n[yellow]To fix:[/yellow] Add target to allowed_hosts in config file.")
        return
    
    # Initialize HTTP client
    http_client = ATLASHttpClient(
        scope_guard=scope_guard,
        rate_config=config.rate_limit,
        user_agent=config.crawler.user_agent,
    )
    
    # Initialize crawler
    crawler = Crawler(
        http_client=http_client,
        max_depth=depth,
        max_pages=max_pages,
    )
    
    # Crawl with progress
    with Progress() as progress:
        task = progress.add_task("[cyan]Crawling...", total=max_pages)
        
        try:
            endpoints = crawler.crawl(url)
            progress.update(task, completed=len(crawler.visited))
        except KeyboardInterrupt:
            console.print("\n[yellow]Crawl interrupted by user.[/yellow]")
            endpoints = crawler.discovered_endpoints
        except Exception as e:
            console.print(f"\n[red]Error during crawl:[/red] {e}")
            return
        finally:
            http_client.close()
    
    # Save results
    results = {
        "target": url,
        "endpoints_discovered": len(endpoints),
        "pages_crawled": len(crawler.visited),
        "endpoints": [
            {
                "url": ep.url,
                "method": ep.method.value,
                "parameters": ep.parameters,
                "source": ep.source,
            }
            for ep in endpoints
        ],
    }
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    
    console.print(f"\n[green]✓[/green] Crawl complete!")
    console.print(f"  • Pages crawled: {len(crawler.visited)}")
    console.print(f"  • Endpoints discovered: {len(endpoints)}")
    console.print(f"  • Results saved to: {output_path}")
