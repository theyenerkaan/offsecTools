"""Config initialization command."""

from pathlib import Path
from rich.console import Console

from atlas.core.config import ATLASConfig

console = Console()


def config_init_command(output_path: Path) -> None:
    """
    Create a default configuration file.
    
    Args:
        output_path: Path to save configuration
    """
    if output_path.exists():
        console.print(f"[yellow]Warning:[/yellow] {output_path} already exists.")
        from click import confirm
        if not confirm("Overwrite?"):
            console.print("[red]Cancelled.[/red]")
            return
    
    config = ATLASConfig.create_default(output_path)
    
    console.print(f"[green]✓[/green] Created configuration file: {output_path}")
    console.print("\n[bold]Next steps:[/bold]")
    console.print("1. Edit the configuration file to add your target to 'allowed_hosts'")
    console.print("2. Run: [cyan]atlas scan <url> --config atlas-config.yml[/cyan]")
    console.print("\n[yellow]Important:[/yellow] Scope enforcement is mandatory.")
    console.print("Add your target domain/IP to allowed_hosts before scanning.")
