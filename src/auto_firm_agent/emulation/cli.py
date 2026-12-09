from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from auto_firm_agent.config.loader import load_config
from auto_firm_agent.emulation.models import EmulationWorkflowResult
from auto_firm_agent.emulation.workflow import run_emulation_workflow
from auto_firm_agent.logging.setup import configure_logging
from auto_firm_agent.workspace.manager import Workspace, WorkspaceManager


app = typer.Typer(help="Run the standalone AFA firmware emulation workflow.")
console = Console()


@app.command()
def emulate(
    firmware_path: Path = typer.Argument(..., help="Raw firmware image or extracted root filesystem."),
    config: Path = typer.Option(Path("config.example.yaml"), "--config", help="YAML configuration file."),
    output: Path = typer.Option(Path(".afa-runs/emulation"), "--output", help="Emulation output directory."),
    log_level: str = typer.Option("info", "--log-level", help="debug, info, warning, or error."),
    task: str | None = typer.Option(None, "--task", "-t", help="Natural-language emulation goal."),
) -> None:
    if not firmware_path.exists() or not (firmware_path.is_file() or firmware_path.is_dir()):
        raise typer.BadParameter(f"firmware path is not a regular file or directory: {firmware_path}")
    app_config = load_config(config)
    if task is not None:
        app_config.emulation.user_input = task
    workspace = WorkspaceManager(Path.cwd().resolve()).prepare(output)
    configure_logging(workspace.logs_dir, log_level)
    result = run_emulation_workflow(firmware_path.resolve(), app_config, workspace)
    _print_summary(result, workspace)


def _print_summary(result: EmulationWorkflowResult, workspace: Workspace) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Rootfs", result.rootfs.as_posix())
    table.add_row("Output", workspace.run_dir.as_posix())
    table.add_row("Status", result.status)
    table.add_row("Targets", str(len(result.targets)))
    table.add_row("Agents", str(len(result.agents)))
    table.add_row("Evidence records", str(len(result.evidence)))
    table.add_row("Manifest", result.manifest.as_posix())
    console.print(Panel(table, title="Emulation Summary", border_style="green"))
