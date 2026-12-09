from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from auto_firm_agent.agent.orchestration.scan import ScanResult, run_scan
from auto_firm_agent.benchmark.scheduler import run_benchmark
from auto_firm_agent.config.loader import load_config
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.config.token_usage import resolve_token_usage_path
from auto_firm_agent.logging.setup import configure_logging
from auto_firm_agent.workspace.manager import Workspace, WorkspaceManager

app = typer.Typer(help="Automated firmware static vulnerability mining agent.")
console = Console()


class ScanProgress:
    def __init__(self, firmware_path: Path, workspace: Workspace, config: AppConfig, no_llm: bool, long_scan: bool) -> None:
        self.firmware_path = firmware_path
        self.workspace = workspace
        self.config = config
        self.no_llm = no_llm
        self.long_scan = long_scan
        self.live: Live | None = None
        self.rows = {
            "inventory": ("Inventory", "waiting"),
            "entries": ("Entries", "waiting"),
            "sinks": ("Sinks", "waiting"),
            "validation": ("Validation", "waiting"),
            "firmhive_analysis": ("FirmHive analysis", "waiting"),
            "firmhive_verification": ("FirmHive verification", "waiting"),
            "ida": ("IDA", "enabled" if config.ida.enabled else "disabled"),
        }

    def __enter__(self) -> "ScanProgress":
        self.live = Live(self.renderable(), console=console, refresh_per_second=4, transient=False)
        self.live.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self.live is not None:
            self.live.__exit__(exc_type, exc, traceback)
            self.live = None

    def update(self, phase: str, status: str, **counts: int | str) -> None:
        if phase not in self.rows:
            return
        label = self.rows[phase][0]
        details = "  ".join(f"{key}: {value}" for key, value in counts.items())
        self.rows[phase] = (label, f"{status}{'  ' + details if details else ''}")
        if self.live is not None:
            self.live.update(self.renderable(), refresh=True)

    def renderable(self) -> Panel:
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold")
        table.add_column()
        table.add_row("Firmware", str(self.firmware_path))
        table.add_row("Output", str(self.workspace.run_dir))
        table.add_row("Mode", "Long scan" if self.long_scan else "Standard")
        table.add_row("LLM", "disabled" if self.no_llm else self.config.llm.model)
        table.add_row("IDA", "enabled" if self.config.ida.enabled else "disabled")
        table.add_row("", "")
        for label, value in self.rows.values():
            table.add_row(label, value)
        return Panel(table, title="Auto Firm Agent", border_style="cyan")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def scan(
    ctx: typer.Context,
    firmware_path: Path | None = typer.Argument(None),
    config: Path = typer.Option(Path("config.example.yaml"), "--config", help="YAML configuration file."),
    output: Path = typer.Option(Path(".afa-runs/default"), "--output", help="Project-local output directory."),
    log_level: str = typer.Option("info", "--log-level", help="debug, info, warning, or error."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Run deterministic static analysis only."),
    with_ida: bool = typer.Option(False, "--with-ida", help="Enable configured selective IDA analysis."),
    no_ida: bool = typer.Option(False, "--no-ida", help="Disable IDA analysis for this run."),
    ida_max_binaries: Optional[int] = typer.Option(None, "--ida-max-binaries", help="Maximum ELF files to analyze with IDA."),
    min_binary_score: Optional[int] = typer.Option(None, "--min-binary-score", help="Minimum ELF risk score for IDA analysis."),
    long_scan: bool = typer.Option(False, "--long-scan", help="Expand agent planning, path analysis, and review limits for long firmware analysis."),
    silent: bool = typer.Option(False, "--silent", help="Disable the default scan progress TUI."),
    disable_lua_tools: bool = typer.Option(False, "--disable-lua-tools", help="Ablation: disable Lua analysis tools for this run."),
    disable_ida_tools: bool = typer.Option(False, "--disable-ida-tools", help="Ablation: disable IDA analysis tools for this run."),
    disable_verification: bool = typer.Option(False, "--disable-verification", help="Ablation: disable independent verification tasks for this run."),
    knowledge_mode: str | None = typer.Option(None, "--knowledge-mode", help="Ablation: shared knowledge mode: none, flat, pkh, or layered."),
    tree_aware_retrieval: bool = typer.Option(False, "--tree-aware-retrieval", help="Ablation: enable agent-tree-aware knowledge retrieval."),
    token_run_id: str | None = typer.Option(None, "--token-run-id", help="Run id written into token usage logs."),
    llm_seed: int | None = typer.Option(None, "--llm-seed", help="Seed sent with each LLM request."),
) -> None:
    if firmware_path is not None and firmware_path.as_posix() == "benchmark":
        _benchmark_from_args(ctx.args, config, output)
        return
    if ctx.args:
        raise typer.BadParameter(f"unsupported scan argument: {ctx.args[0]}")
    if firmware_path is None:
        raise typer.BadParameter("firmware path is required")
    if not firmware_path.exists() or not (firmware_path.is_file() or firmware_path.is_dir()):
        raise typer.BadParameter(f"firmware path is not a regular file or directory: {firmware_path}")
    app_config = load_config(config)
    if long_scan:
        app_config.firmhive.max_iterations = 100
    if with_ida:
        app_config.ida.enabled = True
    if no_ida:
        app_config.ida.enabled = False
    if ida_max_binaries is not None:
        app_config.ida.max_binaries = ida_max_binaries
    if min_binary_score is not None:
        app_config.ida.min_score = min_binary_score
    if disable_lua_tools:
        app_config.ablation.disable_lua_tools = True
    if disable_ida_tools:
        app_config.ablation.disable_ida_tools = True
    if disable_verification:
        app_config.ablation.disable_verification = True
    if knowledge_mode is not None:
        if knowledge_mode not in {"none", "flat", "pkh", "layered"}:
            raise typer.BadParameter("knowledge mode must be one of: none, flat, pkh, layered")
        app_config.ablation.knowledge_mode = knowledge_mode
    if tree_aware_retrieval:
        app_config.ablation.tree_aware_retrieval = True
    if token_run_id:
        app_config.llm.token_run_id = token_run_id
    if llm_seed is not None:
        app_config.llm.seed = llm_seed
    app_config.llm.token_usage_path = resolve_token_usage_path(app_config, output)
    workspace = WorkspaceManager(Path.cwd().resolve()).prepare(output)
    configure_logging(workspace.logs_dir, log_level, console=silent)
    progress = None if silent else ScanProgress(firmware_path.resolve(), workspace, app_config, no_llm, long_scan)
    if progress is None:
        result = run_scan(firmware_path.resolve(), app_config, workspace, no_llm=no_llm, progress=None)
    else:
        with progress:
            result = run_scan(firmware_path.resolve(), app_config, workspace, no_llm=no_llm, progress=progress)
    _print_scan_summary(result, firmware_path.resolve(), workspace, app_config, no_llm, long_scan)


def _benchmark_from_args(args: list[str], config: Path, output: Path) -> None:
    values: dict[str, str] = {}
    no_resume = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--no-resume":
            no_resume = True
            index += 1
            continue
        if arg in {
            "--manifest",
            "--firmhive-command",
            "--config",
            "--output",
            "--limit",
            "--run-timeout-seconds",
            "--benchmark-workers",
        } and index + 1 < len(args):
            values[arg] = args[index + 1]
            index += 2
            continue
        raise typer.BadParameter(f"unsupported benchmark argument: {arg}")
    if "--manifest" not in values or "--firmhive-command" not in values:
        raise typer.BadParameter("benchmark requires --manifest and --firmhive-command")
    limit = int(values["--limit"]) if "--limit" in values else None
    run_timeout_seconds = int(values["--run-timeout-seconds"]) if "--run-timeout-seconds" in values else None
    benchmark_workers = int(values["--benchmark-workers"]) if "--benchmark-workers" in values else 1
    result = run_benchmark(
        Path(values["--manifest"]),
        values["--firmhive-command"],
        Path(values.get("--config", config.as_posix())),
        Path(values.get("--output", output.as_posix())),
        limit=limit,
        resume=not no_resume,
        run_timeout_seconds=run_timeout_seconds,
        benchmark_workers=benchmark_workers,
    )
    typer.echo(f"Benchmark scheduled={result['scheduled']} completed={result['completed']} failed={result['failed']}")
    if result["failed"]:
        raise typer.Exit(code=2)


def _print_scan_summary(result: ScanResult, firmware_path: Path, workspace: Workspace, config: AppConfig, no_llm: bool, long_scan: bool) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Firmware", str(firmware_path))
    table.add_row("Output", str(workspace.run_dir))
    table.add_row("Mode", "Long scan" if long_scan else "Standard")
    table.add_row("LLM", "disabled" if no_llm else f"enabled ({config.llm.model})")
    table.add_row("IDA", "enabled" if config.ida.enabled else "disabled")
    table.add_row("Confirmed", str(result.confirmed))
    table.add_row("Probable", str(result.probable))
    table.add_row("Triage", str(result.triage))
    table.add_row("Markdown", str(result.reports.markdown))
    table.add_row("JSON", str(result.reports.json))
    console.print(Panel(table, title="Scan Summary", border_style="green"))
    console.print(f"Report markdown: {result.reports.markdown}", soft_wrap=True)
    console.print(f"Report JSON: {result.reports.json}", soft_wrap=True)
