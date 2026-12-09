from pathlib import Path
from typing import Any

from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.agent.orchestration.result import ScanResult, build_scan_result
from auto_firm_agent.agent.orchestration.routing import run_configured_scan
from auto_firm_agent.agent.orchestration.scan_modes import run_llm_scan, run_static_scan
from auto_firm_agent.agent.orchestration.setup import prepare_scan_input, prepare_scan_tools
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def run_scan(
    firmware_path: Path,
    config: AppConfig,
    workspace: Workspace,
    no_llm: bool,
    progress: Any | None = None,
    registry: ToolRegistry | None = None,
) -> ScanResult:
    registry = prepare_scan_tools(config, workspace, registry)
    prepared_path = prepare_scan_input(firmware_path, workspace, registry)
    return run_configured_scan(prepared_path, config, workspace, no_llm, progress=progress, registry=registry)
