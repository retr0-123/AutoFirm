from pathlib import Path
from typing import TYPE_CHECKING, Any

from auto_firm_agent.agent.orchestration.scan_modes import run_llm_scan, run_static_scan
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace

if TYPE_CHECKING:
    from auto_firm_agent.agent.orchestration.result import ScanResult


def run_configured_scan(
    firmware_path: Path,
    config: AppConfig,
    workspace: Workspace,
    no_llm: bool,
    progress: Any | None = None,
    registry: ToolRegistry | None = None,
) -> "ScanResult":
    if not no_llm:
        return run_llm_scan(firmware_path, config, workspace, progress=progress, registry=registry)
    return run_static_scan(firmware_path, config, workspace, progress=progress)
