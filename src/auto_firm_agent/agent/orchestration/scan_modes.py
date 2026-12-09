from pathlib import Path
from typing import Any

from auto_firm_agent.agent.orchestration.llm_result import build_llm_scan_result
from auto_firm_agent.agent.orchestration.result import ScanResult, build_scan_result
from auto_firm_agent.agent.orchestration.static_artifacts import write_static_scan_artifacts
from auto_firm_agent.agent.orchestration.static_scan import build_static_scan_context
from auto_firm_agent.agent.orchestration.progress import progress_update
from auto_firm_agent.agent.runtime.runtime import FirmHiveRuntime
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def run_llm_scan(
    firmware_path: Path,
    config: AppConfig,
    workspace: Workspace,
    progress: Any | None = None,
    registry: ToolRegistry | None = None,
) -> ScanResult:
    graph_state = FirmHiveRuntime(config, registry=registry, progress=progress).run(firmware_path, workspace)
    progress_update(progress, "llm", "complete")
    return build_llm_scan_result(graph_state, workspace.reports_dir)


def run_static_scan(
    firmware_path: Path,
    config: AppConfig,
    workspace: Workspace,
    progress: Any | None = None,
) -> ScanResult:
    context = build_static_scan_context(firmware_path, config, progress=progress)
    progress_update(progress, "llm", "disabled")
    artifacts = write_static_scan_artifacts(workspace.artifacts_dir, context.inventory, context.findings)
    return build_scan_result(
        context.findings,
        workspace.reports_dir,
        inventory=context.inventory,
        artifacts=artifacts,
        limitations=context.limitations,
        agent=None,
        ida_targets=[],
    )
