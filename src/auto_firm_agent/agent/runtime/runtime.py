import resource
import sys
import time
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.state.schema import FirmwareGraphState
from auto_firm_agent.agent.runtime.run_context import finalize_firmhive_state, prepare_firmhive_run
from auto_firm_agent.agent.runtime.master_factory import FirmHiveRuntimeComponents, build_runtime_components
from auto_firm_agent.agent.runtime.phases import run_firmhive_agent_phases
from auto_firm_agent.agent.runtime.state import attach_runtime_inventory
from auto_firm_agent.agent.orchestration.progress import firmhive_progress_callback, report_firmhive_completion
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.config.token_usage import resolve_token_usage_path
from auto_firm_agent.agent_core.runtime_metrics import log_runtime_metric_if_enabled
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def prepare_firmhive_output_dir(workspace: Workspace) -> Path:
    output_dir = workspace.artifacts_dir / "firmhive"
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def write_firmhive_legacy_outputs(components: FirmHiveRuntimeComponents) -> None:
    reporter = components.reporter
    reporter.write_summary(
        analysis_duration=components.analysis.analysis_duration,
        verification_duration=components.verification.duration,
        generate_report=reporter.generate_report,
        generate_verification_report=reporter.generate_verification_report,
        token_usage=reporter.calculate_token_usage,
    )


class FirmHiveRuntime:
    def __init__(self, config: AppConfig, registry: ToolRegistry | None = None, progress: Any | None = None) -> None:
        self.config = config
        self.registry = registry or ToolRegistry.from_config(config)
        self.progress = progress

    def run(self, firmware_path: Path, workspace: Workspace) -> FirmwareGraphState:
        return run_firmhive_runtime(self.config, firmware_path, workspace, self.registry, self.progress)


def run_firmhive_runtime(
    config: AppConfig,
    firmware_path: Path,
    workspace: Workspace,
    registry: ToolRegistry,
    progress: Any | None = None,
) -> FirmwareGraphState:
    config.llm.token_usage_path = resolve_token_usage_path(config, workspace.run_dir)
    output_dir = prepare_firmhive_output_dir(workspace)
    started_at = time.perf_counter()
    usage_before = resource.getrusage(resource.RUSAGE_SELF)
    child_usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    status = "error"
    components: FirmHiveRuntimeComponents | None = None
    try:
        context = prepare_firmhive_run(firmware_path, registry, config.scan.max_file_size_mb)
        components = build_runtime_components(config, firmware_path, output_dir, registry, context.firm_kb)
        run_firmhive_agent_phases(components, config, firmhive_progress_callback(progress))
        write_firmhive_legacy_outputs(components)
        state = finalize_firmhive_state(firmware_path, output_dir, context.firm_kb, workspace.artifacts_dir)
        state = attach_runtime_inventory(state, context)
        report_firmhive_completion(progress, len(state.findings))
        status = "success"
        return state
    finally:
        if components is not None:
            analysis_seconds = getattr(getattr(components, "analysis", None), "analysis_duration", 0.0)
            verification_seconds = getattr(getattr(components, "verification", None), "duration", 0.0)
            log_runtime_metric_if_enabled(
                output_dir,
                {
                    "event": "phase_summary",
                    "analysis_seconds": round(float(analysis_seconds), 6),
                    "verification_seconds": round(float(verification_seconds), 6),
                },
                config.llm.token_run_id,
            )
        usage_after = resource.getrusage(resource.RUSAGE_SELF)
        child_usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        max_rss_bytes = max(int(usage_after.ru_maxrss), int(child_usage_after.ru_maxrss))
        if not sys.platform.startswith("darwin"):
            max_rss_bytes *= 1024
        log_runtime_metric_if_enabled(
            output_dir,
            {
                "event": "process_summary",
                "status": status,
                "wall_seconds": round(time.perf_counter() - started_at, 6),
                "cpu_seconds": round(
                    (usage_after.ru_utime - usage_before.ru_utime)
                    + (usage_after.ru_stime - usage_before.ru_stime)
                    + (child_usage_after.ru_utime - child_usage_before.ru_utime)
                    + (child_usage_after.ru_stime - child_usage_before.ru_stime),
                    6,
                ),
                "peak_rss_bytes": max_rss_bytes,
            },
            config.llm.token_run_id,
        )
