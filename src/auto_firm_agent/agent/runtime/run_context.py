from pathlib import Path

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.context import FirmHiveRunContext, build_firmhive_run_context
from auto_firm_agent.agent.runtime.finalize import merge_and_write_firmhive_state
from auto_firm_agent.agent.runtime.kb.bootstrap import run_prescan_tools, run_pretools
from auto_firm_agent.agent.state.schema import FirmwareGraphState
from auto_firm_agent.agent.runtime.state import build_firmhive_state
from auto_firm_agent.tools.registry import ToolRegistry


def prepare_firmhive_run(firmware_path: Path, registry: ToolRegistry, max_file_size_mb: int) -> FirmHiveRunContext:
    context = build_firmhive_run_context(firmware_path, registry, max_file_size_mb)
    run_pretools(firmware_path, context.inventory.assets, registry, context.firm_kb)
    run_prescan_tools(context.inventory.assets, registry, context.firm_kb)
    return context


def finalize_firmhive_state(
    firmware_path: Path,
    output_dir: Path,
    runtime_kb: FirmKnowledgeBase,
    artifacts_dir: Path,
) -> FirmwareGraphState:
    state = build_firmhive_state(firmware_path, output_dir)
    return merge_and_write_firmhive_state(state, runtime_kb, artifacts_dir)
