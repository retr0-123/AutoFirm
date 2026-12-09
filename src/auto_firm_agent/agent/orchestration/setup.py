from pathlib import Path

from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def prepare_scan_tools(
    config: AppConfig,
    workspace: Workspace,
    registry: ToolRegistry | None = None,
) -> ToolRegistry:
    config.tools["artifacts"] = {"output_dir": workspace.artifacts_dir}
    return registry or ToolRegistry.from_config(config)


def prepare_scan_input(firmware_path: Path, workspace: Workspace, registry: ToolRegistry) -> Path:
    if firmware_path.is_dir():
        return firmware_path
    if not firmware_path.is_file():
        raise ValueError(f"firmware input does not exist: {firmware_path}")

    output_dir = workspace.artifacts_dir / "unpacking"
    for tool in registry.input_tools():
        if not tool.supports(firmware_path):
            continue
        result = tool.prepare(firmware_path, output_dir)
        if result.status == "ready" and result.prepared_path is not None and result.prepared_path.is_dir():
            return result.prepared_path
        raise RuntimeError(f"{result.tool} could not prepare firmware input: {result.status}")
    raise ValueError(f"no configured input tool supports firmware image: {firmware_path}")
