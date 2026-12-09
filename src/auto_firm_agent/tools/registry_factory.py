from pathlib import Path
from typing import Any

from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.elf_strings import ElfStringsAnalyzer
from auto_firm_agent.tools.external_static import ExternalStaticAnalyzer
from auto_firm_agent.tools.firmware_unpack import UnblobFirmwareTool
from auto_firm_agent.tools.ida_demand import DemandDrivenIdaTool
from auto_firm_agent.tools.luabyte import LuabyteAnalyzer
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.tools.specs import ToolPluginSpec


def _config_value(config: Any, key: str, default: Any = None) -> Any:
    if hasattr(config, key):
        return getattr(config, key)
    if isinstance(config, dict):
        return config.get(key, default)
    return default


def _tool_config(app_config: AppConfig, key: str) -> Any:
    return app_config.tools.get(key, {})


def _artifacts_output_dir(config: AppConfig) -> Any:
    artifacts_config = _tool_config(config, "artifacts")
    return _config_value(artifacts_config, "output_dir")


def _elf_strings_enabled(config: AppConfig) -> bool:
    return bool(_config_value(_tool_config(config, "elf_strings"), "enabled", True))


def _external_static_enabled(config: AppConfig) -> bool:
    external_config = _tool_config(config, "external_static")
    return bool(_config_value(external_config, "enabled", False)) and bool(_config_value(external_config, "command", []))


def _luabyte_enabled(config: AppConfig) -> bool:
    if config.ablation.disable_lua_tools:
        return False
    luabyte_config = _tool_config(config, "luabyte")
    return bool(_config_value(luabyte_config, "enabled", False)) and bool(_config_value(luabyte_config, "path"))


def _ida_enabled(config: AppConfig) -> bool:
    if config.ablation.disable_ida_tools:
        return False
    return bool(config.ida.enabled and config.ida.install_dir is not None)


def _unpack_enabled(config: AppConfig) -> bool:
    unpack_config = _tool_config(config, "unpack")
    return bool(_config_value(unpack_config, "enabled", False)) and bool(_config_value(unpack_config, "command", []))


def _unpack_spec(config: AppConfig) -> ToolPluginSpec:
    unpack_config = _tool_config(config, "unpack")
    command = _config_value(unpack_config, "command", ["unblob"])
    timeout = _config_value(unpack_config, "timeout_seconds", 900)
    max_depth = _config_value(unpack_config, "max_depth", 10)
    process_num = _config_value(unpack_config, "process_num", 2)
    return ToolPluginSpec(
        name="firmware-unpack",
        config_key="unpack",
        capabilities={"firmware_unpack"},
        registry_kind="input",
        factory=lambda _: UnblobFirmwareTool(command, timeout, max_depth, process_num),
    )


def _external_static_spec(config: AppConfig) -> ToolPluginSpec:
    external_config = _tool_config(config, "external_static")
    capability = _config_value(external_config, "capability", "elf_static")
    timeout = _config_value(external_config, "timeout_seconds", 300)
    command = _config_value(external_config, "command", [])
    return ToolPluginSpec(
        name="external-static",
        config_key="external_static",
        capabilities={capability},
        registry_kind="static",
        factory=lambda _: ExternalStaticAnalyzer(command, capability, timeout),
    )


def _luabyte_spec(config: AppConfig) -> ToolPluginSpec:
    luabyte_config = _tool_config(config, "luabyte")
    luabyte_path = _config_value(luabyte_config, "path")
    timeout = _config_value(luabyte_config, "timeout_seconds", 300)
    output_dir = _config_value(luabyte_config, "output_dir")
    artifacts_dir = _artifacts_output_dir(config)
    if output_dir is None and artifacts_dir:
        output_dir = Path(artifacts_dir) / "luabyte"
    return ToolPluginSpec(
        name="luabyte",
        config_key="luabyte",
        capabilities={"lua_taint"},
        registry_kind="prescan",
        worker_tool=True,
        ablation_flag="disable_lua_tools",
        agent_card_source="tool",
        factory=lambda _: LuabyteAnalyzer(Path(luabyte_path), timeout, Path(output_dir) if output_dir else None),
    )


def _ida_spec(config: AppConfig) -> ToolPluginSpec:
    artifacts_dir = _artifacts_output_dir(config)
    ida_output_dir = Path(artifacts_dir) / "ida-demand" if artifacts_dir else None
    return ToolPluginSpec(
        name="ida-demand",
        config_key="ida",
        capabilities={"ida_demand"},
        registry_kind="agent_action",
        worker_tool=True,
        ablation_flag="disable_ida_tools",
        agent_card_source="tool",
        factory=lambda _: DemandDrivenIdaTool(config.ida.install_dir, config.ida.timeout_seconds, ida_output_dir),
    )


def configured_tool_specs(config: AppConfig) -> list[ToolPluginSpec]:
    specs: list[ToolPluginSpec] = []
    if _unpack_enabled(config):
        specs.append(_unpack_spec(config))
    if _elf_strings_enabled(config):
        specs.append(ToolPluginSpec(
            name="elf-strings",
            config_key="elf_strings",
            capabilities={"elf_static"},
            registry_kind="static",
            config_schema={"enabled": "bool"},
            factory=lambda _: ElfStringsAnalyzer(),
        ))
    if _external_static_enabled(config):
        specs.append(_external_static_spec(config))
    if _luabyte_enabled(config):
        specs.append(_luabyte_spec(config))
    if _ida_enabled(config):
        specs.append(_ida_spec(config))
    return specs


def build_tool_registry_from_config(config: AppConfig) -> ToolRegistry:
    registry = ToolRegistry()
    for spec in configured_tool_specs(config):
        registry.register_spec(spec, config)
    return registry
