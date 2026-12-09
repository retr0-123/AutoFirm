from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ReviewLlmConfig(BaseModel):
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    timeout_seconds: int | None = None
    request_delay_seconds: float | None = None


class LlmConfig(BaseModel):
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    temperature: float = 0.1
    seed: int = 42
    timeout_seconds: int = 120
    request_delay_seconds: float = 1.0
    reasoning_enabled: bool | None = None
    structured_output_enabled: bool = False
    request_cache_enabled: bool = True
    request_cache_dir: Path | None = None
    circuit_breaker_cooldown_seconds: int = 900
    budget_usd: float | None = Field(default=None, gt=0)
    budget_price_table: Path | None = None
    budget_max_output_tokens: int = Field(default=8192, ge=256, le=32768)
    budget_reservation_ttl_seconds: int = Field(default=900, ge=60, le=86400)
    token_usage_path: Path | None = None
    token_run_id: str = ""
    review: ReviewLlmConfig = Field(default_factory=ReviewLlmConfig)


class IdaConfig(BaseModel):
    enabled: bool = False
    install_dir: Path | None = None
    timeout_seconds: int = 600
    max_binaries: int = 5
    min_score: int = 3
    decompile: bool = True


class ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    rules_dir: Path | None = None


class ExternalStaticAnalyzerConfig(ToolConfig):
    command: list[str] = Field(default_factory=list)
    capability: str = "elf_static"
    timeout_seconds: int = 300


class LuabyteAnalyzerConfig(ToolConfig):
    path: Path | None = None
    timeout_seconds: int = 300
    output_dir: Path | None = None


class FirmwareUnpackConfig(ToolConfig):
    command: list[str] = Field(default_factory=lambda: ["unblob"])
    timeout_seconds: int = 900
    max_depth: int = 10
    process_num: int = 2


def _default_qemu_commands() -> dict[str, list[str]]:
    return {
        "arm": ["qemu-arm-static"],
        "aarch64": ["qemu-aarch64-static"],
        "mips": ["qemu-mips-static"],
        "mipsel": ["qemu-mipsel-static"],
        "i386": ["qemu-i386-static"],
        "x86_64": ["qemu-x86_64-static"],
    }


class EmulationWorkflowConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    backend: Literal["qemu-user"] = "qemu-user"
    max_targets: int = Field(default=5, ge=1, le=32)
    max_iterations_per_agent: int = Field(default=8, ge=1, le=100)
    timeout_seconds: int = Field(default=15, ge=1, le=3600)
    sandbox_command: list[str] = Field(default_factory=lambda: ["bwrap"])
    qemu_commands: dict[str, list[str]] = Field(default_factory=_default_qemu_commands)
    user_input: str = "Classify targets, execute bounded probes, and report runtime evidence."


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_file_size_mb: int = 50


class AblationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disable_lua_tools: bool = False
    disable_ida_tools: bool = False
    disable_verification: bool = False
    knowledge_mode: Literal["none", "flat", "pkh", "layered"] = "layered"
    tree_aware_retrieval: bool = False


class FirmHiveConfig(BaseModel):
    mode: str = "all"
    max_workers: int = 5
    max_levels: int = 4
    max_iterations: int = 50
    subagent_max_iterations: int = 8
    verification_max_findings: int = 0
    verification_batch_size: int = 1
    verification_max_levels: int = 1
    verification_max_iterations: int = 10
    verification_max_workers: int = 2
    hypothesis_verification: bool = True
    max_parallel_tasks_per_delegation: int = 3
    max_shell_output_chars: int = 12000
    history_tool_keep_chars: int = 3000
    history_keep_last_n: int = 24
    max_format_errors: int = 5
    max_tool_usage_errors: int = 5
    tool_cache_enabled: bool = True
    kb_query_top_k: int = Field(default=24, ge=1, le=256)
    kb_query_token_budget: int = Field(default=6000, ge=256, le=131072)
    user_input: str | None = None
    agent_tree_query: bool = False


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    llm: LlmConfig = Field(default_factory=LlmConfig)
    ida: IdaConfig = Field(default_factory=IdaConfig)
    tools: dict[
        str,
        ToolConfig
        | ExternalStaticAnalyzerConfig
        | LuabyteAnalyzerConfig
        | FirmwareUnpackConfig
        | dict[str, Any],
    ] = Field(default_factory=dict)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    emulation: EmulationWorkflowConfig = Field(default_factory=EmulationWorkflowConfig)
    ablation: AblationConfig = Field(default_factory=AblationConfig)
    firmhive: FirmHiveConfig = Field(default_factory=FirmHiveConfig)
