from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.exploration import (
    select_initial_delegation_targets,
    summarize_exploration_index,
)
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.registry import ToolRegistry

DEFAULT_USER_INPUT = (
    "Analyze the firmware for complete exploitable attack chains from untrusted input "
    "to dangerous operations. Report only findings supported by concrete evidence."
)


def build_master_agent_kwargs(
    config: AppConfig,
    firmware_path: Path,
    output_dir: Path,
    tool_registry: ToolRegistry,
    firm_kb: FirmKnowledgeBase,
    extra_worker_tools: list[Any],
) -> dict[str, Any]:
    runtime_exploration_index = runtime_exploration_index_from_kb(firm_kb)
    return {
        "firmware_root_path": firmware_path.as_posix(),
        "output_dir": output_dir.as_posix(),
        "user_input": config.firmhive.user_input or DEFAULT_USER_INPUT,
        "max_levels_for_blueprint": config.firmhive.max_levels,
        "max_iterations_per_agent": config.firmhive.max_iterations,
        "subagent_max_iterations": config.firmhive.subagent_max_iterations,
        "max_parallel_tasks_per_delegation": config.firmhive.max_parallel_tasks_per_delegation,
        "max_shell_output_chars": config.firmhive.max_shell_output_chars,
        "history_tool_keep_chars": config.firmhive.history_tool_keep_chars,
        "history_keep_last_n": config.firmhive.history_keep_last_n,
        "max_format_errors": config.firmhive.max_format_errors,
        "max_tool_usage_errors": config.firmhive.max_tool_usage_errors,
        "tool_cache_enabled": config.firmhive.tool_cache_enabled,
        "hypothesis_verification": config.firmhive.hypothesis_verification,
        "kb_query_top_k": config.firmhive.kb_query_top_k,
        "kb_query_token_budget": config.firmhive.kb_query_token_budget,
        "extra_worker_tools": extra_worker_tools,
        "llm_overrides": llm_overrides(config),
        "agent_tree_query": config.firmhive.agent_tree_query,
        "knowledge_mode": config.ablation.knowledge_mode,
        "tree_aware_retrieval": config.ablation.tree_aware_retrieval,
        "runtime_inventory_summary": runtime_inventory_summary(firm_kb),
        "runtime_exploration_index": runtime_exploration_index,
        "runtime_exploration_summary": summarize_exploration_index(runtime_exploration_index),
        "runtime_initial_targets": select_initial_delegation_targets(
            runtime_exploration_index,
            config.firmhive.max_parallel_tasks_per_delegation,
        ),
    }


def llm_overrides(config: AppConfig) -> dict[str, Any]:
    overrides = {
        "base_url": config.llm.base_url,
        "api_key": config.llm.api_key,
        "model": config.llm.model,
        "temperature": config.llm.temperature,
        "seed": config.llm.seed,
        "timeout_seconds": config.llm.timeout_seconds,
        "reasoning_enabled": config.llm.reasoning_enabled,
        "structured_output_enabled": config.llm.structured_output_enabled,
        "request_cache_enabled": config.llm.request_cache_enabled,
        "circuit_breaker_cooldown_seconds": config.llm.circuit_breaker_cooldown_seconds,
        "budget_usd": config.llm.budget_usd,
        "budget_max_output_tokens": config.llm.budget_max_output_tokens,
        "budget_reservation_ttl_seconds": config.llm.budget_reservation_ttl_seconds,
    }
    if config.llm.request_cache_dir is not None:
        overrides["request_cache_dir"] = config.llm.request_cache_dir.as_posix()
    if config.llm.budget_price_table is not None:
        overrides["budget_price_table"] = config.llm.budget_price_table.as_posix()
    if config.llm.token_usage_path is not None:
        overrides["token_usage_path"] = config.llm.token_usage_path.as_posix()
    if config.llm.token_run_id:
        overrides["token_run_id"] = config.llm.token_run_id
    return overrides


def runtime_exploration_index_from_kb(firm_kb: FirmKnowledgeBase) -> dict[str, dict[str, Any]]:
    value = firm_kb.layer_0_inventory.exploration_index
    if not isinstance(value, dict):
        return {}
    return {
        str(path): record
        for path, record in value.items()
        if isinstance(record, dict)
    }


def runtime_inventory_summary(firm_kb: FirmKnowledgeBase, max_assets: int = 24) -> str:
    inventory = firm_kb.layer_0_inventory
    if not inventory.filesystem_layout and not inventory.interesting_assets:
        return ""

    lines = [
        "Runtime prescan inventory is already available; do not spend initial turns rediscovering it.",
    ]
    for key in ("asset_count", "top_level_dirs", "top_level_files", "asset_kinds"):
        value = inventory.filesystem_layout.get(key)
        if value:
            lines.append(f"- {key}: {value}")
    if inventory.interesting_assets:
        assets = inventory.interesting_assets[:max_assets]
        lines.append("- interesting_assets:")
        lines.extend(f"  - {asset}" for asset in assets)
        omitted = len(inventory.interesting_assets) - len(assets)
        if omitted > 0:
            lines.append(f"  - ... {omitted} more")
    return "\n".join(lines)
