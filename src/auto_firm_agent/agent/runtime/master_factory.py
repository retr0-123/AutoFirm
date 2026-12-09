from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.kb.hypothesis_candidates import hypothesis_verification_candidates
from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter
from auto_firm_agent.agent.runtime.master_config import build_master_agent_kwargs, llm_overrides
from auto_firm_agent.agent.runtime.worker_tools import build_registry_action_tools
from auto_firm_agent.agent_core.core.builder import build_agent
from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.registry import ToolRegistry


@dataclass(frozen=True)
class FirmHiveRuntimeComponents:
    analysis: Any
    verification: FirmwareVerificationRunner
    reporter: FirmHiveLegacyReporter


def build_master_agent(
    config: AppConfig,
    firmware_path: Path,
    output_dir: Path,
    tool_registry: ToolRegistry,
    firm_kb: Any,
    extra_worker_tools: list[Any],
):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent

    return FirmwareMasterAgent(**build_master_agent_kwargs(
        config,
        firmware_path,
        output_dir,
        tool_registry,
        firm_kb,
        extra_worker_tools,
    ))


def build_runtime_master_agent(
    config: AppConfig,
    firmware_path: Path,
    output_dir: Path,
    registry: ToolRegistry,
    firm_kb: FirmKnowledgeBase,
) -> Any:
    return build_master_agent(
        config,
        firmware_path,
        output_dir,
        registry,
        firm_kb,
        build_registry_action_tools(registry, firmware_path),
    )


def build_runtime_components(
    config: AppConfig,
    firmware_path: Path,
    output_dir: Path,
    registry: ToolRegistry,
    firm_kb: FirmKnowledgeBase,
) -> FirmHiveRuntimeComponents:
    analysis = build_runtime_master_agent(config, firmware_path, output_dir, registry, firm_kb)
    reporter = FirmHiveLegacyReporter(
        output_dir=output_dir.as_posix(),
        knowledge_mode=config.ablation.knowledge_mode,
        llm_overrides=llm_overrides(config),
    )
    verification = FirmwareVerificationRunner(
        output_dir=output_dir.as_posix(),
        context=analysis.context,
        max_findings=config.firmhive.verification_max_findings,
        batch_size=config.firmhive.verification_batch_size,
        max_levels=config.firmhive.verification_max_levels,
        max_iterations=config.firmhive.verification_max_iterations,
        build_agent=lambda agent_config, context: build_agent(agent_config, context=context),
        token_usage=reporter.calculate_token_usage,
        hypothesis_candidate_selector=lambda records, output_dir: hypothesis_verification_candidates(
            records,
            output_dir,
            max_findings=config.firmhive.verification_max_findings,
        ),
    )
    return FirmHiveRuntimeComponents(
        analysis=analysis,
        verification=verification,
        reporter=reporter,
    )
