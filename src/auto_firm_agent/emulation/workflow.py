import json
import tempfile
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.orchestration.setup import prepare_scan_input, prepare_scan_tools
from auto_firm_agent.agent.runtime.master_config import llm_overrides
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.emulation.agents import AgentFactory, default_agent_factory, run_emulation_agent
from auto_firm_agent.emulation.delegation import (
    EmulationTaskDelegatorTool,
    EmulationTaskRunner,
    ParallelEmulationTaskDelegatorTool,
)
from auto_firm_agent.emulation.discovery import discover_emulation_targets, preflight_emulation_target
from auto_firm_agent.emulation.models import EmulationAgentRecord, EmulationPreflight, EmulationTarget, EmulationWorkflowResult
from auto_firm_agent.emulation.tools import EmulationEvidenceTool, EmulationInventoryTool
from auto_firm_agent.inventory.scanner import InventoryScanner
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def run_emulation_workflow(
    firmware_path: Path,
    config: AppConfig,
    workspace: Workspace,
    *,
    registry: ToolRegistry | None = None,
    agent_factory: AgentFactory | None = None,
) -> EmulationWorkflowResult:
    registry = prepare_scan_tools(config, workspace, registry)
    rootfs = prepare_scan_input(firmware_path, workspace, registry).resolve()
    emulation_root = workspace.artifacts_dir / "emulation" / "runs"
    emulation_root.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="run-", dir=emulation_root))
    evidence_dir = run_dir / "evidence"
    attempts_dir = run_dir / "attempts"
    manifest = run_dir / "manifest.json"
    inventory = InventoryScanner(config.scan.max_file_size_mb).scan(rootfs)
    targets = discover_emulation_targets(rootfs, inventory.assets, config.emulation.max_targets)
    preflight = [
        preflight_emulation_target(rootfs, target)
        if config.emulation.qemu_commands.get(target.architecture)
        else EmulationPreflight(
            target=target.path,
            status="unsupported_backend",
            limitations=[f"No QEMU command is configured for architecture {target.architecture}."],
        )
        for target in targets
    ]
    runnable_targets = [
        target
        for target, result in zip(targets, preflight)
        if result.status in {"ready", "static"}
    ]
    context = _workflow_context(rootfs, run_dir, config)
    factory = agent_factory or default_agent_factory
    master_context = context.child_context(
        stage="orchestrating",
        user_input=config.emulation.user_input,
        root_goal_summary=config.emulation.user_input[:800],
        agent_instance_name="EmulationMasterAgent",
    )
    task_runner = EmulationTaskRunner(
        rootfs=rootfs,
        targets=runnable_targets,
        qemu_commands=config.emulation.qemu_commands,
        timeout_seconds=config.emulation.timeout_seconds,
        evidence_dir=evidence_dir,
        attempts_dir=attempts_dir,
        sandbox_command=config.emulation.sandbox_command,
        context=master_context,
        agent_factory=factory,
        max_iterations=config.emulation.max_iterations_per_agent,
        user_input=config.emulation.user_input,
    )
    inventory_tool = EmulationInventoryTool(targets, preflight, context=master_context)
    evidence_tool = EmulationEvidenceTool(evidence_dir, preflight, context=master_context)
    delegate_tool = EmulationTaskDelegatorTool(task_runner, context=master_context)
    parallel_delegate_tool = ParallelEmulationTaskDelegatorTool(task_runner, context=master_context)
    master_record = run_emulation_agent(
        factory,
        "master",
        master_context,
        [inventory_tool, delegate_tool, parallel_delegate_tool, evidence_tool],
        config.emulation.max_iterations_per_agent,
        config.emulation.user_input,
        name="EmulationMasterAgent",
        task=config.emulation.user_input,
    )
    _require_tool_use(master_record, inventory_tool.used, "list_emulation_targets")
    _require_tool_use(master_record, evidence_tool.used, "read_emulation_evidence")
    if runnable_targets and not task_runner.records and master_record.status == "completed":
        master_record.status = "incomplete"
        master_record.error = "master agent finished without delegating a runnable emulation task"
    records = [master_record, *task_runner.records]

    evidence = _read_evidence(evidence_dir)
    status = _workflow_status(targets, runnable_targets, records, evidence)
    limitations = [item for result in preflight for item in result.limitations]
    if not targets:
        limitations.append("No supported executable ELF targets were discovered.")
    result = EmulationWorkflowResult(
        status=status,
        rootfs=rootfs,
        user_input=config.emulation.user_input,
        targets=targets,
        preflight=preflight,
        agents=records,
        evidence=evidence,
        limitations=limitations,
        manifest=manifest,
    )
    manifest.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return result


def _workflow_context(rootfs: Path, run_dir: Path, config: AppConfig) -> FlexibleContext:
    return FlexibleContext(
        base_path=rootfs.as_posix(),
        current_dir=rootfs.as_posix(),
        output=run_dir.as_posix(),
        agent_log_dir=(run_dir / "agent-logs").as_posix(),
        root_goal_summary=config.emulation.user_input,
        user_input=config.emulation.user_input,
        llm_overrides=llm_overrides(config),
        max_format_errors=config.firmhive.max_format_errors,
        max_tool_usage_errors=config.firmhive.max_tool_usage_errors,
        max_parallel_tasks_per_delegation=config.firmhive.max_parallel_tasks_per_delegation,
        history_tool_keep_chars=config.firmhive.history_tool_keep_chars,
        history_keep_last_n=config.firmhive.history_keep_last_n,
    )


def _read_evidence(evidence_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not evidence_dir.is_dir():
        return records
    for path in sorted(evidence_dir.glob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _workflow_status(
    targets: list[EmulationTarget],
    runnable_targets: list[EmulationTarget],
    agents: list[EmulationAgentRecord],
    evidence: list[dict[str, Any]],
) -> str:
    if not targets:
        return "no_targets"
    if not runnable_targets:
        return "unsupported_targets"
    master = next((record for record in agents if record.role == "master"), None)
    if master is None or master.status == "failed":
        return "failed"
    probes = [record for record in agents if record.role == "probe"]
    if master.status != "completed" or not probes or any(record.status != "completed" for record in probes):
        return "partial"
    successful_targets = {
        str(record.get("target", {}).get("relative_path", ""))
        for record in evidence
        if isinstance(record.get("target"), dict) and _probe_completed(record)
    }
    return "completed" if all(record.target in successful_targets for record in probes) else "partial"


def _probe_completed(record: dict[str, Any]) -> bool:
    result = record.get("result")
    if _probe_result_completed(result):
        return True
    attempts = record.get("attempts")
    if isinstance(attempts, list):
        return any(
            isinstance(attempt, dict) and _probe_result_completed(attempt.get("result"))
            for attempt in attempts
        )
    return False


def _probe_result_completed(result: Any) -> bool:
    if not isinstance(result, dict) or result.get("ok") is not True:
        return False
    payload = result.get("payload")
    return isinstance(payload, dict) and payload.get("status") == "completed"


def _require_tool_use(record: EmulationAgentRecord, used: bool, tool_name: str) -> None:
    if record.status == "completed" and not used:
        record.status = "incomplete"
        record.error = f"{record.role} agent finished without using {tool_name}"
