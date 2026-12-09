from pathlib import Path

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.agent_core.firmware.tools.registry_action import RegistryActionTool
from auto_firm_agent.tools.registry import ToolRegistry


def build_registry_action_tools(registry: ToolRegistry, firmware_path: Path) -> list[RegistryActionTool]:
    worker_actions = registry.worker_action_names()
    if not worker_actions:
        return []
    return [RegistryActionTool(registry=registry, finding=_context_finding(firmware_path), allowed_actions=worker_actions)]


def _context_finding(firmware_path: Path) -> Finding:
    return Finding(
        id="FIRMHIVE-CONTEXT",
        type="firmware_context",
        severity="low",
        confidence="low",
        status="triage",
        affected_files=[firmware_path],
        entry_points=[],
        sinks=[],
        route=[firmware_path.as_posix()],
        root_cause="FirmHive worker context",
        external_trigger_evidence="FirmHive worker context",
        impact="FirmHive worker context",
        limitations=[],
        raw_evidence_refs=[],
    )
