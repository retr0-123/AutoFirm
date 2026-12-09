from __future__ import annotations

from pathlib import Path
from auto_firm_agent.agent.state.schema import FirmwareGraphState
from auto_firm_agent.agent.orchestration.result import ScanResult, build_scan_result


def build_llm_scan_result(graph_state: FirmwareGraphState, reports_dir: Path) -> ScanResult:
    artifacts = [
        "artifacts/inventory.json",
        "artifacts/evidence.json",
        *graph_state.artifacts,
    ]
    return build_scan_result(
        graph_state.findings,
        reports_dir,
        inventory=graph_state.inventory,
        artifacts=artifacts,
        limitations=graph_state.limitations,
        agent=graph_state.agent_trace,
        ida_targets=[],
    )
