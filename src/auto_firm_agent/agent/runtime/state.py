from pathlib import Path

from auto_firm_agent.agent.runtime.context import FirmHiveRunContext
from auto_firm_agent.agent.runtime.kb.records import read_jsonl_records
from auto_firm_agent.agent.runtime.kb.builder import firm_kb_from_records
from auto_firm_agent.agent.runtime.kb.runtime_snapshot import load_runtime_kb_snapshot
from auto_firm_agent.agent.state.schema import FirmwareGraphState
from auto_firm_agent.agent.runtime.verification import (
    verification_payload,
)
from auto_firm_agent.agent.runtime.trace import build_agent_trace, firmhive_artifacts


def attach_runtime_inventory(state: FirmwareGraphState, context: FirmHiveRunContext) -> FirmwareGraphState:
    state.inventory = context.inventory
    return state


def build_firmhive_state(firmware_path: Path, firmhive_output: Path) -> FirmwareGraphState:
    snapshot = load_runtime_kb_snapshot(firmware_path, firmhive_output)
    kb_records = snapshot.kb_records
    verification_records = snapshot.verification_records
    findings = snapshot.findings
    state = FirmwareGraphState(firmware_path=firmware_path)
    state.findings = findings
    state.evidence_graph = snapshot.evidence_graph
    state.hypotheses = snapshot.hypotheses
    state.gap_tasks = snapshot.gap_tasks
    state.verification_results = [
        verification_payload(finding, verification_records)
        for finding in findings
        if verification_payload(finding, verification_records)
    ]
    state.firm_kb = firm_kb_from_records(firmware_path, findings, kb_records, verification_records)
    state.artifacts = firmhive_artifacts(firmhive_output)
    agent_tree = read_jsonl_records(firmhive_output / "agent_tree.jsonl")
    state.agent_trace = build_agent_trace(
        firmhive_output,
        findings,
        kb_records,
        verification_records,
        agent_tree,
        snapshot.finding_record_count,
    )
    state.firmhive_trace = {
        "runtime_model": "firmhive_source",
        "firmhive_output": firmhive_output.as_posix(),
        "agent_tree": agent_tree,
        "evidence_pipeline": {
            "fragments": snapshot.evidence_graph.fragment_count,
            "edges": snapshot.evidence_graph.edge_count,
            "hypotheses": len(snapshot.hypotheses),
            "gap_tasks": len(snapshot.gap_tasks),
        },
    }
    return state
