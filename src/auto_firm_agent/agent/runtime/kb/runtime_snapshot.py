from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.runtime.kb.findings import finding_from_firmhive_record, is_vulnerability_report
from auto_firm_agent.agent.runtime.kb.records import read_jsonl_records
from auto_firm_agent.agent.runtime.evidence.graph import build_evidence_graph
from auto_firm_agent.agent.runtime.evidence.schema import EvidenceGraph
from auto_firm_agent.agent.runtime.hypotheses.consolidator import consolidate_hypotheses
from auto_firm_agent.agent.runtime.hypotheses.gap_queue import build_gap_queue
from auto_firm_agent.agent.runtime.hypotheses.solver import DeterministicGapSolver
from auto_firm_agent.agent.runtime.hypotheses.schema import GapTask, Hypothesis
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.agent_core.firmware.utils.final_findings import collect_finish_finding_records


@dataclass(frozen=True)
class FirmHiveRuntimeKbSnapshot:
    kb_records: list[dict[str, Any]]
    verification_records: list[dict[str, Any]]
    finding_records: list[dict[str, Any]]
    findings: list[Finding]
    evidence_graph: EvidenceGraph
    hypotheses: list[Hypothesis]
    gap_tasks: list[GapTask]

    @property
    def finding_record_count(self) -> int:
        return len(self.finding_records)


def load_runtime_kb_snapshot(firmware_path: Path, firmhive_output: Path) -> FirmHiveRuntimeKbSnapshot:
    kb_records = read_jsonl_records(firmhive_output / "knowledge_base.jsonl")
    verification_records = read_jsonl_records(firmhive_output / "verification_results.jsonl")
    finding_records = [record for record in kb_records if is_vulnerability_report(record)]
    if not finding_records and not (firmhive_output / "knowledge_base.jsonl").exists():
        finding_records = [
            record
            for record in collect_finish_finding_records(firmhive_output)
            if is_vulnerability_report(record)
        ]
    findings = [
        finding_from_firmhive_record(index, record, firmware_path, verification_records)
        for index, record in enumerate(finding_records, start=1)
    ]
    evidence_graph = build_evidence_graph(kb_records or finding_records)
    consolidation = consolidate_hypotheses(evidence_graph)
    initial_gap_queue = build_gap_queue(consolidation.hypotheses)
    solver = DeterministicGapSolver(evidence_graph)
    hypotheses, gap_tasks = solver.solve_queue(
        consolidation.hypotheses,
        initial_gap_queue.tasks(),
    )
    return FirmHiveRuntimeKbSnapshot(
        kb_records=kb_records,
        verification_records=verification_records,
        finding_records=finding_records,
        findings=findings,
        evidence_graph=evidence_graph,
        hypotheses=hypotheses,
        gap_tasks=gap_tasks,
    )
