from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import ConfirmedFindingKnowledge, FirmKnowledgeBase, KnowledgePatch, VulnerabilityEffect
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.agent_core.firmware.tools.kb_record_builder import kb_from_records


def firm_kb_from_records(
    firmware_path: Path,
    findings: list[Finding],
    kb_records: list[dict[str, Any]],
    verification_records: list[dict[str, Any]],
) -> FirmKnowledgeBase:
    kb = kb_from_records(firmware_path, kb_records)
    effects = [
        VulnerabilityEffect(
            id=f"{finding.id}-effect",
            finding_id=finding.id,
            effect=finding.impact,
            evidence=finding.raw_evidence_refs,
            confidence=finding.confidence,
        )
        for finding in findings
    ]
    confirmed = [
        ConfirmedFindingKnowledge(
            id=finding.id,
            title=finding.root_cause,
            asset=finding.affected_files[0].as_posix() if finding.affected_files else None,
            evidence=finding.raw_evidence_refs,
        )
        for finding in findings
        if finding.status == "confirmed"
    ]
    kb.apply_patch(KnowledgePatch(
        vulnerability_effects=effects,
        confirmed_findings=confirmed,
        agent_observations=[
            {"kind": "firmhive_verification_record", "record": record} for record in verification_records
        ],
    ))
    return kb
