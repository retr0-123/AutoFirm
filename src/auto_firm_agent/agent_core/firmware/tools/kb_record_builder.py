from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import (
    ConfirmedFindingKnowledge,
    ConnectivityFact,
    DataflowFact,
    EvidenceDecisionEvent,
    ExternalEntryKnowledge,
    FirmKnowledgeBase,
    FirmwareStructureKnowledge,
    HandoffFact,
    KnowledgePatch,
    ProtocolFact,
    VulnerabilityEffect,
    VulnerabilityPointKnowledge,
)
from auto_firm_agent.agent_core.firmware.tools.kb_normalize import layered_models_from_finding


def kb_from_records(firmware_root: Path, records: list[dict[str, Any]]) -> FirmKnowledgeBase:
    kb = FirmKnowledgeBase(firmware_root=firmware_root)
    structure: FirmwareStructureKnowledge | None = None
    external_entries: list[ExternalEntryKnowledge] = []
    protocol_facts: list[ProtocolFact] = []
    connectivity_facts: list[ConnectivityFact] = []
    handoffs: list[HandoffFact] = []
    dataflows: list[DataflowFact] = []
    vulnerability_points: list[VulnerabilityPointKnowledge] = []
    confirmed_findings: list[ConfirmedFindingKnowledge] = []
    vulnerability_effects: list[VulnerabilityEffect] = []
    decision_events: list[EvidenceDecisionEvent] = []
    observations: list[dict[str, Any]] = []
    for record in records:
        record_type = record.get("record_type")
        if record_type == "firmware_structure":
            structure = FirmwareStructureKnowledge.model_validate(record)
        elif record_type == "external_entry":
            external_entries.append(ExternalEntryKnowledge.model_validate(record))
        elif record_type == "protocol_fact":
            protocol_facts.append(ProtocolFact.model_validate(record))
        elif record_type == "connectivity_fact":
            connectivity_facts.append(ConnectivityFact.model_validate(record))
        elif record_type == "handoff_fact":
            handoffs.append(HandoffFact.model_validate(record))
        elif record_type == "dataflow_fact":
            dataflows.append(DataflowFact.model_validate(record))
        elif record_type == "vulnerability_point":
            vulnerability_points.append(VulnerabilityPointKnowledge.model_validate(record))
        elif record_type == "confirmed_finding":
            confirmed_findings.append(ConfirmedFindingKnowledge.model_validate(record))
        elif record_type == "vulnerability_effect":
            vulnerability_effects.append(VulnerabilityEffect.model_validate(record))
        elif record_type == "evidence_decision":
            decision_events.append(EvidenceDecisionEvent.model_validate(record))
        elif record_type == "agent_observation":
            observations.append({key: value for key, value in record.items() if key != "record_type"})
        elif record_type == "flat_observation" and isinstance(record.get("finding"), dict):
            finding = record["finding"]
            derived = layered_models_from_finding(finding)
            handoffs.extend(derived["handoffs"])
            dataflows.extend(derived["dataflows"])
            vulnerability_effects.extend(derived["vulnerability_effects"])
            decision_events.extend(derived["decision_events"])
            observations.append({key: value for key, value in record.items() if key != "record_type"})
        else:
            derived = layered_models_from_finding(record)
            handoffs.extend(derived["handoffs"])
            dataflows.extend(derived["dataflows"])
            vulnerability_effects.extend(derived["vulnerability_effects"])
            decision_events.extend(derived["decision_events"])
            observations.append({"kind": "firmhive_kb_record", "record": record})
    kb.apply_patch(KnowledgePatch(
        firmware_structure=structure,
        external_entries=external_entries,
        protocol_facts=protocol_facts,
        connectivity_facts=connectivity_facts,
        handoff_facts=handoffs,
        dataflow_facts=dataflows,
        vulnerability_points=vulnerability_points,
        confirmed_findings=confirmed_findings,
        vulnerability_effects=vulnerability_effects,
        decision_events=decision_events,
        agent_observations=observations,
    ))
    return kb
