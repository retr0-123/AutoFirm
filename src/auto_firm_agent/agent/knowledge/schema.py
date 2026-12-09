from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


EvidenceStatus = Literal["proposed", "supported", "contradicted", "rejected", "superseded"]
EvidenceDecision = Literal["support", "refute", "reject", "supersede"]
RoleSource = Literal["explicit", "heuristic"]


class EvidenceRecordMetadata(BaseModel):
    record_id: str | None = None
    candidate_id: str | None = None
    chain_id: str | None = None
    source_finding_id: str | None = None
    supports: list[str] = Field(default_factory=list)
    refutes: list[str] = Field(default_factory=list)
    supersedes: list[str] = Field(default_factory=list)
    evidence_status: EvidenceStatus = "proposed"
    role_source: RoleSource | None = None
    derivation_rule: str | None = None
    run_id: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    parent_agent_id: str | None = None
    agent_log_dir: str | None = None
    task_id: str | None = None
    stage: str | None = None
    file_path: str | None = None


class FirmwareStructureKnowledge(BaseModel):
    filesystem_layout: dict[str, str] = Field(default_factory=dict)
    runtime_stack: list[str] = Field(default_factory=list)
    interesting_assets: list[str] = Field(default_factory=list)


class ExternalEntryKnowledge(EvidenceRecordMetadata):
    id: str
    kind: str
    asset: str
    handler: str | None = None
    auth: str = "unknown"
    reachable_from: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class VulnerabilityPointKnowledge(EvidenceRecordMetadata):
    id: str
    kind: str
    source_refs: list[str] = Field(default_factory=list)
    sink_refs: list[str] = Field(default_factory=list)
    path_hypothesis: str
    confidence: str = "low"
    needs: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class ChainabilityKnowledge(BaseModel):
    can_combine_with: list[str] | None = None
    reason: str | None = None


class ConfirmedFindingKnowledge(EvidenceRecordMetadata):
    id: str
    title: str
    asset: str | None = None
    vulnerability_refs: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    chainability: ChainabilityKnowledge = Field(default_factory=ChainabilityKnowledge)


class ProtocolFact(EvidenceRecordMetadata):
    id: str
    protocol: str
    endpoint: str
    evidence: list[str] = Field(default_factory=list)
    confidence: str = "medium"


class ConnectivityFact(EvidenceRecordMetadata):
    id: str
    source: str
    target: str
    relation: str
    evidence: list[str] = Field(default_factory=list)
    confidence: str = "medium"


class HandoffFact(EvidenceRecordMetadata):
    id: str
    source: str
    target: str
    channel: str = "unknown"
    source_kind: str | None = None
    target_kind: str | None = None
    parameter: str | None = None
    confidence: str = "low"
    evidence: list[str] = Field(default_factory=list)


class DataflowFact(EvidenceRecordMetadata):
    id: str
    source: dict[str, Any]
    sink: dict[str, Any]
    via: list[dict[str, Any]] = Field(default_factory=list)
    confidence: str = "medium"
    evidence: list[str] = Field(default_factory=list)


class VulnerabilityEffect(EvidenceRecordMetadata):
    id: str
    finding_id: str
    effect: str
    evidence: list[str] = Field(default_factory=list)
    confidence: str = "medium"


class EvidenceDecisionEvent(EvidenceRecordMetadata):
    id: str
    subject_record_id: str
    decision: EvidenceDecision
    related_record_ids: list[str] = Field(default_factory=list)
    reason: str | None = None


class InventoryLayer(BaseModel):
    filesystem_layout: dict[str, str] = Field(default_factory=dict)
    runtime_stack: list[str] = Field(default_factory=list)
    interesting_assets: list[str] = Field(default_factory=list)
    exploration_index: dict[str, dict[str, Any]] = Field(default_factory=dict)


class SurfaceLayer(BaseModel):
    external_entries: list[ExternalEntryKnowledge] = Field(default_factory=list)
    protocol_facts: list[ProtocolFact] = Field(default_factory=list)


class ConnectivityLayer(BaseModel):
    connectivity_facts: list[ConnectivityFact] = Field(default_factory=list)
    handoff_facts: list[HandoffFact] = Field(default_factory=list)


class DataflowLayer(BaseModel):
    dataflow_facts: list[DataflowFact] = Field(default_factory=list)


class VulnerabilityLayer(BaseModel):
    vulnerability_points: list[VulnerabilityPointKnowledge] = Field(default_factory=list)
    confirmed_findings: list[ConfirmedFindingKnowledge] = Field(default_factory=list)
    vulnerability_effects: list[VulnerabilityEffect] = Field(default_factory=list)


class AgentMemoryLayer(BaseModel):
    observations: list[dict[str, Any]] = Field(default_factory=list)
    decision_events: list[EvidenceDecisionEvent] = Field(default_factory=list)


class KnowledgePatch(BaseModel):
    firmware_structure: FirmwareStructureKnowledge | None = None
    external_entries: list[ExternalEntryKnowledge] = Field(default_factory=list)
    vulnerability_points: list[VulnerabilityPointKnowledge] = Field(default_factory=list)
    confirmed_findings: list[ConfirmedFindingKnowledge] = Field(default_factory=list)
    protocol_facts: list[ProtocolFact] = Field(default_factory=list)
    connectivity_facts: list[ConnectivityFact] = Field(default_factory=list)
    handoff_facts: list[HandoffFact] = Field(default_factory=list)
    dataflow_facts: list[DataflowFact] = Field(default_factory=list)
    vulnerability_effects: list[VulnerabilityEffect] = Field(default_factory=list)
    decision_events: list[EvidenceDecisionEvent] = Field(default_factory=list)
    agent_observations: list[dict[str, Any]] = Field(default_factory=list)


class FirmKnowledgeBase(BaseModel):
    firmware_root: Path
    layer_0_inventory: InventoryLayer = Field(default_factory=InventoryLayer)
    layer_1_surface: SurfaceLayer = Field(default_factory=SurfaceLayer)
    layer_2_connectivity: ConnectivityLayer = Field(default_factory=ConnectivityLayer)
    layer_3_dataflow: DataflowLayer = Field(default_factory=DataflowLayer)
    layer_4_vulnerability: VulnerabilityLayer = Field(default_factory=VulnerabilityLayer)
    layer_5_agent_memory: AgentMemoryLayer = Field(default_factory=AgentMemoryLayer)

    @property
    def firmware_structure(self) -> FirmwareStructureKnowledge:
        return FirmwareStructureKnowledge(
            filesystem_layout=self.layer_0_inventory.filesystem_layout,
            runtime_stack=self.layer_0_inventory.runtime_stack,
            interesting_assets=self.layer_0_inventory.interesting_assets,
        )

    @property
    def external_entries(self) -> list[ExternalEntryKnowledge]:
        return self.layer_1_surface.external_entries

    @property
    def potential_vulnerability_points(self) -> list[VulnerabilityPointKnowledge]:
        return self.layer_4_vulnerability.vulnerability_points

    @property
    def confirmed_or_triaged_findings(self) -> list[ConfirmedFindingKnowledge]:
        return self.layer_4_vulnerability.confirmed_findings

    def apply_patch(self, patch: KnowledgePatch) -> None:
        from auto_firm_agent.agent.knowledge.patch import apply_knowledge_patch

        apply_knowledge_patch(self, patch)

    def query_relevant(
        self,
        paths: list[Path] | None = None,
        finding_ids: list[str] | None = None,
        *,
        agent_context: dict[str, Any] | None = None,
        top_k: int | None = None,
        token_budget: int | None = None,
    ) -> dict[str, Any]:
        from auto_firm_agent.agent.knowledge.query import query_firm_kb

        return query_firm_kb(
            self,
            paths=paths,
            finding_ids=finding_ids,
            agent_context=agent_context,
            top_k=top_k,
            token_budget=token_budget,
        )
