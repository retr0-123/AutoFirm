from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


HypothesisStatus = Literal["open", "confirmed", "probable", "potential", "rejected", "deferred"]
SupportLevel = Literal["yes", "partial", "no", "unknown", "not_applicable"]


class Hypothesis(BaseModel):
    hypothesis_id: str
    claim: str
    firmware_id: str | None = None
    artifact: str
    vulnerability_type: str
    impact_class: str
    dedup_key: str
    candidate_ids: list[str] = Field(default_factory=list)
    chain_ids: list[str] = Field(default_factory=list)
    source_fragment_ids: list[str] = Field(default_factory=list)
    route_fragment_ids: list[str] = Field(default_factory=list)
    sink_fragment_ids: list[str] = Field(default_factory=list)
    impact_fragment_ids: list[str] = Field(default_factory=list)
    guard_fragment_ids: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    status: HypothesisStatus = "open"
    report_eligible: bool = False


class VerifierChecklist(BaseModel):
    artifact_correct: SupportLevel = "unknown"
    source_controlled: SupportLevel = "unknown"
    chain_complete: SupportLevel = "unknown"
    security_impact: SupportLevel = "unknown"


class VerifierVerdict(BaseModel):
    hypothesis_id: str
    checklist: VerifierChecklist
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)


class GapTask(BaseModel):
    gap_id: str
    gap_kind: str
    artifact: str
    identifiers: list[str] = Field(default_factory=list)
    hypothesis_ids: list[str] = Field(default_factory=list)
    status: Literal["pending", "active", "resolved", "refuted"] = "pending"
