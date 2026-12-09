from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


EvidenceFragmentKind = Literal[
    "source",
    "route",
    "guard",
    "sink",
    "impact",
    "handoff",
    "refutation",
]
EvidenceFragmentStatus = Literal["active", "merged", "superseded", "refuted", "deferred"]


class EvidenceFragment(BaseModel):
    fragment_id: str
    kind: EvidenceFragmentKind
    claim: str
    artifact: str
    lines: str | None = None
    quote: str | None = None
    identifiers: list[str] = Field(default_factory=list)
    candidate_ids: list[str] = Field(default_factory=list)
    chain_ids: list[str] = Field(default_factory=list)
    producer_record_id: str | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)
    status: EvidenceFragmentStatus = "active"


class EvidenceEdge(BaseModel):
    edge_id: str
    source: str
    target: str
    relation: str
    artifact: str
    fragment_ids: list[str] = Field(default_factory=list)
    candidate_ids: list[str] = Field(default_factory=list)
    confidence: str = "medium"


class EvidenceGraph(BaseModel):
    fragments: list[EvidenceFragment] = Field(default_factory=list)
    edges: list[EvidenceEdge] = Field(default_factory=list)

    @property
    def fragment_count(self) -> int:
        return len(self.fragments)

    @property
    def edge_count(self) -> int:
        return len(self.edges)
