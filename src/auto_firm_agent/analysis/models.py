from pathlib import Path

from pydantic import BaseModel, Field


class EntryPoint(BaseModel):
    id: str
    kind: str
    file: Path
    evidence: str
    external_input: list[str] = Field(default_factory=list)


class Sink(BaseModel):
    id: str
    kind: str
    file: Path
    line: int
    evidence: str


class Candidate(BaseModel):
    id: str
    kind: str
    entry: EntryPoint | None
    sink: Sink
    route: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    type: str
    severity: str
    confidence: str
    status: str
    chain_status: str = "incomplete"
    full_chain: bool = False
    affected_files: list[Path]
    entry_points: list[EntryPoint]
    sinks: list[Sink]
    route: list[str]
    root_cause: str
    external_trigger_evidence: str
    impact: str
    poc: str | None = None
    limitations: list[str] = Field(default_factory=list)
    raw_evidence_refs: list[str] = Field(default_factory=list)
    cluster_id: str | None = None
    duplicate_of: str | None = None
    duplicate_count: int = 0
