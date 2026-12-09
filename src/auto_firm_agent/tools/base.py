from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from auto_firm_agent.inventory.models import Asset


class ToolResult(BaseModel):
    name: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    artifact: Path | None = None


class StaticEvidence(BaseModel):
    kind: str
    file: Path
    line: int = 0
    symbol: str | None = None
    evidence: str
    metadata: dict[str, object] = Field(default_factory=dict)


class StaticAnalysisResult(BaseModel):
    tool: str
    target: Path
    evidence: list[StaticEvidence] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    artifact: Path | None = None


class PreToolResult(BaseModel):
    tool: str
    summary: str = ""
    raw_knowledge: list[dict[str, object]] = Field(default_factory=list)
    firmware_structure: dict[str, object] = Field(default_factory=dict)
    external_entries: list[object] = Field(default_factory=list)
    protocol_facts: list[object] = Field(default_factory=list)
    connectivity_facts: list[object] = Field(default_factory=list)
    handoff_facts: list[object] = Field(default_factory=list)
    dataflow_facts: list[object] = Field(default_factory=list)
    artifact: Path | None = None


class InputPreparationResult(BaseModel):
    tool: str
    source: Path
    prepared_path: Path | None = None
    status: Literal["ready", "partial", "failed"]
    evidence: dict[str, object] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    artifact: Path | None = None


class AgentToolCard(BaseModel):
    name: str
    when_to_use: str
    input_schema: dict[str, object]
    guidance: str | None = None


class PreTool(Protocol):
    name: str
    capabilities: set[str]

    def run(self, firmware_path: Path, assets: list[Asset]) -> PreToolResult | dict[str, object]:
        ...


class StaticAnalyzer(Protocol):
    name: str
    capabilities: set[str]

    def supports(self, asset: Asset) -> bool:
        ...

    def analyze(self, asset: Asset) -> StaticAnalysisResult:
        ...


def observation(tool: str, payload: dict[str, object] | None = None, error: str | None = None) -> dict[str, object]:
    payload = payload or {}
    return {
        "tool": tool,
        "ok": error is None,
        "summary": _summarize(tool, payload, error),
        "payload": payload if error is None else {},
        "error": error,
    }


def _summarize(tool: str, payload: dict[str, object], error: str | None) -> str:
    if error:
        return f"{tool} failed: {error}"
    if "matches" in payload:
        return f"{tool} returned {len(payload['matches'])} matches"
    if "files" in payload:
        return f"{tool} returned {len(payload['files'])} files"
    if "content" in payload:
        return f"{tool} returned {len(str(payload['content']).splitlines())} lines of context"
    return f"{tool} completed"
