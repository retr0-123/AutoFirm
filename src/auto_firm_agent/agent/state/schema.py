from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.evidence.schema import EvidenceGraph
from auto_firm_agent.agent.runtime.hypotheses.schema import GapTask, Hypothesis
from auto_firm_agent.agent.state.defaults import ensure_graph_state_defaults
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.inventory.models import Inventory


class FirmwareGraphState(BaseModel):
    firmware_path: Path
    inventory: Inventory | None = None
    findings: list[Finding] = Field(default_factory=list)
    firm_kb: FirmKnowledgeBase | None = None
    agent_trace: dict[str, Any] = Field(default_factory=dict)
    firmhive_trace: dict[str, Any] = Field(default_factory=dict)
    verification_results: list[dict[str, Any]] = Field(default_factory=list)
    evidence_graph: EvidenceGraph = Field(default_factory=EvidenceGraph)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    gap_tasks: list[GapTask] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        ensure_graph_state_defaults(self)
