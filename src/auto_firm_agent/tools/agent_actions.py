from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.query import FirmKbQueryAgent
from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.tools.base import AgentToolCard


def kb_query_action_result(kb: FirmKnowledgeBase | None, finding: Finding, action: dict[str, object]) -> dict[str, object]:
    paths = [Path(str(path)) for path in action.get("paths", finding.affected_files) if path]
    finding_ids = [str(finding_id) for finding_id in action.get("finding_ids", [finding.id]) if finding_id]
    payload = FirmKbQueryAgent(kb).query(paths=paths, finding_ids=finding_ids) if kb is not None else {}
    return {"tool": "kb_query", "ok": True, "summary": "kb_query returned relevant knowledge", "payload": payload, "error": None}


def kb_query_tool_card() -> AgentToolCard:
    return AgentToolCard(
        name="kb_query",
        when_to_use="Use before new inspection when paths or finding ids may already have FirmKB evidence from prescan or workers.",
        input_schema={"action": "kb_query", "paths": ["/path/to/file"], "finding_ids": ["FIND-001"]},
        guidance="Query by concrete paths or finding ids, then use returned facts to choose the next verifier or inspection tool.",
    )


def unauthorized_agent_action_result(action_name: str) -> dict[str, Any]:
    return {
        "tool": action_name,
        "ok": False,
        "summary": f"{action_name} is not authorized for this worker",
        "payload": {},
        "error": "unauthorized_tool",
    }
