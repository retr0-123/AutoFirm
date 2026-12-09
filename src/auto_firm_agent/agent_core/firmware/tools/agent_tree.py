"""
Agent tree query tool for cross-agent visibility.
"""
import json
from pathlib import Path
from typing import Any, Dict

from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext


class QueryAgentTreeTool(ExecutableTool):
    name = "QueryAgentTree"
    description = "Returns a compact FirmHive agent tree view for the current agent. Set include_agents=true only when a bounded global view is needed."
    parameters: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "include_agents": {
                "type": "boolean",
                "description": "Whether to include a bounded list of known agents. Defaults to false to keep runtime token cost low.",
                "default": False,
            },
            "max_agents": {
                "type": "integer",
                "description": "Maximum number of known agents to return when include_agents is true.",
                "default": 50,
            },
        },
        "required": [],
    }

    def __init__(self, context: FlexibleContext):
        super().__init__(context)

    def execute(self, include_agents: bool = False, max_agents: int = 50) -> Dict[str, Any]:
        nodes = _load_agent_tree(self.context.get("agent_tree_path"))
        current_agent_id = self.context.get("agent_id")
        current = nodes.get(current_agent_id) if current_agent_id else None
        parent = nodes.get(current.get("parent_agent_id")) if current else None
        children = [node for node in nodes.values() if node.get("parent_agent_id") == current_agent_id]
        result = {
            "enabled": bool(self.context.get("agent_tree_enabled")),
            "current_agent": current,
            "parent_agent": parent,
            "children": children,
            "agent_count": len(nodes),
        }
        if include_agents:
            limit = _positive_int(max_agents, 50)
            agents = list(nodes.values())[:limit]
            result["agents"] = agents
            result["agents_truncated"] = len(nodes) > len(agents)
        return result


def _positive_int(value: object, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _load_agent_tree(agent_tree_path: object) -> dict[str, dict[str, Any]]:
    if not agent_tree_path:
        return {}
    path = Path(str(agent_tree_path))
    if not path.exists():
        return {}

    nodes: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            node = json.loads(line)
        except json.JSONDecodeError:
            continue
        agent_id = node.get("agent_id")
        if isinstance(agent_id, str) and agent_id:
            nodes[agent_id] = node
    return nodes
