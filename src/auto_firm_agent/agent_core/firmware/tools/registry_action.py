import json
from typing import Any

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.tools.registry import ToolRegistry


class RegistryActionTool(ExecutableTool):
    name = "registry_action"
    description = "Execute an authorized registry action for the current firmware finding."
    parameters = {
        "type": "object",
        "properties": {
            "action": {"type": "string", "description": "Registry action name to execute."},
        },
        "required": ["action"],
        "additionalProperties": True,
    }

    def __init__(
        self,
        registry: ToolRegistry,
        finding: Finding,
        allowed_actions: set[str] | None = None,
        context: FlexibleContext | None = None,
    ) -> None:
        super().__init__(context=context)
        self.registry = registry
        self.finding = finding
        self.allowed_actions = allowed_actions

    def format_for_prompt(self) -> str:
        cards = self.registry.agent_tool_cards(self.allowed_actions)
        actions = [card.model_dump(mode="json") for card in cards]
        schema = json.dumps(self.parameters, indent=2, ensure_ascii=False)
        action_docs = json.dumps(actions, indent=2, ensure_ascii=False)
        return f"Tool: {self.name}\nDescription: {self.description}\nParameters: {schema}\nAvailable registry actions: {action_docs}"

    def execute(self, **kwargs: Any) -> str:
        action = dict(kwargs)
        result = self.registry.execute_agent_action(self.finding, action, allowed_actions=self.allowed_actions)
        return json.dumps(result, ensure_ascii=False, default=str)
