from collections.abc import Callable
from typing import Any

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import AgentToolCard, PreTool, StaticAnalyzer
from auto_firm_agent.tools.agent_actions import (
    kb_query_action_result,
    kb_query_tool_card,
    unauthorized_agent_action_result,
)
from auto_firm_agent.tools.specs import ToolPluginSpec

AgentActionHandler = Callable[[Finding, dict[str, object]], dict[str, object]]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Any] = {}
        self._capabilities: dict[str, set[str]] = {}
        self._specs: dict[str, ToolPluginSpec] = {}
        self._agent_action_owners: dict[str, str] = {}
        self._agent_action_handlers: dict[str, AgentActionHandler] = {}
        self._kb: FirmKnowledgeBase | None = None

    @classmethod
    def from_config(cls, config: AppConfig) -> "ToolRegistry":
        from auto_firm_agent.tools.registry_factory import build_tool_registry_from_config

        return build_tool_registry_from_config(config)

    def register(self, name: str, tool: Any, capabilities: set[str] | None = None) -> None:
        self._tools[name] = tool
        self._capabilities[name] = capabilities or set(getattr(tool, "capabilities", set()))
        handlers = getattr(tool, "agent_action_handlers", {})
        self._agent_action_handlers.update(handlers)
        for action_name in handlers:
            self._agent_action_owners[action_name] = name

    def register_spec(self, spec: ToolPluginSpec, config: Any) -> Any:
        if spec.disabled_by_ablation(config):
            return None
        tool = spec.build(config)
        capabilities = spec.capabilities or set(getattr(tool, "capabilities", set()))
        self.register(spec.name, tool, capabilities)
        self._specs[spec.name] = spec
        return tool

    def register_kb(self, kb: FirmKnowledgeBase) -> None:
        self._kb = kb
        self._agent_action_handlers["kb_query"] = self._kb_query_action
        self._agent_action_owners["kb_query"] = "__firm_kb__"

    def _kb_query_action(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        return kb_query_action_result(self._kb, finding, action)

    def has(self, name: str) -> bool:
        return name in self._tools

    def get(self, name: str) -> Any:
        return self._tools[name]

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self) -> list[ToolPluginSpec]:
        return [self._specs[name] for name in sorted(self._specs)]

    def worker_tools(self) -> list[Any]:
        return [
            self._tools[name]
            for name in self.names()
            if self._specs.get(name) is not None and self._specs[name].worker_tool
        ]

    def input_tools(self) -> list[Any]:
        return [
            self._tools[name]
            for name in self.names()
            if self._specs.get(name) is not None and self._specs[name].registry_kind == "input"
        ]

    def worker_action_names(self) -> set[str]:
        if not self._specs:
            return self.agent_action_names()
        worker_tool_names = {
            name
            for name, spec in self._specs.items()
            if spec.worker_tool
        }
        return {
            action_name
            for action_name, owner_name in self._agent_action_owners.items()
            if owner_name in worker_tool_names or action_name == "kb_query"
        }

    def for_capability(self, capability: str) -> list[StaticAnalyzer]:
        return [self._tools[name] for name in self.names() if capability in self._capabilities[name]]


    def pretools(self) -> list[PreTool]:
        return [self._tools[name] for name in self.names() if getattr(self._tools[name], "pretool_capabilities", set())]

    def prescan_tools(self) -> list[StaticAnalyzer]:
        return [self._tools[name] for name in self.names() if getattr(self._tools[name], "prescan_capabilities", set())]

    def agent_tool_cards(self, allowed_actions: set[str] | None = None) -> list[AgentToolCard]:
        cards: list[AgentToolCard] = []
        if self._kb is not None:
            cards.append(kb_query_tool_card())
        for name in self.names():
            cards.extend(getattr(self._tools[name], "agent_tool_cards", []))
        if allowed_actions is None:
            return cards
        return [card for card in cards if card.name in allowed_actions]

    def agent_action_names(self, allowed_actions: set[str] | None = None) -> set[str]:
        names = set(self._agent_action_handlers)
        return names if allowed_actions is None else names & allowed_actions

    def execute_agent_action(self, finding: Finding, action: dict[str, object], allowed_actions: set[str] | None = None) -> dict[str, object]:
        action_name = str(action.get("action") or "unknown")
        if action_name not in self._agent_action_handlers:
            return unauthorized_agent_action_result(action_name)
        if allowed_actions is not None and action_name not in allowed_actions:
            return unauthorized_agent_action_result(action_name)
        return self._agent_action_handlers[action_name](finding, action)
