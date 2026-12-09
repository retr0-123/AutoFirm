from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

RegistryKind = Literal["input", "static", "pretool", "prescan", "agent_action"]


@dataclass(frozen=True)
class ToolPluginSpec:
    name: str
    config_key: str
    factory: Callable[[Any], Any]
    capabilities: set[str] = field(default_factory=set)
    registry_kind: RegistryKind = "static"
    worker_tool: bool = False
    ablation_flag: str | None = None
    agent_card_source: Literal["none", "tool"] = "none"
    config_schema: dict[str, object] = field(default_factory=dict)

    def build(self, config: Any) -> Any:
        return self.factory(config)

    def disabled_by_ablation(self, config: Any) -> bool:
        if not self.ablation_flag:
            return False
        ablation = getattr(config, "ablation", None)
        return bool(getattr(ablation, self.ablation_flag, False))
