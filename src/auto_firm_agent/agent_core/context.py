import copy
from dataclasses import dataclass, field
from typing import Dict, Any, Optional


INHERITED_CONTEXT_KEYS = (
    "base_path",
    "current_dir",
    "output",
    "agent_log_dir",
    "llm_overrides",
    "agent_tree_enabled",
    "agent_tree_path",
    "knowledge_mode",
    "tree_aware_retrieval",
    "runtime_inventory_summary",
    "runtime_exploration_index",
    "runtime_exploration_summary",
    "max_parallel_tasks_per_delegation",
    "max_shell_output_chars",
    "history_tool_keep_chars",
    "history_keep_last_n",
    "root_goal_keep_chars",
    "task_summary_keep_chars",
    "file_path",
    "file_name",
    "stage",
    "agent_id",
    "agent_name",
    "parent_agent_id",
    "max_format_errors",
    "max_tool_usage_errors",
    "tool_cache_enabled",
    "hypothesis_verification",
    "kb_query_top_k",
    "kb_query_token_budget",
    "kb_read_only",
)

SHARED_RESOURCE_CONTEXT_KEYS = (
    "output",
    "agent_tree_path",
)


@dataclass(frozen=True)
class AgentContextSchema:
    inherited_keys: tuple[str, ...] = INHERITED_CONTEXT_KEYS
    shared_resource_keys: tuple[str, ...] = SHARED_RESOURCE_CONTEXT_KEYS
    read_only_keys: tuple[str, ...] = (
        "base_path",
        "output",
        "agent_tree_path",
        "llm_overrides",
        "knowledge_mode",
        "tree_aware_retrieval",
        "kb_query_top_k",
        "kb_query_token_budget",
        "kb_read_only",
    )


AGENT_CONTEXT_SCHEMA = AgentContextSchema()


@dataclass(frozen=True)
class AgentContextSnapshot:
    values: Dict[str, Any] = field(default_factory=dict)
    shared_resources: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_context(
        cls,
        context: "FlexibleContext",
        inherited_keys: tuple[str, ...] = INHERITED_CONTEXT_KEYS,
        shared_resource_keys: tuple[str, ...] = SHARED_RESOURCE_CONTEXT_KEYS,
    ) -> "AgentContextSnapshot":
        values = {
            key: copy.deepcopy(context.get(key))
            for key in inherited_keys
            if key in context
        }
        shared_resources = {
            key: copy.deepcopy(context.get(key))
            for key in shared_resource_keys
            if key in context and context.get(key) is not None
        }
        return cls(values=values, shared_resources=shared_resources)

    def to_context(self, **overrides: Any) -> "FlexibleContext":
        values = copy.deepcopy(self.values)
        values.pop("user_input", None)
        if self.shared_resources:
            values["context_shared_resources"] = copy.deepcopy(self.shared_resources)
        values["context_read_only_keys"] = sorted(AGENT_CONTEXT_SCHEMA.read_only_keys)
        values.update(overrides)
        return FlexibleContext(**values)


class FlexibleContext:
    """
    A shared context class for tools, allowing arbitrary key-value pairs to be passed
    during initialization and stored as instance attributes.
    """
    def __init__(self, **kwargs: Any):
        self.file_path: Optional[str] = None
        self.file_name: Optional[str] = None
        self.current_dir: Optional[str] = None
        self.base_path: Optional[str] = None

        for key, value in kwargs.items():
            setattr(self, key, value)

    def __repr__(self) -> str:
        items = (f"{k}={self._safe_repr(k, v)}" for k, v in self.__dict__.items())
        return f"{type(self).__name__}({', '.join(items)})"

    def _safe_repr(self, key: str, value: Any) -> str:
        lowered = key.lower()
        if "key" in lowered or "token" in lowered or "secret" in lowered:
            return "'<redacted>'"
        if isinstance(value, dict):
            redacted = {
                item_key: "<redacted>" if any(token in str(item_key).lower() for token in ("key", "token", "secret")) else item_value
                for item_key, item_value in value.items()
            }
            return repr(redacted)
        return repr(value)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def set(self, key: str, value: Any) -> None:
        setattr(self, key, value)
        
    def copy(self) -> 'FlexibleContext':
        return copy.deepcopy(self)

    def snapshot(self) -> AgentContextSnapshot:
        return AgentContextSnapshot.from_context(self)

    def child_context(self, **overrides: Any) -> 'FlexibleContext':
        return self.snapshot().to_context(**overrides)
    
    def __contains__(self, key: str) -> bool:
        return key in self.__dict__ or hasattr(self, key)

    def update(self, other_dict: Optional[Dict[str, Any]] = None, **kwargs: Any) -> None:
        if other_dict:
            for key, value in other_dict.items():
                setattr(self, key, value)
        for key, value in kwargs.items():
            setattr(self, key, value)
