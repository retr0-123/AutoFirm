from dataclasses import dataclass
from typing import Any, Optional

from auto_firm_agent.agent_core.context import FlexibleContext


def context_int_or_default(context: FlexibleContext, key: str, default: int) -> int:
    try:
        return int(context.get(key, default) or default)
    except (TypeError, ValueError):
        return default


def agent_error_limits(context: FlexibleContext) -> tuple[int, int]:
    return (
        context_int_or_default(context, "max_format_errors", 5),
        context_int_or_default(context, "max_tool_usage_errors", 5),
    )


def build_technical_error_result(
    error_type: str,
    business_iterations: int,
    format_errors: int,
    tool_usage_errors: int,
) -> dict[str, Any]:
    return {
        "status": "technical_error",
        "error_type": error_type,
        "business_iterations": business_iterations,
        "format_errors": format_errors,
        "tool_usage_errors": tool_usage_errors,
    }


def is_tool_usage_error_result(result: str) -> bool:
    return "[Tool Usage Error:" in result or "[Security Error]" in result


@dataclass
class AgentErrorBudget:
    max_format_errors: int
    max_tool_usage_errors: int
    format_errors: int = 0
    tool_usage_errors: int = 0

    @classmethod
    def from_context(cls, context: FlexibleContext) -> "AgentErrorBudget":
        max_format_errors, max_tool_usage_errors = agent_error_limits(context)
        return cls(max_format_errors=max_format_errors, max_tool_usage_errors=max_tool_usage_errors)

    def consume_format_error(self, business_iterations: int) -> Optional[dict[str, Any]]:
        self.format_errors += 1
        if self.format_errors < self.max_format_errors:
            return None
        return build_technical_error_result(
            "format_error_budget_exceeded",
            business_iterations,
            self.format_errors,
            self.tool_usage_errors,
        )

    def consume_tool_usage_error(self, business_iterations: int) -> Optional[dict[str, Any]]:
        self.tool_usage_errors += 1
        if self.tool_usage_errors < self.max_tool_usage_errors:
            return None
        return build_technical_error_result(
            "tool_usage_error_budget_exceeded",
            business_iterations,
            self.format_errors,
            self.tool_usage_errors,
        )


class AgentErrorRecorder:
    def __init__(self, agent: Any, budget: AgentErrorBudget):
        self.agent = agent
        self.budget = budget
        self.final_answer: Optional[dict[str, Any]] = None

    @classmethod
    def from_context(cls, agent: Any, context: FlexibleContext) -> "AgentErrorRecorder":
        return cls(agent, AgentErrorBudget.from_context(context))

    def record_format_error(self, message: str, business_iterations: int) -> bool:
        exhausted_result = self.budget.consume_format_error(business_iterations)
        if exhausted_result is not None:
            self.final_answer = exhausted_result
            return False
        self.agent.add_message('user', message, type='parse_error')
        return True

    def record_transport_error(self, error: Exception, business_iterations: int) -> dict[str, Any]:
        result = build_technical_error_result(
            "transport_error",
            business_iterations,
            self.budget.format_errors,
            self.budget.tool_usage_errors,
        )
        transport_error_type = getattr(error, "error_type", None) or type(error).__name__
        result["transport_error_type"] = str(transport_error_type)
        detail = str(error)
        if detail:
            result["reason"] = detail[:1000]
        self.final_answer = result
        return result

    def record_tool_usage_error(self, message: str, business_iterations: int) -> bool:
        exhausted_result = self.budget.consume_tool_usage_error(business_iterations)
        if exhausted_result is not None:
            self.final_answer = exhausted_result
            return False
        self.agent.add_message('user', message, type='tool_result_error')
        return True
