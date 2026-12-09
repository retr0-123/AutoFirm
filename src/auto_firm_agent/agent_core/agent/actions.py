from typing import Any, Literal, NamedTuple

AgentActionKind = Literal["wait", "finish", "tool", "invalid"]


class ParsedAgentAction(NamedTuple):
    action: Any
    action_input: Any
    status: Any
    kind: AgentActionKind


def classify_agent_action(action: Any, action_input: Any, status: Any) -> AgentActionKind:
    if action == "wait":
        return "wait"
    if action == "finish" and status != "continue":
        return "finish"
    if action and action != "finish" and status == "continue":
        return "tool"
    return "invalid"


def parse_agent_action(parsed_response: dict[str, Any]) -> ParsedAgentAction:
    action = parsed_response.get("action")
    action_input = parsed_response.get("action_input")
    status = parsed_response.get("status")
    if action_input is None and action:
        reserved_fields = {"thought", "action", "status"}
        action_input = {
            key: value
            for key, value in parsed_response.items()
            if key not in reserved_fields
        }
        parsed_response["action_input"] = action_input
    if status is None and action:
        status = "complete" if action == "finish" else "continue"
        parsed_response["status"] = status
    return ParsedAgentAction(
        action=action,
        action_input=action_input,
        status=status,
        kind=classify_agent_action(action, action_input, status),
    )


def has_valid_tool_input(action_input: Any) -> bool:
    return isinstance(action_input, dict)
