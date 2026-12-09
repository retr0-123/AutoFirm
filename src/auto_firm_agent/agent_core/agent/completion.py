from collections.abc import Callable, Sequence
from typing import Any


DEFAULT_UNABLE_TO_COMPLETE_RESPONSE = "Sorry, I was unable to complete the request."
MAX_ITERATIONS_NO_ANSWER_RESPONSE = "Max iterations reached but no answer found."
MAX_ITERATIONS_PARTIAL_PREFIX = "Max iterations reached before finish. Partial progress from recent tool results:"
MAX_ITERATIONS_PARTIAL_MAX_MESSAGES = 3
MAX_ITERATIONS_PARTIAL_MAX_CHARS = 1200


def final_answer_from_response(parsed_response: dict[str, Any]) -> Any:
    action_input = parsed_response.get("action_input")
    if isinstance(action_input, dict) and "final_response" in action_input:
        return action_input["final_response"]
    return parsed_response


def stream_final_response_content(parsed_response: dict[str, Any]) -> Any:
    action_input = parsed_response.get("action_input")
    if isinstance(action_input, dict) and "final_response" in action_input:
        return action_input["final_response"]
    if isinstance(action_input, str):
        return action_input
    if parsed_response.get("thought"):
        return f"Completed. Last thought: {parsed_response.get('thought')}"
    return "Task completed."


def final_answer_or_default(final_answer: Any) -> Any:
    return final_answer if final_answer is not None else DEFAULT_UNABLE_TO_COMPLETE_RESPONSE


def final_answer_after_max_iterations(messages: Sequence[Any]) -> Any:
    if messages:
        last_message = messages[-1]
        role = getattr(last_message, "role", None)
        if role is None and isinstance(last_message, dict):
            role = last_message.get("role")
        if role == "assistant":
            content = getattr(last_message, "content", None)
            if content is None and isinstance(last_message, dict):
                content = last_message.get("content")
            return content
    return _partial_answer_from_tool_history(messages) or MAX_ITERATIONS_NO_ANSWER_RESPONSE


def _partial_answer_from_tool_history(messages: Sequence[Any]) -> str:
    tool_messages: list[str] = []
    for message in reversed(messages):
        message_type = getattr(message, "type", None)
        if message_type is None and isinstance(message, dict):
            message_type = message.get("type")
        if message_type not in {"tool_result", "tool_result_error"}:
            continue
        content = getattr(message, "content", None)
        if content is None and isinstance(message, dict):
            content = message.get("content")
        if content:
            tool_messages.append(_compact_tool_message(str(content)))
        if len(tool_messages) >= MAX_ITERATIONS_PARTIAL_MAX_MESSAGES:
            break

    if not tool_messages:
        return ""

    body = "\n\n".join(reversed(tool_messages))
    if len(body) > MAX_ITERATIONS_PARTIAL_MAX_CHARS:
        body = f"{body[:MAX_ITERATIONS_PARTIAL_MAX_CHARS]}\n[Partial summary truncated]"
    return f"{MAX_ITERATIONS_PARTIAL_PREFIX}\n\n{body}"


def _compact_tool_message(content: str) -> str:
    lines = [line.rstrip() for line in content.strip().splitlines()]
    compact_lines: list[str] = []
    for line in lines:
        if not line and compact_lines and not compact_lines[-1]:
            continue
        compact_lines.append(line)
    return "\n".join(compact_lines)


def stream_max_iterations_message(
    messages: Sequence[Any],
    parse_response: Callable[[str], dict[str, Any]],
) -> str:
    last_message_content = "Max iterations reached."
    if not messages:
        return last_message_content

    last_message = messages[-1]
    role = getattr(last_message, "role", None)
    if role is None and isinstance(last_message, dict):
        role = last_message.get("role")
    if role != "assistant":
        return last_message_content

    last_assistant_response = getattr(last_message, "content", None)
    if last_assistant_response is None and isinstance(last_message, dict):
        last_assistant_response = last_message.get("content", "")
    last_assistant_response = str(last_assistant_response)

    try:
        parsed_last = parse_response(last_assistant_response)
        action_input = parsed_last.get("action_input")
        if isinstance(action_input, dict) and "final_response" in action_input:
            return str(action_input["final_response"])
        if parsed_last.get("thought"):
            return f"Max iterations. Last thought: {parsed_last.get('thought')}"
    except Exception:
        return f"Max iterations. Last raw response: {last_assistant_response[:200]}..."

    return last_message_content
