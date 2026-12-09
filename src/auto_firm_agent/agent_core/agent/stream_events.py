from typing import Any, Dict, List, Tuple

from auto_firm_agent.agent_core.agent.completion import (
    stream_final_response_content,
    stream_max_iterations_message,
)
from auto_firm_agent.agent_core.agent.parse_feedback import build_stream_parse_error_feedback
from auto_firm_agent.agent_core.agent.parse_recovery import (
    build_parse_fallback_response,
    build_parse_retry_exhausted_response,
    stream_parse_failed_conversation_entry,
    stream_parse_retry_exhausted_conversation_entry,
)
from auto_firm_agent.agent_core.agent.response_messages import (
    status_mismatch_message,
    stream_tool_input_error_message,
)
from auto_firm_agent.agent_core.agent.user_input import record_stream_user_input_message


def system_stream_event(content: Any) -> Dict[str, Any]:
    return {"role": "system", "content": content}


def user_stream_event(content: Any) -> Dict[str, Any]:
    return {"role": "user", "content": content}


def initial_stream_conversation(messages: List[Any], user_input: Any = None) -> List[Dict[str, Any]]:
    conversation: List[Dict[str, Any]] = []
    if messages and getattr(messages[0], "role", None) == "system":
        conversation.append(system_stream_event(messages[0].content))
    if user_input:
        conversation.append(user_stream_event(user_input))
    return conversation


def prepare_stream_conversation(agent: Any, user_input: Any = None) -> List[Dict[str, Any]]:
    conversation = initial_stream_conversation(agent.messages, user_input)
    record_stream_user_input_message(agent, user_input)
    return conversation


def assistant_stream_event(content: Any) -> Dict[str, Any]:
    return {"role": "assistant", "content": content}


def record_stream_assistant_response(
    agent: Any,
    conversation: List[Dict[str, Any]],
    raw_response: Any,
    retry_count: int,
) -> bool:
    if retry_count != 0:
        return False
    agent.add_message("assistant", raw_response)
    conversation.append(assistant_stream_event(raw_response))
    return True


def append_final_response_event(conversation: List[Dict[str, Any]], content: Any) -> None:
    if conversation and conversation[-1].get("role") == "assistant_thought_process":
        conversation[-1] = assistant_stream_event(content)
    else:
        conversation.append(assistant_stream_event(content))


def append_final_response_from_response(conversation: List[Dict[str, Any]], parsed_response: Dict[str, Any]) -> Any:
    content = stream_final_response_content(parsed_response)
    append_final_response_event(conversation, content)
    return content


def append_stream_max_iterations_event(
    conversation: List[Dict[str, Any]],
    messages: List[Any],
    parse_response,
) -> None:
    conversation.append(assistant_stream_event(stream_max_iterations_message(messages, parse_response)))


def append_stream_parse_failed_event_if_needed(conversation: List[Dict[str, Any]]) -> None:
    if conversation and "error" in conversation[-1].get("role", ""):
        return
    conversation.append(stream_parse_failed_conversation_entry())


def stream_parse_fallback_response_and_maybe_event(conversation: List[Dict[str, Any]]) -> Dict[str, Any]:
    parsed_response = build_parse_fallback_response()
    append_stream_parse_failed_event_if_needed(conversation)
    return parsed_response


def system_feedback_stream_event(content: Any) -> Dict[str, Any]:
    return {"role": "system_feedback_to_llm", "content": content}


def stream_parse_error_feedback_message_and_event(
    error: Exception,
    raw_response: str,
    format_prompt: str,
) -> Tuple[str, Dict[str, Any]]:
    message = build_stream_parse_error_feedback(error, raw_response, format_prompt)
    return message, system_feedback_stream_event(message)


def record_stream_parse_error_feedback(
    agent: Any,
    conversation: List[Dict[str, Any]],
    error: Exception,
    raw_response: str,
    format_prompt: str,
) -> str:
    message, event = stream_parse_error_feedback_message_and_event(error, raw_response, format_prompt)
    agent.add_message("user", message, type="parse_error")
    conversation.append(event)
    return message


def stream_parse_retry_exhausted_response_and_event(max_parse_retries: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    parsed_response = build_parse_retry_exhausted_response(max_parse_retries, stream=True)
    return parsed_response, stream_parse_retry_exhausted_conversation_entry(max_parse_retries)


def record_stream_parse_retry_exhausted(
    conversation: List[Dict[str, Any]],
    max_parse_retries: int,
) -> Dict[str, Any]:
    parsed_response, event = stream_parse_retry_exhausted_response_and_event(max_parse_retries)
    conversation.append(event)
    return parsed_response


def error_stream_event(content: Any) -> Dict[str, Any]:
    return {"role": "error", "content": content}


def tool_error_stream_event(tool_name: str, content: Any) -> Dict[str, Any]:
    return {
        "role": "tool_error",
        "tool_name": tool_name,
        "content": content,
    }


def tool_input_error_stream_message_and_event(tool_name: str, action_input: Any) -> Tuple[str, Dict[str, Any]]:
    message = stream_tool_input_error_message(tool_name, action_input)
    return message, tool_error_stream_event(tool_name, message)


def append_tool_input_error_event(
    conversation: List[Dict[str, Any]],
    tool_name: str,
    action_input: Any,
) -> str:
    message, event = tool_input_error_stream_message_and_event(tool_name, action_input)
    conversation.append(event)
    return message


def record_stream_tool_input_error(
    agent: Any,
    conversation: List[Dict[str, Any]],
    tool_name: str,
    action_input: Any,
) -> str:
    message = append_tool_input_error_event(conversation, tool_name, action_input)
    agent.add_message("user", message, type="tool_result_error")
    return message


def status_mismatch_stream_message_and_event(action: str | None, status: str | None) -> Tuple[str, Dict[str, Any]]:
    message = status_mismatch_message(action, status, stream=True)
    return message, error_stream_event(message)


def append_status_mismatch_event(
    conversation: List[Dict[str, Any]],
    action: str | None,
    status: str | None,
) -> str:
    message, event = status_mismatch_stream_message_and_event(action, status)
    conversation.append(event)
    return message


def record_stream_status_mismatch(
    agent: Any,
    conversation: List[Dict[str, Any]],
    action: str | None,
    status: str | None,
) -> str:
    message = append_status_mismatch_event(conversation, action, status)
    agent.add_message("user", message, type="error")
    return message


def tool_call_stream_event(tool_name: str, tool_input: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "role": "tool_call",
        "tool_name": tool_name,
        "tool_input": tool_input,
    }


def tool_result_stream_event(tool_name: str, content: Any) -> Dict[str, Any]:
    return {
        "role": "tool_result",
        "tool_name": tool_name,
        "content": content,
    }


def append_tool_call_and_result_events(
    conversation: List[Dict[str, Any]],
    tool_name: str,
    tool_input: Dict[str, Any],
    tool_result: Any,
) -> None:
    conversation.append(tool_call_stream_event(tool_name, tool_input))
    conversation.append(tool_result_stream_event(tool_name, tool_result))


def record_stream_tool_result(
    agent: Any,
    conversation: List[Dict[str, Any]],
    tool_name: str,
    tool_input: Dict[str, Any],
    tool_result: Any,
) -> None:
    agent.add_message("user", tool_result, type="tool_result")
    append_tool_call_and_result_events(conversation, tool_name, tool_input, tool_result)
