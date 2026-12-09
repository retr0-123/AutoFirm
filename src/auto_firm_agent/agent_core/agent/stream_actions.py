import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List

from auto_firm_agent.agent_core.agent.actions import has_valid_tool_input, parse_agent_action
from auto_firm_agent.agent_core.agent.stream_events import (
    append_final_response_from_response,
    record_stream_status_mismatch,
    record_stream_tool_input_error,
    record_stream_tool_result,
)


@dataclass
class StreamActionDecision:
    kind: str


def handle_stream_finish_action(
    conversation: List[Dict[str, Any]],
    parsed_response: Dict[str, Any],
    mode_label: str,
) -> Any:
    print(f"----- Completion status detected ({mode_label}) -----")
    final_response_content = append_final_response_from_response(conversation, parsed_response)
    print(f"----- Final Response: {str(final_response_content)[:200]}...")
    return final_response_content


def handle_stream_status_mismatch_action(
    agent: Any,
    conversation: List[Dict[str, Any]],
    action: str | None,
    status: str | None,
    mode_label: str,
) -> str:
    print(f"----- Warning: LLM response format inconsistency or status mismatch with action ({mode_label}) -----")
    return record_stream_status_mismatch(agent, conversation, action, status)


def handle_stream_tool_action(
    agent: Any,
    conversation: List[Dict[str, Any]],
    action: str,
    action_input: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> str:
    if not has_valid_tool_input(action_input):
        tool_error_msg = record_stream_tool_input_error(agent, conversation, action, action_input)
        print(f"----- {tool_error_msg}")
        return tool_error_msg

    print(f"----- Executing tool '{action}' with input: {json.dumps(action_input, ensure_ascii=False, default=str)}")
    tool_result_str = execute_tool_func(action, action_input)
    print(f"----- Tool '{action}' result (first 500 chars): {tool_result_str[:500]}{'...' if len(tool_result_str)>500 else ''}")
    record_stream_tool_result(agent, conversation, action, action_input, tool_result_str)
    return tool_result_str


def handle_stream_action(
    agent: Any,
    conversation: List[Dict[str, Any]],
    parsed_response: Dict[str, Any],
    mode_label: str,
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> StreamActionDecision:
    action, action_input, status, action_kind = parse_agent_action(parsed_response)

    if action_kind == "finish":
        handle_stream_finish_action(conversation, parsed_response, mode_label=mode_label)
        return StreamActionDecision(kind="break")

    if action_kind == "tool":
        print(f"----- Requesting tool execution: {action} ({mode_label}) -----")
        handle_stream_tool_action(agent, conversation, action, action_input, execute_tool_func)
        return StreamActionDecision(kind="continue")

    handle_stream_status_mismatch_action(agent, conversation, action, status, mode_label=mode_label)
    return StreamActionDecision(kind="continue")


async def handle_stream_tool_action_async(
    agent: Any,
    conversation: List[Dict[str, Any]],
    action: str,
    action_input: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> str:
    if not has_valid_tool_input(action_input):
        tool_error_msg = record_stream_tool_input_error(agent, conversation, action, action_input)
        print(f"----- {tool_error_msg}")
        return tool_error_msg

    print(f"----- Executing tool '{action}' with input: {json.dumps(action_input, ensure_ascii=False, default=str)}")
    tool_result_str = await execute_tool_func(action, action_input)
    print(f"----- Tool '{action}' result (first 500 chars): {tool_result_str[:500]}{'...' if len(tool_result_str)>500 else ''}")
    record_stream_tool_result(agent, conversation, action, action_input, tool_result_str)
    return tool_result_str


async def handle_stream_action_async(
    agent: Any,
    conversation: List[Dict[str, Any]],
    parsed_response: Dict[str, Any],
    mode_label: str,
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> StreamActionDecision:
    action, action_input, status, action_kind = parse_agent_action(parsed_response)

    if action_kind == "finish":
        handle_stream_finish_action(conversation, parsed_response, mode_label=mode_label)
        return StreamActionDecision(kind="break")

    if action_kind == "tool":
        print(f"----- Requesting tool execution: {action} ({mode_label}) -----")
        await handle_stream_tool_action_async(agent, conversation, action, action_input, execute_tool_func)
        return StreamActionDecision(kind="continue")

    handle_stream_status_mismatch_action(agent, conversation, action, status, mode_label=mode_label)
    return StreamActionDecision(kind="continue")

