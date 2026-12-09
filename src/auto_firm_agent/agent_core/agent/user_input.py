from typing import Any, Awaitable, Callable, Dict, Optional

from auto_firm_agent.agent_core.agent.response_messages import (
    background_task_started_message,
    finish_blocked_by_background_message,
)
from auto_firm_agent.agent_core.tools.execution import run_auto_tools, run_auto_tools_async


def record_user_input_message(agent: Any, user_input: str | None) -> bool:
    if not user_input:
        return False

    agent.add_message('user', user_input)
    print(f"User input:\n {user_input}")
    print(f"Current context:\n {agent.context}")
    return True


def record_stream_user_input_message(agent: Any, user_input: str | None) -> bool:
    if not user_input:
        return False

    agent.add_message('user', user_input)
    print(f"Stream input:\n {user_input}")
    return True


def add_user_tool_messages(agent: Any, tool_messages: list[tuple[str, str]]) -> int:
    for content, message_type in tool_messages:
        agent.add_message('user', content, type=message_type)
    return len(tool_messages)


def prepare_run_inputs(
    agent: Any,
    user_input: str | None,
    auto_tools: Optional[list[Dict[str, Any]]],
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> int:
    record_user_input_message(agent, user_input)
    if not auto_tools:
        return 0
    return add_user_tool_messages(agent, run_auto_tools(auto_tools, execute_tool_func))


async def prepare_run_inputs_async(
    agent: Any,
    user_input: str | None,
    auto_tools: Optional[list[Dict[str, Any]]],
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> int:
    record_user_input_message(agent, user_input)
    if not auto_tools:
        return 0
    return add_user_tool_messages(agent, await run_auto_tools_async(auto_tools, execute_tool_func))


def add_finish_blocked_by_background_note(agent: Any, async_mode: bool = False) -> str:
    message = finish_blocked_by_background_message(async_mode=async_mode)
    agent.add_message('user', message, type='system_note')
    return message


def add_background_task_started_result(agent: Any, action: str, task_id: str, sync: bool = False) -> str:
    message = background_task_started_message(action, task_id, sync=sync)
    agent.add_message('user', message, type='tool_result')
    return message


def add_tool_result_message(agent: Any, message: Any) -> Any:
    agent.add_message('user', message, type='tool_result')
    return message
