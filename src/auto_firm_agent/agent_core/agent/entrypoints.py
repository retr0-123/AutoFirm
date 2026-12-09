import asyncio
import time
from typing import Any, Dict, List, Optional

from auto_firm_agent.agent_core.agent.run_loops import run_async_loop, run_sync_loop
from auto_firm_agent.agent_core.agent.stream_actions import (
    handle_stream_action,
    handle_stream_action_async,
)
from auto_firm_agent.agent_core.agent.stream_events import (
    prepare_stream_conversation,
)
from auto_firm_agent.agent_core.agent.stream_loops import (
    run_stream_loop,
    run_stream_loop_async,
)
from auto_firm_agent.agent_core.agent.stream_next_response import (
    parse_next_stream_response,
    parse_next_stream_response_async,
)
from auto_firm_agent.agent_core.agent.user_input import (
    prepare_run_inputs,
    prepare_run_inputs_async,
)


def run_agent(
    agent: Any,
    user_input: str = None,
    auto_tools: Optional[List[Dict[str, Any]]] = None,
) -> Any:
    prepare_run_inputs(agent, user_input, auto_tools, agent._execute_tool)
    return run_sync_loop(agent, execute_tool_func=agent._execute_tool, sleep_func=time.sleep)


async def run_agent_async(
    agent: Any,
    user_input: str = None,
    auto_tools: Optional[List[Dict[str, Any]]] = None,
) -> Any:
    await prepare_run_inputs_async(agent, user_input, auto_tools, agent._execute_tool_async)
    return await run_async_loop(agent, execute_tool_func=agent._execute_tool_async, sleep_func=asyncio.sleep)


def stream_agent(agent: Any, user_input: str = None) -> List[Dict[str, Any]]:
    print(f"System prompt:\n {agent.messages[0].content}")
    conversation = prepare_stream_conversation(agent, user_input)
    return run_stream_loop(
        agent,
        conversation,
        mode_label="Stream Mode",
        parse_next_response=parse_next_stream_response,
        handle_action=handle_stream_action,
        execute_tool_func=agent._execute_tool,
    )


async def stream_agent_async(agent: Any, user_input: str = None) -> List[Dict[str, Any]]:
    print(f"System prompt:\n {agent.messages[0].content}")
    conversation = prepare_stream_conversation(agent, user_input)
    return await run_stream_loop_async(
        agent,
        conversation,
        mode_label="Async Stream Mode",
        parse_next_response=parse_next_stream_response_async,
        handle_action=handle_stream_action_async,
        execute_tool_func=agent._execute_tool_async,
    )
