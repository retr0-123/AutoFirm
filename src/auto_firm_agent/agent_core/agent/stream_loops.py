from typing import Any, Awaitable, Callable, Dict, List

from auto_firm_agent.agent_core.agent.stream_actions import StreamActionDecision
from auto_firm_agent.agent_core.agent.stream_events import append_stream_max_iterations_event


def run_stream_loop(
    agent: Any,
    conversation: List[Dict[str, Any]],
    mode_label: str,
    parse_next_response: Callable[[Any, List[Dict[str, Any]], str, str], Dict[str, Any]],
    handle_action: Callable[
        [Any, List[Dict[str, Any]], Dict[str, Any], str, Callable[[str, Dict[str, Any]], str]],
        StreamActionDecision,
    ],
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> List[Dict[str, Any]]:
    for i in range(agent.max_iterations):
        print(f"\n----- [Iteration {i + 1}/{agent.max_iterations}] ({mode_label}) -----")

        parsed_response = parse_next_response(
            agent,
            conversation,
            agent._get_response_format_prompt(),
            mode_label,
        )

        action_decision = handle_action(
            agent,
            conversation,
            parsed_response,
            mode_label,
            execute_tool_func,
        )
        if action_decision.kind == "break":
            break
        if action_decision.kind == "continue":
            continue

    else:
        print(f"----- Max iterations reached ({agent.max_iterations}) ({mode_label}) -----")
        append_stream_max_iterations_event(conversation, agent.messages, agent._parse_llm_response)

    print(f"===== Agent run finished ({mode_label}) =====")
    return conversation


async def run_stream_loop_async(
    agent: Any,
    conversation: List[Dict[str, Any]],
    mode_label: str,
    parse_next_response: Callable[[Any, List[Dict[str, Any]], str, str], Awaitable[Dict[str, Any]]],
    handle_action: Callable[
        [Any, List[Dict[str, Any]], Dict[str, Any], str, Callable[[str, Dict[str, Any]], Awaitable[str]]],
        Awaitable[StreamActionDecision],
    ],
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> List[Dict[str, Any]]:
    for i in range(agent.max_iterations):
        print(f"\n----- [Iteration {i + 1}/{agent.max_iterations}] ({mode_label}) -----")

        parsed_response = await parse_next_response(
            agent,
            conversation,
            agent._get_response_format_prompt(),
            mode_label,
        )

        action_decision = await handle_action(
            agent,
            conversation,
            parsed_response,
            mode_label,
            execute_tool_func,
        )
        if action_decision.kind == "break":
            break
        if action_decision.kind == "continue":
            continue

    else:
        print(f"----- Max iterations reached ({agent.max_iterations}) ({mode_label}) -----")
        append_stream_max_iterations_event(conversation, agent.messages, agent._parse_llm_response)

    print(f"===== Agent run finished ({mode_label}) =====")
    return conversation
