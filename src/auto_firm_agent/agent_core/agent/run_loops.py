from typing import Any, Awaitable, Callable, Dict

from auto_firm_agent.agent_core.agent.completion import (
    final_answer_after_max_iterations,
    final_answer_or_default,
)
from auto_firm_agent.agent_core.agent.error_budget import AgentErrorRecorder
from auto_firm_agent.agent_core.agent.llm_response import (
    next_async_run_response,
    next_sync_run_response,
)
from auto_firm_agent.agent_core.agent.run_background import (
    handle_run_background_jobs,
    handle_run_background_tasks,
)
from auto_firm_agent.agent_core.agent.run_actions import (
    handle_async_run_action,
    handle_sync_run_action,
)


FINAL_TURN_SUMMARY_NOTE = (
    "System Note: This is the final allowed iteration for this agent. "
    "Use the finish action now with a compact partial summary. Include inspected paths, "
    "evidence already collected, unresolved gaps, and supported findings. If no supported "
    "finding exists, say that explicitly instead of calling another tool."
)


def add_final_turn_summary_note(agent: Any) -> str:
    agent.add_message("user", FINAL_TURN_SUMMARY_NOTE, type="system_note")
    return FINAL_TURN_SUMMARY_NOTE


def run_sync_loop(
    agent: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
    sleep_func: Callable[[float], Any],
) -> Any:
    final_answer = None
    is_waiting_for_jobs = False
    iteration_count = 0
    final_turn_note_added = False
    error_recorder = AgentErrorRecorder.from_context(agent, agent.context)

    while iteration_count < agent.max_iterations:
        print(f"\n----- [Iteration {iteration_count + 1}/{agent.max_iterations}] -----")

        background_result = handle_run_background_jobs(
            agent,
            agent.background_jobs,
            is_waiting_for_jobs,
            sleep_func,
        )
        is_waiting_for_jobs = background_result.is_waiting
        if background_result.should_continue:
            continue

        if not final_turn_note_added and iteration_count + 1 >= agent.max_iterations:
            add_final_turn_summary_note(agent)
            final_turn_note_added = True

        response_result = next_sync_run_response(
            agent,
            error_recorder,
            format_prompt=agent._get_response_format_prompt(),
            iteration_number=iteration_count + 1,
            business_iterations=iteration_count,
        )
        if response_result.kind == "technical_error":
            final_answer = response_result.final_answer
            break
        if response_result.kind == "parse_error":
            final_answer = response_result.final_answer
            if not response_result.should_continue:
                break
            continue

        action_decision = handle_sync_run_action(
            agent,
            response_result.parsed_response,
            agent.tools,
            agent.background_jobs,
            error_recorder,
            iteration_count,
            execute_tool_func,
        )
        iteration_count = action_decision.iteration_count
        is_waiting_for_jobs = action_decision.is_waiting
        final_answer = action_decision.final_answer
        if action_decision.kind == "break":
            break
        if action_decision.kind == "continue":
            continue

    else:
        print(f"Max iterations reached ({agent.max_iterations})")
        final_answer = final_answer_after_max_iterations(agent.messages)

    print(f"{agent.__class__.__name__} finished")
    return final_answer_or_default(final_answer)


async def run_async_loop(
    agent: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
    sleep_func: Callable[[float], Awaitable[Any]],
) -> Any:
    final_answer = None
    is_waiting_for_tasks = False

    iteration_count = 0
    final_turn_note_added = False
    error_recorder = AgentErrorRecorder.from_context(agent, agent.context)
    while iteration_count < agent.max_iterations:
        if not is_waiting_for_tasks:
            iteration_count += 1

        print(f"\n----- [Async Iteration {iteration_count}/{agent.max_iterations}] -----")

        background_result = await handle_run_background_tasks(
            agent,
            agent.background_tasks,
            is_waiting_for_tasks,
            sleep_func,
        )
        is_waiting_for_tasks = background_result.is_waiting
        if background_result.should_continue:
            continue

        if not final_turn_note_added and iteration_count >= agent.max_iterations:
            add_final_turn_summary_note(agent)
            final_turn_note_added = True

        parsed_response = await next_async_run_response(
            agent,
            format_prompt=agent._get_response_format_prompt(),
            iteration_number=iteration_count + 1,
        )

        action_decision = await handle_async_run_action(
            agent,
            parsed_response,
            agent.tools,
            agent.background_tasks,
            execute_tool_func,
            error_recorder=error_recorder,
        )
        is_waiting_for_tasks = action_decision.is_waiting
        final_answer = action_decision.final_answer
        if action_decision.kind == "break":
            break
        if action_decision.kind == "continue":
            continue

    else:
        print(f"Max iterations reached ({agent.max_iterations})")
        final_answer = final_answer_after_max_iterations(agent.messages)

    print(f"{agent.__class__.__name__} finished")
    return final_answer_or_default(final_answer)
