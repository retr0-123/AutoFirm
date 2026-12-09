from typing import Any, Awaitable, Callable, Dict, Optional

from auto_firm_agent.agent_core.agent.actions import parse_agent_action
from auto_firm_agent.agent_core.agent.actions import has_valid_tool_input
from auto_firm_agent.agent_core.agent.error_budget import is_tool_usage_error_result
from auto_firm_agent.agent_core.agent.response_messages import invalid_action_input_message
from auto_firm_agent.agent_core.agent.run_control import (
    handle_run_finish_action,
    handle_run_status_mismatch_action,
    handle_run_wait_action,
)
from auto_firm_agent.agent_core.agent.user_input import (
    add_background_task_started_result,
    add_tool_result_message,
)
from auto_firm_agent.agent_core.background.jobs import (
    is_background_tool,
    start_background_job,
    start_background_task,
)
from auto_firm_agent.agent_core.agent.run_models import (
    RunControlActionResult,
    RunLoopDecision,
    RunToolActionResult,
)


def handle_run_tool_action(
    agent: Any,
    tools: Dict[str, Any],
    background_jobs: Dict[str, Dict[str, Any]],
    action: str,
    action_input: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> RunToolActionResult:
    if not has_valid_tool_input(action_input):
        tool_result = invalid_action_input_message(action, action_input)
        print(tool_result)
        return RunToolActionResult(kind="format_error", message=tool_result)

    tool_to_run = tools.get(action)
    if is_background_tool(tool_to_run):
        task_id, job_info = start_background_job(action, action_input, tool_to_run)
        print(f"Detected background task tool: '{action}'. Starting with Task ID: {task_id}...")
        background_jobs[task_id] = job_info

        tool_started_message = add_background_task_started_result(agent, action, task_id, sync=True)
        print(tool_started_message)
        return RunToolActionResult(kind="background_started", message=tool_started_message, task_id=task_id)

    tool_result = execute_tool_func(action, action_input)
    print(f"Tool execution result:\n{tool_result}")
    if is_tool_usage_error_result(tool_result):
        return RunToolActionResult(kind="tool_usage_error", message=tool_result)
    add_tool_result_message(agent, tool_result)
    return RunToolActionResult(kind="tool_result", message=tool_result)


def handle_sync_run_action(
    agent: Any,
    parsed_response: Dict[str, Any],
    tools: Dict[str, Any],
    background_jobs: Dict[str, Dict[str, Any]],
    error_recorder: Any,
    business_iterations: int,
    execute_tool_func: Callable[[str, Dict[str, Any]], str],
) -> RunLoopDecision:
    action, action_input, status, action_kind = parse_agent_action(parsed_response)

    if action_kind == "wait":
        wait_result = handle_run_wait_action(agent, background_jobs)
        if wait_result.kind == "enter_waiting":
            return RunLoopDecision(kind="continue", iteration_count=business_iterations, is_waiting=True)
        if not error_recorder.record_format_error(wait_result.message, business_iterations):
            return RunLoopDecision(
                kind="break",
                iteration_count=business_iterations,
                final_answer=error_recorder.final_answer,
            )
        return RunLoopDecision(kind="continue", iteration_count=business_iterations)

    if action_kind == "finish":
        next_iteration_count = business_iterations + 1
        finish_result = handle_run_finish_action(agent, parsed_response, background_jobs)
        if finish_result.kind == "enter_waiting":
            return RunLoopDecision(
                kind="continue",
                iteration_count=next_iteration_count,
                is_waiting=True,
            )
        return RunLoopDecision(
            kind="break",
            iteration_count=next_iteration_count,
            final_answer=finish_result.final_answer,
        )

    if action_kind == "tool":
        tool_action_result = handle_run_tool_action(
            agent,
            tools,
            background_jobs,
            action,
            action_input,
            execute_tool_func,
        )
        if tool_action_result.kind == "format_error":
            if not error_recorder.record_format_error(tool_action_result.message, business_iterations):
                return RunLoopDecision(
                    kind="break",
                    iteration_count=business_iterations,
                    final_answer=error_recorder.final_answer,
                )
            return RunLoopDecision(kind="continue", iteration_count=business_iterations)

        next_iteration_count = business_iterations + 1
        if tool_action_result.kind == "background_started":
            return RunLoopDecision(kind="continue", iteration_count=next_iteration_count)

        if tool_action_result.kind == "tool_usage_error":
            if not error_recorder.record_tool_usage_error(tool_action_result.message, next_iteration_count):
                return RunLoopDecision(
                    kind="break",
                    iteration_count=next_iteration_count,
                    final_answer=error_recorder.final_answer,
                )

        return RunLoopDecision(kind="next", iteration_count=next_iteration_count)

    status_mismatch_result = handle_run_status_mismatch_action(agent, action, status)
    if not error_recorder.record_format_error(status_mismatch_result.message, business_iterations):
        return RunLoopDecision(
            kind="break",
            iteration_count=business_iterations,
            final_answer=error_recorder.final_answer,
        )
    return RunLoopDecision(kind="continue", iteration_count=business_iterations)


async def handle_run_tool_action_async(
    agent: Any,
    tools: Dict[str, Any],
    background_tasks: Dict[str, Any],
    action: str,
    action_input: Any,
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> RunToolActionResult:
    if not has_valid_tool_input(action_input):
        tool_result = invalid_action_input_message(action, action_input)
        print(tool_result)
        return RunToolActionResult(kind="format_error", message=tool_result)

    tool_to_run = tools.get(action)
    if is_background_tool(tool_to_run):
        task_id, new_task = start_background_task(action, action_input, execute_tool_func)
        print(f"Detected background task tool: '{action}'. Starting, task ID: {task_id}...")
        background_tasks[task_id] = new_task

        tool_started_message = add_background_task_started_result(agent, action, task_id)
        print(tool_started_message)
        return RunToolActionResult(kind="background_started", message=tool_started_message, task_id=task_id)

    tool_result = await execute_tool_func(action, action_input)
    print(f"Tool execution result:\n{tool_result}")
    if is_tool_usage_error_result(tool_result):
        return RunToolActionResult(kind="tool_usage_error", message=tool_result)
    add_tool_result_message(agent, tool_result)
    return RunToolActionResult(kind="tool_result", message=tool_result)


async def handle_async_run_action(
    agent: Any,
    parsed_response: Dict[str, Any],
    tools: Dict[str, Any],
    background_tasks: Dict[str, Any],
    execute_tool_func: Callable[[str, Dict[str, Any]], Awaitable[str]],
    error_recorder: Any,
) -> RunLoopDecision:
    action, action_input, status, action_kind = parse_agent_action(parsed_response)

    if action_kind == "wait":
        wait_result = handle_run_wait_action(agent, background_tasks, async_mode=True)
        return RunLoopDecision(
            kind="continue",
            iteration_count=0,
            is_waiting=wait_result.kind == "enter_waiting",
        )

    if action_kind == "finish":
        finish_result = handle_run_finish_action(agent, parsed_response, background_tasks, async_mode=True)
        if finish_result.kind == "enter_waiting":
            return RunLoopDecision(kind="continue", iteration_count=0, is_waiting=True)
        return RunLoopDecision(kind="break", iteration_count=0, final_answer=finish_result.final_answer)

    if action_kind == "tool":
        tool_action_result = await handle_run_tool_action_async(
            agent,
            tools,
            background_tasks,
            action,
            action_input,
            execute_tool_func,
        )
        if tool_action_result.kind == "format_error":
            if not error_recorder.record_format_error(tool_action_result.message, 0):
                return RunLoopDecision(kind="break", iteration_count=0, final_answer=error_recorder.final_answer)
            return RunLoopDecision(kind="continue", iteration_count=0)
        if tool_action_result.kind == "background_started":
            return RunLoopDecision(kind="continue", iteration_count=0)
        if tool_action_result.kind == "tool_usage_error":
            if not error_recorder.record_tool_usage_error(tool_action_result.message, 0):
                return RunLoopDecision(kind="break", iteration_count=0, final_answer=error_recorder.final_answer)
        return RunLoopDecision(kind="next", iteration_count=0)

    handle_run_status_mismatch_action(agent, action, status, async_mode=True)
    return RunLoopDecision(kind="continue", iteration_count=0)
