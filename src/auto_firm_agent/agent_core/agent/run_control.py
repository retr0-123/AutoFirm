from typing import Any, Dict

from auto_firm_agent.agent_core.agent.completion import final_answer_from_response
from auto_firm_agent.agent_core.agent.response_messages import (
    status_mismatch_message,
    wait_without_background_message,
)
from auto_firm_agent.agent_core.agent.run_models import RunControlActionResult
from auto_firm_agent.agent_core.agent.user_input import add_finish_blocked_by_background_note


def handle_run_wait_action(
    agent: Any,
    background_items: Dict[str, Any],
    async_mode: bool = False,
) -> RunControlActionResult:
    if background_items:
        background_kind = "tasks" if async_mode else "jobs"
        print(f"Action is 'wait', and background {background_kind} are running. Entering waiting mode.")
        return RunControlActionResult(kind="enter_waiting")

    if async_mode:
        print("Warning: Agent chose 'wait' action but no background tasks are running.")
        warning = wait_without_background_message(async_mode=True)
        agent.add_message("user", warning, type="system_warning")
        return RunControlActionResult(kind="continue", message=warning)

    warning = wait_without_background_message()
    print(warning)
    return RunControlActionResult(kind="format_error", message=warning)


def handle_run_finish_action(
    agent: Any,
    parsed_response: Dict[str, Any],
    background_items: Dict[str, Any],
    async_mode: bool = False,
) -> RunControlActionResult:
    if background_items:
        background_kind = "tasks" if async_mode else "jobs"
        print(f"Agent wants to finish, but background {background_kind} are running. Entering waiting mode.")
        message = add_finish_blocked_by_background_note(agent, async_mode=async_mode)
        return RunControlActionResult(kind="enter_waiting", message=message)

    return RunControlActionResult(kind="final_answer", final_answer=final_answer_from_response(parsed_response))


def handle_run_status_mismatch_action(
    agent: Any,
    action: str | None,
    status: str | None,
    async_mode: bool = False,
) -> RunControlActionResult:
    print("Warning: LLM response format inconsistency or status mismatch with action")
    message = status_mismatch_message(action, status)
    if async_mode:
        agent.add_message("user", message, type="error")
        return RunControlActionResult(kind="continue", message=message)
    return RunControlActionResult(kind="format_error", message=message)
