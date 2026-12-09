from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict

from auto_firm_agent.agent_core.background.jobs import resume_background_waiting_after_injected_result
from auto_firm_agent.agent_core.background.results import (
    inject_completed_background_jobs,
    inject_completed_background_tasks,
)


@dataclass
class RunBackgroundResult:
    is_waiting: bool
    should_continue: bool


def handle_run_background_jobs(
    agent: Any,
    background_jobs: Dict[str, Dict[str, Any]],
    is_waiting_for_jobs: bool,
    sleep_func: Callable[[float], Any],
) -> RunBackgroundResult:
    injected_a_result = inject_completed_background_jobs(agent, background_jobs)

    if is_waiting_for_jobs and injected_a_result:
        print("A background job completed. Resuming...")
    is_waiting_for_jobs = resume_background_waiting_after_injected_result(
        is_waiting_for_jobs,
        injected_a_result,
    )

    if is_waiting_for_jobs:
        if background_jobs:
            print(f"Waiting for {len(background_jobs)} background job(s) to complete...")
            sleep_func(1)
            return RunBackgroundResult(is_waiting=True, should_continue=True)
        print("All background jobs are complete. Resuming LLM interaction for final summary.")
        return RunBackgroundResult(is_waiting=False, should_continue=False)

    return RunBackgroundResult(is_waiting=False, should_continue=False)


async def handle_run_background_tasks(
    agent: Any,
    background_tasks: Dict[str, Any],
    is_waiting_for_tasks: bool,
    sleep_func: Callable[[float], Awaitable[Any]],
) -> RunBackgroundResult:
    injected_a_result = await inject_completed_background_tasks(agent, background_tasks)

    if is_waiting_for_tasks and injected_a_result:
        print("A background task completed. Resuming LLM interaction.")
    is_waiting_for_tasks = resume_background_waiting_after_injected_result(
        is_waiting_for_tasks,
        injected_a_result,
    )

    if is_waiting_for_tasks:
        if background_tasks:
            print(f"Waiting for {len(background_tasks)} background task(s) to complete...")
            await sleep_func(0.5)
            return RunBackgroundResult(is_waiting=True, should_continue=True)
        print("All background tasks are complete. Resuming LLM interaction for final summary.")
        return RunBackgroundResult(is_waiting=False, should_continue=False)

    return RunBackgroundResult(is_waiting=False, should_continue=False)
