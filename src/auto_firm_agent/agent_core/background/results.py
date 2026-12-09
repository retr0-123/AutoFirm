import json
import queue
from typing import Any, Dict, Iterable, MutableMapping, Tuple

from auto_firm_agent.agent_core.agent.response_messages import (
    background_job_completed_message,
    background_job_failed_message,
    background_job_missing_result_message,
    background_task_completed_message,
    background_task_failed_message,
)


def background_job_result_message(task_id: str, job_info: Dict[str, Any]) -> Tuple[str, str]:
    try:
        status, result = job_info["queue"].get_nowait()
        tool_name = job_info["tool_name"]
        tool_input = job_info["tool_input"]
        tool_input_str = json.dumps(tool_input, ensure_ascii=False, default=str)

        if status == "success":
            return (
                background_job_completed_message(task_id, tool_name, tool_input_str, str(result)),
                "background_tool_result",
            )
        return (
            background_job_failed_message(task_id, tool_name, tool_input_str, result),
            "background_tool_result",
        )
    except queue.Empty:
        return background_job_missing_result_message(task_id), "background_tool_error"


async def background_task_result_message(task_id: str, task: Any) -> Tuple[str, str]:
    try:
        result = await task
        return background_task_completed_message(task_id, result), "background_tool_result"
    except Exception as e:
        return background_task_failed_message(task_id, e), "background_tool_error"


def remove_completed_background_items(items: MutableMapping[str, Any], completed_ids: Iterable[str]) -> int:
    removed = 0
    missing = object()
    for task_id in completed_ids:
        if items.pop(task_id, missing) is not missing:
            removed += 1
    return removed


def inject_completed_background_jobs(agent: Any, background_jobs: MutableMapping[str, Dict[str, Any]]) -> bool:
    completed_jobs = {}
    injected_a_result = False
    for task_id, job_info in background_jobs.items():
        if not job_info["thread"].is_alive():
            try:
                job_result_message, message_type = background_job_result_message(task_id, job_info)
                log_label = "Result" if message_type == "background_tool_result" else "Error"
                print(f"--- Injected Background Job {log_label} ---\n{job_result_message}\n---------------------------------------")
                agent.add_message("user", job_result_message, type=message_type)
            except Exception as e:
                error_message = f"An unexpected error occurred while processing result for background job '{task_id}': {e}"
                print(f"--- Injected Background Job Error ---\n{error_message}\n--------------------------------------")
                agent.add_message("user", error_message, type="background_tool_error")

            completed_jobs[task_id] = job_info
            injected_a_result = True

    remove_completed_background_items(background_jobs, completed_jobs)
    return injected_a_result


async def inject_completed_background_tasks(agent: Any, background_tasks: MutableMapping[str, Any]) -> bool:
    completed_tasks = {}
    injected_a_result = False
    for task_id, task in background_tasks.items():
        if task.done():
            message, message_type = await background_task_result_message(task_id, task)
            log_label = "Result" if message_type == "background_tool_result" else "Error"
            print(f"--- Injected Background Task {log_label} ---\n{message}\n---------------------------------------")
            agent.add_message("user", message, type=message_type)

            completed_tasks[task_id] = task
            injected_a_result = True

    remove_completed_background_items(background_tasks, completed_tasks)
    return injected_a_result
