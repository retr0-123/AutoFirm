from typing import Any


def background_task_started_message(action: str, task_id: str, sync: bool = False) -> str:
    if sync:
        return (
            f"Background task started. Task Name: '{action}', Task ID: '{task_id}'. "
            "You can continue with other operations; the result will be provided automatically later."
        )
    return (
        f"Background task started. Task name: '{action}', task ID: '{task_id}'. "
        "You can continue with other operations; the result will arrive automatically later."
    )


def background_job_completed_message(task_id: str, tool_name: str, tool_input: str, result: str) -> str:
    return f"Background job '{task_id}' ({tool_name}) has completed.\nParameters: {tool_input}\nResult:\n{result}"


def background_job_failed_message(task_id: str, tool_name: str, tool_input: str, error: Exception) -> str:
    return f"Background job '{task_id}' ({tool_name}) failed.\nParameters: {tool_input}\nError: {type(error).__name__}: {str(error)}"


def background_job_missing_result_message(task_id: str) -> str:
    return f"Background job '{task_id}' finished but no result was found in its queue."


def background_task_completed_message(task_id: str, result: Any) -> str:
    return f"Background task '{task_id}' has completed.\nResult:\n{result}"


def background_task_failed_message(task_id: str, error: Exception) -> str:
    return f"Background task '{task_id}' failed.\nError: {type(error).__name__}: {error}"


def wait_without_background_message(async_mode: bool = False) -> str:
    background_kind = "tasks" if async_mode else "jobs"
    return (
        f"Warning: You used the 'wait' action, but there are no background {background_kind} running. "
        "Please choose another action or use 'finish' to complete the task."
    )


def finish_blocked_by_background_message(async_mode: bool = False) -> str:
    if async_mode:
        return (
            "System Note: Your request to finish is acknowledged. "
            "The system will now wait for all background tasks to complete before generating the final summary. "
            "To explicitly wait without finishing, use the 'wait' action next time."
        )
    return (
        "System Note: Your request to finish is acknowledged, but background jobs are still running. "
        "The system will wait for them to complete before generating the final summary. "
        "To explicitly wait without finishing, use the 'wait' action next time."
    )


def invalid_action_input_message(action: str, action_input: Any) -> str:
    return (
        f"Error: 'action_input' for tool '{action}' is invalid or missing "
        f"(requires a dictionary), received {type(action_input)}."
    )


def stream_tool_input_error_message(action: str, action_input: Any) -> str:
    return (
        f"Error: Tool '{action}' expects 'action_input' to be a dictionary, "
        f"received {type(action_input)}: {str(action_input)[:100]}..."
    )


def status_mismatch_message(action: str | None, status: str | None, stream: bool = False) -> str:
    if stream:
        expected = "complete" if action == "finish" else "continue"
        return f"Error: Response is inconsistent. If action is '{action}', status should be {expected}, but received '{status}'."
    return (
        f"Error: Your response is inconsistent. If action is '{action}', status should be "
        f"'complete' if action is 'finish' else 'continue', but received '{status}'."
    )
