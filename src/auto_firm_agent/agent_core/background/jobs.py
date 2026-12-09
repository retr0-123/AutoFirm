import asyncio
import queue
import threading
import uuid
from typing import Any, Awaitable, Callable, Dict, Tuple

from auto_firm_agent.agent_core.basetool import ExecutableTool


def is_background_tool(tool: Any) -> bool:
    return bool(tool and getattr(tool, "is_background_task", False))


def start_background_job(
    tool_name: str,
    tool_input: Dict[str, Any],
    tool: ExecutableTool,
) -> Tuple[str, Dict[str, Any]]:
    task_id = f"{tool_name}_{uuid.uuid4().hex[:6]}"
    result_queue = queue.Queue()

    def execute_in_thread_bg() -> None:
        try:
            safe_input_for_exec = {str(k): v for k, v in tool_input.items()}
            result = tool.execute(**safe_input_for_exec)
            result_queue.put(("success", result))
        except Exception as e:
            print(f"Exception in background tool '{tool_name}' thread: {e}")
            result_queue.put(("error", e))

    thread = threading.Thread(target=execute_in_thread_bg, daemon=True, name=f"BGToolThread-{task_id}")
    thread.start()

    return task_id, {
        "thread": thread,
        "queue": result_queue,
        "tool_name": tool_name,
        "tool_input": tool_input,
    }


def start_background_task(
    tool_name: str,
    tool_input: Dict[str, Any],
    execute_tool_async: Callable[[str, Dict[str, Any]], Awaitable[str]],
) -> Tuple[str, asyncio.Task]:
    task_id = f"{tool_name}_{uuid.uuid4().hex[:6]}"
    task = asyncio.create_task(execute_tool_async(tool_name, tool_input))
    return task_id, task


def resume_background_waiting_after_injected_result(is_waiting: bool, injected_a_result: bool) -> bool:
    if is_waiting and injected_a_result:
        return False
    return is_waiting
