import asyncio
import concurrent.futures
import contextlib
import functools
import json
import queue
import threading
import time
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from typing import Any, Awaitable, Callable

from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.request_cache import JsonCache
from auto_firm_agent.agent_core.runtime_metrics import log_runtime_metric_if_enabled
from auto_firm_agent.agent_core.tools.result_formatting import (
    format_tool_result_for_history,
    tool_result_keep_chars,
)

ToolMessage = tuple[str, str]
SyncToolExecutor = Callable[[str, dict[str, Any]], str]
AsyncToolExecutor = Callable[[str, dict[str, Any]], Awaitable[str]]


@contextlib.asynccontextmanager
async def _locked_tool_cache(cache: JsonCache, cache_key: dict[str, Any]):
    lock = cache.locked(cache_key)
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, lock.__enter__)
    try:
        yield
    finally:
        await loop.run_in_executor(None, lock.__exit__, None, None, None)


@contextlib.asynccontextmanager
async def _no_tool_cache_lock():
    yield


def _tool_usage_error(code: str, message: str) -> str:
    return f"[Tool Usage Error: {code}] {message}"


def _serialized_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))


def _log_tool_metric(
    tool: ExecutableTool,
    tool_name: str,
    tool_input: dict[str, Any],
    status: str,
    started_at: float,
    result: Any = None,
    event: str = "tool_call",
) -> None:
    context = getattr(tool, "context", None)
    if context is None:
        return
    output_dir = context.get("output")
    llm_overrides = context.get("llm_overrides", {}) or {}
    run_id = str(llm_overrides.get("token_run_id", "")) if isinstance(llm_overrides, dict) else ""
    log_runtime_metric_if_enabled(
        output_dir,
        {
            "event": event,
            "tool": tool_name,
            "status": status,
            "latency_seconds": round(time.perf_counter() - started_at, 6),
            "input_bytes": _serialized_size(tool_input),
            "output_bytes": _serialized_size(result) if result is not None else 0,
        },
        run_id,
    )


def _tool_cache(tool: ExecutableTool) -> JsonCache | None:
    context = getattr(tool, "context", None)
    if context is None or context.get("tool_cache_enabled", True) is False:
        return None
    output_dir = context.get("output")
    if not output_dir:
        return None
    llm_overrides = context.get("llm_overrides", {}) or {}
    run_id = str(llm_overrides.get("token_run_id", "")) if isinstance(llm_overrides, dict) else ""
    return JsonCache(Path(output_dir) / "tool_cache.sqlite", namespace=f"tool:{run_id}")


def _tool_cache_key(tool: ExecutableTool, tool_input: dict[str, Any]) -> dict[str, Any] | None:
    cache_key_method = getattr(tool, "cache_key", None)
    if not callable(cache_key_method):
        return None
    return cache_key_method(tool_input)


def _duplicate_tool_request_result(
    tool: ExecutableTool,
    tool_name: str,
    tool_input: dict[str, Any],
    keep_chars: int,
    started_at: float,
    cache: JsonCache | None,
    cache_key: dict[str, Any] | None,
) -> str | None:
    control_method = getattr(tool, "duplicate_request_control", None)
    if not callable(control_method):
        return None
    cached = cache.get(cache_key) if cache is not None and cache_key is not None else None
    cached_result = cached.get("result") if isinstance(cached, dict) else None
    result = control_method(tool_input, cached_result)
    if result is None:
        return None
    formatted = format_tool_result_for_history(tool_name, tool_input, result, keep_chars)
    _log_tool_metric(
        tool,
        tool_name,
        tool_input,
        "duplicate_control",
        started_at,
        result,
        event="tool_duplicate_control",
    )
    return formatted


def _cached_tool_result(
    tool: ExecutableTool,
    tool_name: str,
    tool_input: dict[str, Any],
    keep_chars: int,
    started_at: float,
    cache: JsonCache,
    cache_key: dict[str, Any],
) -> str | None:
    cached = cache.get(cache_key)
    if not isinstance(cached, dict) or "result" not in cached:
        return None
    result = cached["result"]
    formatted = format_tool_result_for_history(tool_name, tool_input, result, keep_chars)
    _log_tool_metric(
        tool,
        tool_name,
        tool_input,
        "cache_hit",
        started_at,
        result,
        event="tool_cache_hit",
    )
    return formatted


def execute_tool(
    tools: dict[str, ExecutableTool],
    tool_name: str,
    tool_input: dict[str, Any],
    keep_chars: int,
) -> str:
    if tool_name not in tools:
        error_msg = _tool_usage_error(
            "unknown_tool",
            f"Tool '{tool_name}' does not exist. Available tools: {list(tools.keys())}",
        )
        print(error_msg)
        return error_msg

    tool = tools[tool_name]
    started_at = time.perf_counter()
    print(f"Executing tool: {tool_name} with input: {json.dumps(tool_input, ensure_ascii=False, default=str)}")
    cache = _tool_cache(tool)
    cache_key = _tool_cache_key(tool, tool_input) if cache is not None else None
    cache_guard: AbstractContextManager[None] = (
        cache.locked(cache_key)
        if cache is not None and cache_key is not None
        else nullcontext()
    )
    with cache_guard:
        duplicate_result = _duplicate_tool_request_result(
            tool,
            tool_name,
            tool_input,
            keep_chars,
            started_at,
            cache,
            cache_key,
        )
        if duplicate_result is not None:
            return duplicate_result
        if cache is not None and cache_key is not None:
            cached_result = _cached_tool_result(
                tool,
                tool_name,
                tool_input,
                keep_chars,
                started_at,
                cache,
                cache_key,
            )
            if cached_result is not None:
                return cached_result
        result_queue = queue.Queue()

        def execute_in_thread():
            try:
                safe_input_for_exec = {str(k): v for k, v in tool_input.items()}
                result = tool.execute(**safe_input_for_exec)
                result_queue.put(("success", result))
            except Exception as e:
                print(f"Exception in tool '{tool_name}' execution thread: {e}")
                result_queue.put(("error", e))

        thread = threading.Thread(target=execute_in_thread, daemon=True, name=f"ToolThread-{tool_name}")
        thread.start()
        default_timeout = 300
        timeout_seconds = tool.timeout if hasattr(tool, 'timeout') and tool.timeout is not None else default_timeout
        try:
            status, result = result_queue.get(timeout=timeout_seconds)
            if status == "success" and cache is not None and cache_key is not None:
                cache.set(cache_key, {"result": result})
            if status == "success":
                record_method = getattr(tool, "record_tool_result", None)
                if callable(record_method):
                    record_method(tool_input, result)
            tool_input_str_for_log = json.dumps(tool_input, ensure_ascii=False, default=str)
            if status == "success":
                try:
                    formatted = format_tool_result_for_history(tool_name, tool_input, result, keep_chars)
                    _log_tool_metric(tool, tool_name, tool_input, "success", started_at, result)
                    return formatted
                except Exception as e:
                    print(f"Warning: Tool '{tool_name}' result cannot be safely converted to string or formatted: {e}")
                    _log_tool_metric(tool, tool_name, tool_input, "formatting_error", started_at, result)
                    return (
                        f"Tool: {tool_name}\nParameters: {tool_input_str_for_log}\nResult:\n "
                        f"<Undisplayable complex object, conversion/formatting error: {str(e)}>"
                    )
            error_obj = result
            print(
                f"Tool '{tool_name}' execution failed. Input: {tool_input_str_for_log}. "
                f"Error: {type(error_obj).__name__}: {str(error_obj)}"
            )
            _log_tool_metric(tool, tool_name, tool_input, "error", started_at, error_obj)
            return (
                f"Tool: {tool_name}\nParameters: {tool_input_str_for_log}\nResult:\n "
                f"{_tool_usage_error('tool_execution_failed', f'{type(error_obj).__name__}: {str(error_obj)}')}"
            )
        except queue.Empty:
            tool_input_str_for_log = json.dumps(tool_input, ensure_ascii=False, default=str)
            print(f"Tool '{tool_name}' execution timed out (exceeded {timeout_seconds} seconds). Input: {tool_input_str_for_log}")
            _log_tool_metric(tool, tool_name, tool_input, "timeout", started_at)
            return (
                f"Tool: {tool_name}\nParameters: {tool_input_str_for_log}\nResult:\n "
                f"{_tool_usage_error('tool_timeout', f'Execution timed out after {timeout_seconds} seconds.')}"
            )
        except Exception as e:
            tool_input_str_for_log = json.dumps(tool_input, ensure_ascii=False, default=str)
            print(f"Unexpected queue or processing error during tool '{tool_name}' execution: {e}. Input: {tool_input_str_for_log}")
            _log_tool_metric(tool, tool_name, tool_input, "error", started_at, e)
            return (
                f"Tool: {tool_name}\nParameters: {tool_input_str_for_log}\nResult:\n "
                f"{_tool_usage_error('tool_execution_failed', f'Unexpected error during execution: {str(e)}')}"
            )


async def execute_tool_async(
    tools: dict[str, ExecutableTool],
    tool_name: str,
    tool_input: dict[str, Any],
    keep_chars: int,
) -> str:
    if tool_name not in tools:
        error_msg = _tool_usage_error(
            "unknown_tool",
            f"Tool '{tool_name}' does not exist. Available tools: {list(tools.keys())}",
        )
        print(error_msg)
        return error_msg

    tool = tools[tool_name]
    started_at = time.perf_counter()
    loop = asyncio.get_running_loop()
    cache = _tool_cache(tool)
    cache_key = _tool_cache_key(tool, tool_input) if cache is not None else None
    cache_guard = (
        _locked_tool_cache(cache, cache_key)
        if cache is not None and cache_key is not None
        else _no_tool_cache_lock()
    )
    async with cache_guard:
        duplicate_result = _duplicate_tool_request_result(
            tool,
            tool_name,
            tool_input,
            keep_chars,
            started_at,
            cache,
            cache_key,
        )
        if duplicate_result is not None:
            return duplicate_result
        if cache is not None and cache_key is not None:
            cached_result = _cached_tool_result(
                tool,
                tool_name,
                tool_input,
                keep_chars,
                started_at,
                cache,
                cache_key,
            )
            if cached_result is not None:
                return cached_result

        default_timeout = 600
        timeout_seconds = tool.timeout if hasattr(tool, 'timeout') and tool.timeout is not None else default_timeout

        try:
            safe_input_for_exec = {str(k): v for k, v in tool_input.items()}

            if hasattr(tool, 'aexecute') and callable(getattr(tool, 'aexecute')):
                result = await asyncio.wait_for(
                    tool.aexecute(**safe_input_for_exec),
                    timeout=timeout_seconds,
                )
            else:
                future = loop.run_in_executor(
                    None,
                    functools.partial(tool.execute, **safe_input_for_exec),
                )
                result = await asyncio.wait_for(future, timeout=timeout_seconds)

            if cache is not None and cache_key is not None:
                cache.set(cache_key, {"result": result})
            record_method = getattr(tool, "record_tool_result", None)
            if callable(record_method):
                record_method(tool_input, result)

            formatted = format_tool_result_for_history(tool_name, tool_input, result, keep_chars)
            _log_tool_metric(tool, tool_name, tool_input, "success", started_at, result)
            return formatted

        except asyncio.TimeoutError:
            error_msg = (
                f"Tool: {tool_name}\nParameters: {json.dumps(tool_input, ensure_ascii=False, default=str)}\n"
                f"Result:\n {_tool_usage_error('tool_timeout', f'Tool execution exceeded {timeout_seconds} seconds.')}"
            )
            print(f"Tool '{tool_name}' execution timed out.")
            _log_tool_metric(tool, tool_name, tool_input, "timeout", started_at)
            return error_msg
        except Exception as e:
            error_msg = (
                f"Tool: {tool_name}\nParameters: {json.dumps(tool_input, ensure_ascii=False, default=str)}\n"
                f"Result:\n {_tool_usage_error('tool_execution_failed', f'{type(e).__name__}: {str(e)}')}"
            )
            print(f"Exception in async tool '{tool_name}' execution: {e}")
            _log_tool_metric(tool, tool_name, tool_input, "error", started_at, e)
            return error_msg


def build_tool_executors(agent: Any) -> tuple[SyncToolExecutor, AsyncToolExecutor]:
    def sync_execute(tool_name: str, tool_input: dict[str, Any]) -> str:
        return execute_tool(
            agent.tools,
            tool_name,
            tool_input,
            keep_chars=tool_result_keep_chars(agent.context),
        )

    async def async_execute(tool_name: str, tool_input: dict[str, Any]) -> str:
        return await execute_tool_async(
            agent.tools,
            tool_name,
            tool_input,
            keep_chars=tool_result_keep_chars(agent.context),
        )

    return sync_execute, async_execute


def run_auto_tools(
    tool_calls: list[dict[str, Any]],
    execute: Any,
) -> list[ToolMessage]:
    messages: list[ToolMessage] = []
    with concurrent.futures.ThreadPoolExecutor() as executor:
        future_to_tool_call = {}
        for tool_call in tool_calls:
            tool_name = tool_call.get("name") or tool_call.get("tool_name")
            tool_input = tool_call.get("input") or tool_call.get("tool_input", {})
            if not tool_name:
                print("Warning: tool_name not provided in tool_call, skipping.")
                continue

            future = executor.submit(execute, tool_name, tool_input)
            future_to_tool_call[future] = tool_call

        for future in concurrent.futures.as_completed(future_to_tool_call):
            tool_call = future_to_tool_call[future]
            tool_name = tool_call.get("name") or tool_call.get("tool_name")
            try:
                tool_result = future.result()
                print(f"Tool execution result for '{tool_name}':\n{tool_result}")
                messages.append((tool_result, "tool_result"))
            except Exception as exc:
                print(f"Tool '{tool_name}' generated an exception: {exc}")
                messages.append((f"Tool execution for '{tool_name}' failed with error: {exc}", "tool_result_error"))
    return messages


async def run_auto_tools_async(
    tool_calls: list[dict[str, Any]],
    execute: Any,
) -> list[ToolMessage]:
    tasks = []
    for tool_call in tool_calls:
        tool_name = tool_call.get("name") or tool_call.get("tool_name")
        tool_input = tool_call.get("input") or tool_call.get("tool_input", {})
        if not tool_name:
            print("Warning: tool_name not provided in tool_call, skipping.")
            continue
        tasks.append(execute(tool_name, tool_input))

    if not tasks:
        return []

    tool_results = await asyncio.gather(*tasks, return_exceptions=True)
    messages: list[ToolMessage] = []

    for result in tool_results:
        if isinstance(result, Exception):
            print(f"An exception occurred during concurrent tool execution: {result}")
            messages.append((f"Tool execution failed with error: {result}", "tool_result_error"))
        else:
            print(f"Tool execution result:\n{result}")
            messages.append((result, "tool_result"))

    return messages
