import json
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List


_TOKEN_USAGE_WRITE_LOCK = threading.Lock()


def append_token_usage_log(token_usage_path: str | Path, usage: Dict[str, Any], run_id: str = "") -> None:
    path = Path(token_usage_path)
    record = dict(usage)
    if run_id:
        record["run_id"] = run_id
    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    with _TOKEN_USAGE_WRITE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)


def log_token_usage_if_enabled(
    token_usage_path: str | Path | None,
    usage: Dict[str, Any],
    run_id: str = "",
) -> None:
    if not token_usage_path:
        return
    try:
        append_token_usage_log(token_usage_path, usage, run_id)
    except Exception as error:
        print(f"[LLMClient] Warning: Failed to log token usage to {token_usage_path}. Error: {error}")


def notify_llm_start(callbacks: Iterable[Any], provider_name: str, messages: List[Dict[str, Any]]) -> None:
    message_contents = [msg.get("content", "") for msg in messages]
    for callback in callbacks:
        if hasattr(callback, "on_llm_start"):
            try:
                callback.on_llm_start({"name": provider_name}, message_contents)
            except Exception:
                pass


def notify_llm_end(callbacks: Iterable[Any], model: str, result: Dict[str, Any]) -> None:
    response = {
        "llm_output": {
            "token_usage": result["usage"],
            "model_name": model,
        },
        "generations": [[{"text": result["content"]}]],
    }
    for callback in callbacks:
        if hasattr(callback, "on_llm_end"):
            try:
                callback.on_llm_end(response)
            except Exception:
                pass


def notify_llm_new_token(callbacks: Iterable[Any], token: str) -> None:
    for callback in callbacks:
        if hasattr(callback, "on_llm_new_token"):
            callback.on_llm_new_token(token)
