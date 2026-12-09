import fcntl
import json
import os
import time
from datetime import datetime, timezone
from typing import Any


def record_kb_metric(
    context: Any,
    *,
    operation: str,
    started: float,
    record_count: int,
    payload: object,
    **details: object,
) -> dict[str, Any]:
    """Persist one compact query/store measurement without affecting tool success."""
    try:
        byte_count = len(json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"))
    except (TypeError, ValueError):
        byte_count = 0
    llm_overrides = context.get("llm_overrides", {})
    run_id = context.get("run_id")
    if not run_id and isinstance(llm_overrides, dict):
        run_id = llm_overrides.get("token_run_id")
    metric = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operation": operation,
        "knowledge_mode": context.get("knowledge_mode", "layered"),
        "record_count": record_count,
        "byte_count": byte_count,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        "agent_id": context.get("agent_id"),
        "agent_name": context.get("agent_name"),
        "stage": context.get("stage"),
        **details,
    }
    if run_id:
        metric["run_id"] = str(run_id)
    output = context.get("output")
    if not isinstance(output, str) or not output:
        return metric
    try:
        os.makedirs(output, exist_ok=True)
        with open(os.path.join(output, "knowledge_metrics.jsonl"), "a", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                handle.write(json.dumps(metric, ensure_ascii=False) + "\n")
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)
    except OSError:
        pass
    return metric
