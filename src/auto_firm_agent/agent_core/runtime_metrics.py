import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


_RUNTIME_METRICS_WRITE_LOCK = threading.Lock()


def append_runtime_metric(
    output_dir: str | Path | None,
    event: Mapping[str, Any],
    run_id: str = "",
) -> None:
    """Append one structured runtime event when an output directory is available."""
    if not output_dir:
        return
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **dict(event),
    }
    if run_id:
        record["run_id"] = run_id
    path = Path(output_dir) / "runtime_metrics.jsonl"
    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    with _RUNTIME_METRICS_WRITE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)


def log_runtime_metric_if_enabled(
    output_dir: str | Path | None,
    event: Mapping[str, Any],
    run_id: str = "",
) -> None:
    try:
        append_runtime_metric(output_dir, event, run_id)
    except Exception as error:
        print(f"[RuntimeMetrics] Warning: Failed to log runtime metric. Error: {error}")
