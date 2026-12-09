from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auto_firm_agent.benchmark.artifacts import FAILED_MARKER_NAME, canonical_run_dir
from auto_firm_agent.benchmark.manifest import load_experiment_manifest
from auto_firm_agent.benchmark.pricing import calculate_usage_cost, load_price_table
from auto_firm_agent.benchmark.scheduler import build_experiment_run_specs


def build_monitor_report(
    manifest_path: Path,
    output_root: Path,
    *,
    dataset_root: Path | None = None,
    stale_seconds: int = 1800,
    now: datetime | None = None,
) -> dict[str, Any]:
    if stale_seconds < 1:
        raise ValueError("stale_seconds must be positive")
    manifest = load_experiment_manifest(manifest_path, dataset_root=dataset_root, require_paths=False)
    specs = build_experiment_run_specs(manifest, output_root)
    prices = load_price_table(manifest.price_table)
    current_time = now or datetime.now(timezone.utc)
    counts: Counter[str] = Counter()
    variant_counts: dict[str, Counter[str]] = defaultdict(Counter)
    active_runs: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    totals = {
        "llm_calls": 0,
        "llm_cache_hits": 0,
        "llm_transport_errors": 0,
        "llm_circuit_open_events": 0,
        "llm_saved_tokens": 0,
        "duplicate_llm_submissions": 0,
        "total_tokens": 0,
        "tool_calls": 0,
        "tool_cache_hits": 0,
        "kb_queries": 0,
        "priced_runs": 0,
        "cost_usd": 0.0,
    }

    for spec in specs:
        run_dir = canonical_run_dir(
            output_root,
            spec.firmware.firmware_id,
            spec.variant,
            spec.trial,
            spec.seed,
        )
        state = _run_state(run_dir)
        counts[state] += 1
        variant_counts[spec.variant][state] += 1
        measurements = _measure_run(run_dir, spec.run_id, prices, state=state)
        for field in (
            "llm_calls",
            "llm_cache_hits",
            "llm_transport_errors",
            "llm_circuit_open_events",
            "llm_saved_tokens",
            "duplicate_llm_submissions",
            "total_tokens",
            "tool_calls",
            "tool_cache_hits",
            "kb_queries",
        ):
            totals[field] += measurements[field]
        if measurements["cost_usd"] is not None:
            totals["priced_runs"] += 1
            totals["cost_usd"] += measurements["cost_usd"]
        if state == "running":
            started_at = _run_started_at(run_dir)
            last_activity = _last_activity(run_dir)
            inactive_seconds = (
                max(0.0, (current_time - last_activity).total_seconds())
                if last_activity is not None
                else None
            )
            active_runs.append({
                "run_id": spec.run_id,
                "firmware_id": spec.firmware.firmware_id,
                "variant": spec.variant,
                "trial": spec.trial,
                "started_at": started_at.isoformat() if started_at else None,
                "elapsed_seconds": (
                    max(0.0, (current_time - started_at).total_seconds())
                    if started_at is not None
                    else None
                ),
                "last_activity_at": last_activity.isoformat() if last_activity else None,
                "inactive_seconds": inactive_seconds,
                "stale": inactive_seconds is None or inactive_seconds > stale_seconds,
                **measurements,
            })
        elif state == "failed":
            failures.append({
                "run_id": spec.run_id,
                "firmware_id": spec.firmware.firmware_id,
                "variant": spec.variant,
                "trial": spec.trial,
                "error": _failure_summary(run_dir),
            })

    states = ("pending", "running", "complete", "failed")
    return {
        "schema_version": "afa.monitor.v1",
        "generated_at": current_time.isoformat(),
        "experiment_id": manifest.experiment_id,
        "planned_runs": len(specs),
        "counts": {state: counts[state] for state in states},
        "by_variant": [
            {"variant": variant, **{state: variant_counts[variant][state] for state in states}}
            for variant in sorted(variant_counts)
        ],
        "totals": totals,
        "active_runs": active_runs,
        "failures": failures,
    }


def format_monitor_report(report: dict[str, Any]) -> str:
    counts = report["counts"]
    lines = [
        f"Experiment {report['experiment_id']}: planned={report['planned_runs']} "
        f"pending={counts['pending']} running={counts['running']} "
        f"complete={counts['complete']} failed={counts['failed']}",
    ]
    totals = report["totals"]
    lines.append(
        f"Observed: llm_calls={totals['llm_calls']} tokens={totals['total_tokens']} "
        f"llm_cache_hits={totals['llm_cache_hits']} saved_tokens={totals['llm_saved_tokens']} "
        f"transport_errors={totals['llm_transport_errors']} circuit_open={totals['llm_circuit_open_events']} "
        f"duplicate_llm_submissions={totals['duplicate_llm_submissions']} "
        f"tool_calls={totals['tool_calls']} tool_cache_hits={totals['tool_cache_hits']} "
        f"kb_queries={totals['kb_queries']} "
        f"cost_usd={totals['cost_usd']:.6f} priced_runs={totals['priced_runs']}"
    )
    for run in report["active_runs"]:
        lines.append(
            f"RUNNING {run['run_id']} elapsed={_format_seconds(run['elapsed_seconds'])} "
            f"inactive={_format_seconds(run['inactive_seconds'])} stale={str(run['stale']).lower()}"
        )
    for failure in report["failures"]:
        lines.append(f"FAILED {failure['run_id']}: {failure['error']}")
    return "\n".join(lines)


def _run_state(run_dir: Path) -> str:
    if (run_dir / "complete.json").is_file():
        return "complete"
    if (run_dir / FAILED_MARKER_NAME).is_file():
        return "failed"
    if run_dir.is_dir():
        return "running"
    return "pending"


def _measure_run(
    run_dir: Path,
    run_id: str,
    prices: dict[str, Any],
    *,
    state: str,
) -> dict[str, Any]:
    if state in {"complete", "failed"}:
        stored = _stored_measurements(run_dir / "metrics.json")
        if stored is not None:
            return stored
    token_rows: list[dict[str, Any]] = []
    for path in _named_files(run_dir, "token_usage.jsonl"):
        for row in _read_jsonl(path):
            if row.get("run_id") not in (None, "", run_id):
                continue
            token_rows.append(row)
    runtime_rows = [
        row
        for path in _named_files(run_dir, "runtime_metrics.jsonl")
        for row in _read_jsonl(path)
    ]
    request_counts = Counter(
        str(row["request_hash"])
        for row in token_rows
        if row.get("request_hash")
    )
    knowledge_rows = [
        row
        for path in _named_files(run_dir, "knowledge_metrics.jsonl")
        for row in _read_jsonl(path)
    ]
    return {
        "llm_calls": sum(row.get("event", "llm_call") == "llm_call" for row in token_rows),
        "llm_cache_hits": sum(row.get("event") == "llm_cache_hit" for row in token_rows),
        "llm_transport_errors": sum(
            row.get("status") == "error"
            and (
                row.get("event") == "llm_circuit_open"
                or str(row.get("error_type", "")).startswith(("API", "LLMTransport", "LLMCircuit"))
            )
            for row in token_rows
        ),
        "llm_circuit_open_events": sum(row.get("event") == "llm_circuit_open" for row in token_rows),
        "llm_saved_tokens": sum(
            row["source_total_tokens"]
            for row in token_rows
            if row.get("event") == "llm_cache_hit"
            and isinstance(row.get("source_total_tokens"), int)
            and not isinstance(row.get("source_total_tokens"), bool)
        ),
        "duplicate_llm_submissions": sum(max(0, count - 1) for count in request_counts.values()),
        "total_tokens": sum(
            row["total_tokens"]
            for row in token_rows
            if isinstance(row.get("total_tokens"), int) and not isinstance(row.get("total_tokens"), bool)
        ),
        "tool_calls": sum(row.get("event") == "tool_call" for row in runtime_rows),
        "tool_cache_hits": sum(row.get("event") == "tool_cache_hit" for row in runtime_rows),
        "kb_queries": sum(str(row.get("operation") or "").lower() == "query" for row in knowledge_rows),
        "cost_usd": calculate_usage_cost(token_rows, prices),
    }


def _stored_measurements(path: Path) -> dict[str, Any] | None:
    try:
        row = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(row, dict):
        return None
    return {
        "llm_calls": _nonnegative_int(row.get("llm_calls")),
        "llm_cache_hits": _nonnegative_int(row.get("llm_cache_hits")),
        "llm_transport_errors": _nonnegative_int(row.get("llm_transport_errors")),
        "llm_circuit_open_events": _nonnegative_int(row.get("llm_circuit_open_events")),
        "llm_saved_tokens": _nonnegative_int(row.get("llm_saved_tokens")),
        "duplicate_llm_submissions": _nonnegative_int(row.get("duplicate_llm_submissions")),
        "total_tokens": _nonnegative_int(row.get("total_tokens")),
        "tool_calls": _nonnegative_int(row.get("tool_invocations")),
        "tool_cache_hits": _nonnegative_int(row.get("tool_cache_hits")),
        "kb_queries": _nonnegative_int(row.get("kb_queries")),
        "cost_usd": (
            float(row["monetary_cost_usd"])
            if isinstance(row.get("monetary_cost_usd"), (int, float))
            and not isinstance(row.get("monetary_cost_usd"), bool)
            else None
        ),
    }


def _nonnegative_int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _named_files(run_dir: Path, name: str) -> list[Path]:
    return sorted(run_dir.rglob(name)) if run_dir.is_dir() else []


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return rows
    for line in lines:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _run_started_at(run_dir: Path) -> datetime | None:
    path = run_dir / "run_manifest.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("started_at")
        return datetime.fromisoformat(str(value)) if value else None
    except (OSError, ValueError, json.JSONDecodeError, AttributeError):
        return None


def _last_activity(run_dir: Path) -> datetime | None:
    candidates = [run_dir / "run_manifest.json", run_dir / "stdout.log", run_dir / "stderr.log"]
    for name in ("token_usage.jsonl", "runtime_metrics.jsonl", "knowledge_metrics.jsonl", "verification_results.jsonl"):
        candidates.extend(_named_files(run_dir, name))
    timestamps = [path.stat().st_mtime for path in candidates if path.is_file()]
    return datetime.fromtimestamp(max(timestamps), timezone.utc) if timestamps else None


def _failure_summary(run_dir: Path) -> str:
    metrics_path = run_dir / "metrics.json"
    try:
        error = json.loads(metrics_path.read_text(encoding="utf-8")).get("error")
        if error:
            return str(error)[-500:]
    except (OSError, ValueError, json.JSONDecodeError, AttributeError):
        pass
    for name in ("stderr.log", "stdout.log"):
        path = run_dir / name
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if text:
            return text[-500:]
    return "no error summary"


def _format_seconds(value: object) -> str:
    return f"{float(value):.0f}s" if isinstance(value, (int, float)) else "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only status monitor for canonical paper experiments.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output_root", type=Path)
    parser.add_argument("--dataset-root", type=Path, default=None)
    parser.add_argument("--stale-seconds", type=int, default=1800)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()
    report = build_monitor_report(
        args.manifest,
        args.output_root,
        dataset_root=args.dataset_root,
        stale_seconds=args.stale_seconds,
    )
    print(json.dumps(report, indent=2, sort_keys=True) if args.as_json else format_monitor_report(report))


if __name__ == "__main__":
    main()
