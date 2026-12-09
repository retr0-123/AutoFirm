import json
import os
from datetime import datetime, timezone

from auto_firm_agent.benchmark.artifacts import canonical_run_dir
from auto_firm_agent.benchmark.monitor import build_monitor_report, format_monitor_report


def test_monitor_reports_progress_metrics_stale_run_and_failure(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    price_table = tmp_path / "prices.json"
    price_table.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "currency": "USD",
        "basis": "per_million_tokens",
        "models": {
            "test-model": {
                "input_per_million_usd": 1,
                "output_per_million_usd": 2,
                "cached_input_per_million_usd": 0.5,
            },
        },
    }), encoding="utf-8")
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "monitor-test",
        "price_table": "prices.json",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [
            {"name": "full", "runner": "auto", "ablation": {}},
            {"name": "flat", "runner": "auto", "ablation": {}},
            {"name": "firmhive", "runner": "firmhive", "ablation": {}},
        ],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    output_root = tmp_path / "runs"
    complete_dir = canonical_run_dir(output_root, "fw", "full", 1, 42)
    complete_dir.mkdir(parents=True)
    (complete_dir / "complete.json").write_text("{}\n", encoding="utf-8")

    running_dir = canonical_run_dir(output_root, "fw", "flat", 1, 42)
    metrics_dir = running_dir / "artifacts" / "firmhive"
    metrics_dir.mkdir(parents=True)
    started_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    (running_dir / "run_manifest.json").write_text(json.dumps({"started_at": started_at.isoformat()}), encoding="utf-8")
    (metrics_dir / "token_usage.jsonl").write_text(json.dumps({
        "run_id": "fw--flat--trial-001--seed-42",
        "model": "test-model",
        "event": "llm_call",
        "request_hash": "request-a",
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "cached_tokens": 0,
        "total_tokens": 15,
    }) + "\n" + json.dumps({
        "run_id": "fw--flat--trial-001--seed-42",
        "model": "test-model",
        "event": "llm_cache_hit",
        "request_hash": "request-a",
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cached_tokens": 0,
        "total_tokens": 0,
        "source_total_tokens": 15,
    }) + "\n", encoding="utf-8")
    (metrics_dir / "runtime_metrics.jsonl").write_text(
        '{"event":"tool_call"}\n{"event":"tool_cache_hit"}\n',
        encoding="utf-8",
    )
    (metrics_dir / "knowledge_metrics.jsonl").write_text('{"operation":"query"}\n', encoding="utf-8")
    old_timestamp = started_at.timestamp()
    for path in running_dir.rglob("*"):
        if path.is_file():
            os.utime(path, (old_timestamp, old_timestamp))

    failed_dir = canonical_run_dir(output_root, "fw", "firmhive", 1, 42)
    failed_dir.mkdir(parents=True)
    (failed_dir / "failed.json").write_text("{}\n", encoding="utf-8")
    (failed_dir / "metrics.json").write_text(json.dumps({"error": "adapter failed"}), encoding="utf-8")

    report = build_monitor_report(
        manifest,
        output_root,
        stale_seconds=300,
        now=datetime(2026, 1, 1, 1, tzinfo=timezone.utc),
    )

    assert report["counts"] == {"pending": 0, "running": 1, "complete": 1, "failed": 1}
    assert report["active_runs"][0]["stale"] is True
    assert report["active_runs"][0]["llm_calls"] == 1
    assert report["active_runs"][0]["llm_cache_hits"] == 1
    assert report["active_runs"][0]["llm_saved_tokens"] == 15
    assert report["active_runs"][0]["duplicate_llm_submissions"] == 1
    assert report["active_runs"][0]["total_tokens"] == 15
    assert report["active_runs"][0]["tool_calls"] == 1
    assert report["active_runs"][0]["tool_cache_hits"] == 1
    assert report["active_runs"][0]["kb_queries"] == 1
    assert report["active_runs"][0]["cost_usd"] == 0.00002
    assert report["failures"][0]["error"] == "adapter failed"
    rendered = format_monitor_report(report)
    assert "RUNNING fw--flat--trial-001--seed-42" in rendered
    assert "llm_cache_hits=1" in rendered
    assert "saved_tokens=15" in rendered
    assert "tool_cache_hits=1" in rendered
    assert "FAILED fw--firmhive--trial-001--seed-42" in rendered
