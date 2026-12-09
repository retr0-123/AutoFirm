import json
from decimal import Decimal
from pathlib import Path
import threading

import pytest

from auto_firm_agent.benchmark.models import BenchmarkRepetition, FirmwareSubject
from auto_firm_agent.benchmark.scheduler import (
    _auto_command,
    build_run_specs,
    collect_auto_metrics,
    collect_firmhive_metrics,
    render_command,
    run_benchmark,
    write_summary_rows,
)
from auto_firm_agent.benchmark.pricing import ModelPrice


def test_build_run_specs_creates_firmhive_full_and_ablation_runs(tmp_path):
    subject = FirmwareSubject("fw-001", tmp_path / "fw")
    subject.firmware_dir.mkdir()

    specs = build_run_specs([subject], output_dir=tmp_path / "runs")

    assert [spec.variant for spec in specs] == [
        "firmhive",
        "full",
        "no_shared_memory",
        "flat_memory",
        "pkh_memory",
        "layered_kb_only",
    ]
    assert [spec.runner for spec in specs] == ["firmhive", "auto", "auto", "auto", "auto", "auto"]
    assert specs[0].run_id == "fw-001--firmhive--trial-001--seed-42"
    assert specs[1].ablation == {"knowledge_mode": "layered", "tree_aware_retrieval": True}
    assert specs[2].ablation == {"knowledge_mode": "none", "tree_aware_retrieval": False}
    assert specs[3].ablation == {"knowledge_mode": "flat", "tree_aware_retrieval": False}
    assert specs[4].ablation == {"knowledge_mode": "pkh", "tree_aware_retrieval": False}
    assert specs[-1].output_dir == tmp_path / "runs" / "runs" / "fw-001" / "layered_kb_only" / "trial-001" / "seed-42"


def test_build_run_specs_interleaves_trials_and_rotates_controlled_variants(tmp_path):
    subjects = [
        FirmwareSubject("fw-001", tmp_path / "fw-001"),
        FirmwareSubject("fw-002", tmp_path / "fw-002"),
    ]
    for subject in subjects:
        subject.firmware_dir.mkdir()

    specs = build_run_specs(
        subjects,
        output_dir=tmp_path / "runs",
        repetitions=(BenchmarkRepetition(1, 42), BenchmarkRepetition(2, 43)),
    )

    assert [(spec.trial, spec.firmware.firmware_id) for spec in specs[:12:6]] == [
        (1, "fw-001"),
        (1, "fw-002"),
    ]
    assert [spec.variant for spec in specs[:6]] == [
        "firmhive",
        "full",
        "no_shared_memory",
        "flat_memory",
        "pkh_memory",
        "layered_kb_only",
    ]
    assert [spec.variant for spec in specs[12:18]] == [
        "firmhive",
        "no_shared_memory",
        "flat_memory",
        "pkh_memory",
        "layered_kb_only",
        "full",
    ]


def test_render_command_fills_template(tmp_path):
    firmware = tmp_path / "fw"
    output = tmp_path / "out"
    firmware.mkdir()

    command = render_command(
        "python run.py --firmware {firmware_dir} --out {output_dir} --id {firmware_id}",
        firmware_id="fw-001",
        firmware_dir=firmware,
        output_dir=output,
    )

    assert command == ["python", "run.py", "--firmware", firmware.as_posix(), "--out", output.as_posix(), "--id", "fw-001"]


def test_collect_auto_metrics_reads_report_and_tokens(tmp_path):
    run_dir = tmp_path / "run"
    reports = run_dir / "reports"
    reports.mkdir(parents=True)
    (reports / "report.json").write_text(json.dumps({
        "summary": {"confirmed": 1, "probable": 2, "triage": 3},
        "findings": [
            {"id": "FIND-001", "route": ["www/cgi-bin/apply.cgi", "lib/net.lua", "bin/system"], "sinks": [{"line": 42}]},
            {"id": "FIND-002", "affected_files": ["www/login.cgi"], "sinks": [{"line": 9}]},
        ],
        "agent": {
            "verification_results": [{"finding_id": "FIND-001"}],
            "agent_tree": [{"agent_id": "root"}, {"agent_id": "child", "parent_agent_id": "root"}],
        },
    }), encoding="utf-8")
    token_path = run_dir / "artifacts" / "firmhive" / "token_usage.jsonl"
    token_path.parent.mkdir(parents=True)
    token_path.write_text(
        '{"run_id":"fw-001/auto/other","total_tokens":99}\n'
        '{"run_id":"fw-001/auto/full","provider":"p","model":"m","prompt_tokens":10,"completion_tokens":5,'
        '"cached_tokens":2,"total_tokens":15,"attempts":2,"retries":1,"latency_seconds":0.5,"source":"api"}\n',
        encoding="utf-8",
    )
    runtime_path = run_dir / "artifacts" / "firmhive" / "runtime_metrics.jsonl"
    runtime_path.write_text(
        '{"event":"tool_call","tool":"FirmKBQuery","status":"success","latency_seconds":0.1,"input_bytes":4,"output_bytes":8}\n'
        '{"event":"tool_call","tool":"Shell","status":"timeout","latency_seconds":0.2,"input_bytes":3,"output_bytes":0}\n'
        '{"event":"phase_summary","analysis_seconds":8.5,"verification_seconds":2.25}\n'
        '{"event":"process_summary","status":"success","cpu_seconds":1.25,"peak_rss_bytes":4096}\n',
        encoding="utf-8",
    )
    (runtime_path.parent / "knowledge_metrics.jsonl").write_text(
        '{"operation":"query","latency_ms":2.0}\n'
        '{"operation":"store","record_count":3,"latency_ms":1.0}\n',
        encoding="utf-8",
    )

    metrics = collect_auto_metrics("fw-001/auto/full", run_dir, elapsed_seconds=12.5, exit_code=0)

    assert metrics.findings == 2
    assert metrics.confirmed == 1
    assert metrics.probable == 2
    assert metrics.triage == 3
    assert metrics.total_tokens == 15
    assert metrics.cached_tokens == 2
    assert metrics.llm_calls == 1
    assert metrics.llm_latency_seconds == 0.5
    assert metrics.tool_invocations == 2
    assert metrics.analysis_seconds == 8.5
    assert metrics.verification_seconds == 2.25
    assert metrics.artifact_storage_bytes is not None and metrics.artifact_storage_bytes > 0
    assert metrics.kb_queries == 1
    assert metrics.kb_writes == 1
    assert metrics.kb_records_written == 3
    assert metrics.kb_query_latency_p50_ms == 2.0
    token_path.unlink()
    with pytest.raises(FileNotFoundError, match="required token usage file is missing"):
        collect_auto_metrics("fw-001/auto/full", run_dir, elapsed_seconds=12.5, exit_code=0)


def test_collect_auto_metrics_rejects_run_with_only_failed_llm_calls(tmp_path):
    run_dir = tmp_path / "run"
    reports = run_dir / "reports"
    reports.mkdir(parents=True)
    (reports / "report.json").write_text(json.dumps({"summary": {}, "findings": []}), encoding="utf-8")
    token_path = run_dir / "artifacts" / "firmhive" / "token_usage.jsonl"
    token_path.parent.mkdir(parents=True)
    token_path.write_text(
        '{"run_id":"fw-001/auto/full","status":"error","error_type":"APIStatusError",'
        '"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="no successful LLM calls"):
        collect_auto_metrics("fw-001/auto/full", run_dir, elapsed_seconds=12.5, exit_code=0)


def test_collect_auto_metrics_excludes_cache_hits_from_llm_call_count(tmp_path):
    run_dir = tmp_path / "run"
    reports = run_dir / "reports"
    reports.mkdir(parents=True)
    (reports / "report.json").write_text(json.dumps({"summary": {}, "findings": []}), encoding="utf-8")
    token_path = run_dir / "artifacts" / "firmhive" / "token_usage.jsonl"
    token_path.parent.mkdir(parents=True)
    token_path.write_text(
        '{"run_id":"fw-001/auto/full","provider":"p","model":"m","prompt_tokens":10,"completion_tokens":5,'
        '"total_tokens":15,"event":"llm_call","request_hash":"request-a"}\n'
        '{"run_id":"fw-001/auto/full","provider":"p","model":"m","prompt_tokens":0,"completion_tokens":0,'
        '"total_tokens":0,"event":"llm_cache_hit","status":"cache_hit","request_hash":"request-a",'
        '"source_total_tokens":15}\n',
        encoding="utf-8",
    )

    metrics = collect_auto_metrics("fw-001/auto/full", run_dir, elapsed_seconds=1, exit_code=0)

    assert metrics.llm_calls == 1
    assert metrics.llm_cache_hits == 1
    assert metrics.llm_saved_tokens == 15
    assert metrics.duplicate_llm_submissions == 1
    assert metrics.total_tokens == 15


def test_write_summary_rows_outputs_jsonl_and_csv(tmp_path):
    from auto_firm_agent.benchmark.models import BenchmarkMetrics

    metrics = [BenchmarkMetrics(
        run_id="fw-001/auto/full",
        firmware_id="fw-001",
        runner="auto/full",
        exit_code=0,
        elapsed_seconds=1.5,
        findings=1,
        confirmed=1,
        probable=0,
        triage=0,
        total_tokens=20,
        error="",
    )]

    write_summary_rows(tmp_path, metrics)

    assert json.loads((tmp_path / "summary.jsonl").read_text(encoding="utf-8"))["run_id"] == "fw-001/auto/full"
    assert "run_id,firmware_id,runner" in (tmp_path / "summary.csv").read_text(encoding="utf-8")


def test_collect_firmhive_metrics_enriches_tokens_and_parses_runtime_logs(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    run_dir = tmp_path / "run"
    nested = run_dir / "FirmwareMasterAgent_logs" / "subagents" / "Worker_logs"
    nested.mkdir(parents=True)
    (run_dir / "FirmwareMasterAgent_logs" / "message.jsonl").write_text(
        json.dumps({"role": "user", "type": "tool_result", "content": "Tool: shell\nParameters: {}\nResult:\n Exit Code: 0"}) + "\n",
        encoding="utf-8",
    )
    (nested / "message.jsonl").write_text(
        json.dumps({"role": "user", "type": "tool_result", "content": "Tool: shell\nParameters: {}\nResult:\n Exit Code: 2"}) + "\n",
        encoding="utf-8",
    )
    (run_dir / "token_usage.jsonl").write_text(
        json.dumps({"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}) + "\n",
        encoding="utf-8",
    )
    (run_dir / "run_manifest.json").write_text(
        json.dumps({"started_at": "2026-08-30T12:00:00+00:00"}) + "\n",
        encoding="utf-8",
    )
    (run_dir / "summary.txt").write_text(
        "Analysis Phase Duration: 8.50 seconds\nVerification Phase Duration: 2.25 seconds\n",
        encoding="utf-8",
    )
    spec = build_run_specs([FirmwareSubject("fw", firmware)], tmp_path)[0]
    spec = __import__("dataclasses").replace(spec, output_dir=run_dir)

    metrics = collect_firmhive_metrics(
        spec,
        elapsed_seconds=11.0,
        exit_code=0,
        prices={"test-model": ModelPrice(Decimal("1"), Decimal("2"))},
        default_model="test-model",
        default_provider="https://provider.example/v1",
    )

    assert metrics.monetary_cost_usd == pytest.approx(0.000014)
    assert metrics.analysis_seconds == 8.5
    assert metrics.verification_seconds == 2.25
    assert metrics.tool_invocations == 2
    assert metrics.agent_count == 2
    assert metrics.max_agent_depth == 1


def test_auto_command_includes_new_ablation_flags_and_token_run_id(tmp_path):
    firmware = tmp_path / "fw"
    firmware.mkdir()
    subject = FirmwareSubject("fw-001", firmware)
    specs = build_run_specs([subject], tmp_path / "runs")

    no_shared_command = _auto_command(specs[2], tmp_path / "config.yaml")
    flat_command = _auto_command(specs[3], tmp_path / "config.yaml")
    full_command = _auto_command(specs[1], tmp_path / "config.yaml")
    pkh_command = _auto_command(specs[4], tmp_path / "config.yaml")

    assert ["--knowledge-mode", "none"] == no_shared_command[-2:]
    assert ["--knowledge-mode", "flat"] == flat_command[-2:]
    assert "--tree-aware-retrieval" in full_command
    assert ["--knowledge-mode", "pkh"] == pkh_command[-2:]
    assert "--llm-seed" in full_command
    assert "42" in full_command
    assert "--token-run-id" in pkh_command
    assert specs[4].run_id in pkh_command


def test_run_benchmark_resumes_only_from_completion_marker(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "paper-v1",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [{
            "name": "full",
            "runner": "auto",
            "ablation": {"knowledge_mode": "layered", "tree_aware_retrieval": True},
        }],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    calls = []

    def fake_run(command, **kwargs):
        if command[0] == "git":
            stdout = "" if kwargs.get("text") else b""
            stderr = "" if kwargs.get("text") else b""
            return __import__("subprocess").CompletedProcess(command, 0, stdout, stderr)
        calls.append(command)
        output = tmp_path / "runs" / "runs" / "fw" / "full" / "trial-001" / "seed-42"
        (output / "reports").mkdir(parents=True)
        (output / "reports" / "report.json").write_text(json.dumps({
            "summary": {"confirmed": 1},
            "findings": [{"id": "F1", "status": "confirmed"}],
            "agent": {},
        }), encoding="utf-8")
        token_path = output / "artifacts" / "firmhive" / "token_usage.jsonl"
        token_path.parent.mkdir(parents=True)
        token_path.write_text(json.dumps({
            "run_id": "fw--full--trial-001--seed-42",
            "model": "unpriced-model",
            "prompt_tokens": 10,
            "completion_tokens": 2,
            "total_tokens": 12,
        }) + "\n", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0, "ok", "")

    monkeypatch.setattr("auto_firm_agent.benchmark.scheduler.subprocess.run", fake_run)

    first = run_benchmark(manifest, "unused", config, tmp_path / "runs")
    second = run_benchmark(manifest, "unused", config, tmp_path / "runs")

    assert first == {"scheduled": 1, "completed": 1, "failed": 0}
    assert second == first
    assert len(calls) == 1
    run_dir = tmp_path / "runs" / "runs" / "fw" / "full" / "trial-001" / "seed-42"
    assert (run_dir / "complete.json").is_file()
    assert len((run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()) == 1
    metrics = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["kb_queries"] == 0
    assert metrics["kb_writes"] == 0
    assert metrics["kb_records_written"] == 0
    assert metrics["kb_records"] == 0


def test_run_benchmark_executes_pending_runs_in_parallel_and_keeps_summary_order(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "parallel-scheduler-test",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [
            {"name": "full", "runner": "auto", "ablation": {"knowledge_mode": "layered"}},
            {"name": "flat", "runner": "auto", "ablation": {"knowledge_mode": "flat"}},
            {"name": "pkh", "runner": "auto", "ablation": {"knowledge_mode": "pkh"}},
        ],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    barrier = threading.Barrier(3, timeout=10)

    def fake_run(command, **kwargs):
        if command[0] == "git":
            stdout = "" if kwargs.get("text") else b""
            stderr = "" if kwargs.get("text") else b""
            return __import__("subprocess").CompletedProcess(command, 0, stdout, stderr)
        barrier.wait()
        output = Path(command[command.index("--output") + 1])
        reports = output / "reports"
        reports.mkdir(parents=True)
        (reports / "report.json").write_text(json.dumps({
            "summary": {},
            "findings": [],
            "agent": {},
        }), encoding="utf-8")
        token_path = output / "artifacts" / "firmhive" / "token_usage.jsonl"
        token_path.parent.mkdir(parents=True)
        token_path.write_text(json.dumps({
            "run_id": command[command.index("--token-run-id") + 1],
            "model": "unpriced-model",
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "total_tokens": 2,
        }) + "\n", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("auto_firm_agent.benchmark.scheduler.subprocess.run", fake_run)

    result = run_benchmark(
        manifest,
        "unused",
        config,
        tmp_path / "runs",
        benchmark_workers=3,
    )
    summary = [
        json.loads(line)
        for line in (tmp_path / "runs" / "summary.jsonl").read_text(encoding="utf-8").splitlines()
    ]

    assert result == {"scheduled": 3, "completed": 3, "failed": 0}
    assert [row["variant"] for row in summary] == ["full", "flat", "pkh"]


def test_run_benchmark_accepts_successful_firmhive_run_without_knowledge_base(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "firmhive-empty-test",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [{"name": "firmhive", "runner": "firmhive", "ablation": {}}],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")

    def fake_run(command, **kwargs):
        if command[0] == "git":
            stdout = "" if kwargs.get("text") else b""
            stderr = "" if kwargs.get("text") else b""
            return __import__("subprocess").CompletedProcess(command, 0, stdout, stderr)
        output = Path(command[command.index("--out") + 1])
        (output / "token_usage.jsonl").write_text(json.dumps({
            "model": "unpriced-model",
            "prompt_tokens": 10,
            "completion_tokens": 2,
            "total_tokens": 12,
        }) + "\n", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("auto_firm_agent.benchmark.scheduler.subprocess.run", fake_run)

    result = run_benchmark(
        manifest,
        "fake --firmware {firmware_dir} --out {output_dir}",
        config,
        tmp_path / "runs",
    )

    run_dir = tmp_path / "runs" / "runs" / "fw" / "firmhive" / "trial-001" / "seed-42"
    assert result == {"scheduled": 1, "completed": 1, "failed": 0}
    assert (run_dir / "complete.json").is_file()
    assert (run_dir / "findings.jsonl").read_text(encoding="utf-8") == ""
    metrics = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["findings"] == 0


def test_run_benchmark_records_timeout_and_continues_with_next_run(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "timeout-test",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [
            {
                "name": "full",
                "runner": "auto",
                "ablation": {"knowledge_mode": "layered", "tree_aware_retrieval": True},
            },
            {
                "name": "flat",
                "runner": "auto",
                "ablation": {"knowledge_mode": "flat", "tree_aware_retrieval": False},
            },
        ],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    run_commands = []

    def fake_run(command, **kwargs):
        if command[0] == "git":
            stdout = "" if kwargs.get("text") else b""
            stderr = "" if kwargs.get("text") else b""
            return __import__("subprocess").CompletedProcess(command, 0, stdout, stderr)
        run_commands.append(command)
        if len(run_commands) == 1:
            return __import__("subprocess").CompletedProcess(command, 124, "", "")
        output = Path(command[command.index("--output") + 1])
        (output / "reports").mkdir(parents=True)
        (output / "reports" / "report.json").write_text(json.dumps({
            "summary": {"confirmed": 0},
            "findings": [],
            "agent": {},
        }), encoding="utf-8")
        token_path = output / "artifacts" / "firmhive" / "token_usage.jsonl"
        token_path.parent.mkdir(parents=True)
        token_path.write_text(json.dumps({
            "run_id": "fw--flat--trial-001--seed-42",
            "model": "unpriced-model",
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "total_tokens": 2,
        }) + "\n", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("auto_firm_agent.benchmark.scheduler.subprocess.run", fake_run)

    result = run_benchmark(
        manifest,
        "unused",
        config,
        tmp_path / "runs",
        run_timeout_seconds=15,
    )

    assert result == {"scheduled": 2, "completed": 1, "failed": 1}
    assert all(command[:5] == ["timeout", "--signal=TERM", "--kill-after=60s", "15s", "auto-firm-agent"] for command in run_commands)
    failed_dir = tmp_path / "runs" / "runs" / "fw" / "full" / "trial-001" / "seed-42"
    complete_dir = tmp_path / "runs" / "runs" / "fw" / "flat" / "trial-001" / "seed-42"
    failed = json.loads((failed_dir / "failed.json").read_text(encoding="utf-8"))
    metrics = json.loads((failed_dir / "metrics.json").read_text(encoding="utf-8"))
    manifest_row = json.loads((failed_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert failed["exit_code"] == 124
    assert metrics["error"] == "run timed out after 15 seconds"
    assert manifest_row["command"][:4] == ["timeout", "--signal=TERM", "--kill-after=60s", "15s"]
    assert (complete_dir / "complete.json").is_file()


def test_run_benchmark_stops_after_llm_transport_failure(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "llm-failure-test",
        "subjects": [{"subject_id": "fw", "firmware_dir": firmware.as_posix()}],
        "variants": [
            {"name": "full", "runner": "auto", "ablation": {"knowledge_mode": "layered"}},
            {"name": "flat", "runner": "auto", "ablation": {"knowledge_mode": "flat"}},
        ],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    run_commands = []

    def fake_run(command, **kwargs):
        if command[0] == "git":
            stdout = "" if kwargs.get("text") else b""
            stderr = "" if kwargs.get("text") else b""
            return __import__("subprocess").CompletedProcess(command, 0, stdout, stderr)
        run_commands.append(command)
        output = Path(command[command.index("--output") + 1])
        token_path = output / "artifacts" / "firmhive" / "token_usage.jsonl"
        token_path.parent.mkdir(parents=True)
        token_path.write_text(json.dumps({
            "run_id": "fw--full--trial-001--seed-42",
            "model": "unpriced-model",
            "prompt_tokens": 1,
            "completion_tokens": 0,
            "total_tokens": 1,
            "event": "llm_call",
            "status": "error",
            "error_type": "APIStatusError",
            "error_detail": "Error code: 402 - Insufficient Balance",
        }) + "\n", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 1, "", "Error code: 402 - Insufficient Balance")

    monkeypatch.setattr("auto_firm_agent.benchmark.scheduler.subprocess.run", fake_run)

    result = run_benchmark(manifest, "unused", config, tmp_path / "runs")

    assert result == {"scheduled": 2, "completed": 0, "failed": 1}
    assert len(run_commands) == 1
