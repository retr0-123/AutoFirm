from __future__ import annotations

import csv
import concurrent.futures
from collections import Counter
import json
import math
import re
import shlex
import subprocess
import time
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Iterable

from auto_firm_agent.benchmark.artifacts import (
    FAILED_MARKER_NAME,
    METRICS_NAME,
    canonical_run_dir,
    completed_run_metrics,
    extract_auto_findings,
    extract_firmhive_findings,
    finalize_run,
    initialize_run,
    load_stored_metrics,
    make_run_id,
    record_failed_run,
)
from auto_firm_agent.benchmark.manifest import load_experiment_manifest, load_manifest
from auto_firm_agent.benchmark.models import (
    BenchmarkMetrics,
    BenchmarkRepetition,
    BenchmarkRunSpec,
    BenchmarkVariant,
    ExperimentManifest,
    FirmwareSubject,
)
from auto_firm_agent.config import load_config
from auto_firm_agent.config.token_usage import resolve_token_usage_path
from auto_firm_agent.benchmark.pricing import ModelPrice, calculate_usage_cost, load_price_table


_AUTO_VARIANTS: list[tuple[str, dict[str, bool | str]]] = [
    ("full", {"knowledge_mode": "layered", "tree_aware_retrieval": True}),
    ("no_shared_memory", {"knowledge_mode": "none", "tree_aware_retrieval": False}),
    ("flat_memory", {"knowledge_mode": "flat", "tree_aware_retrieval": False}),
    ("pkh_memory", {"knowledge_mode": "pkh", "tree_aware_retrieval": False}),
    ("layered_kb_only", {"knowledge_mode": "layered", "tree_aware_retrieval": False}),
]


def build_run_specs(
    subjects: list[FirmwareSubject],
    output_dir: Path,
    *,
    repetitions: Iterable[BenchmarkRepetition] = (BenchmarkRepetition(1, 42),),
    experiment_id: str = "benchmark",
) -> list[BenchmarkRunSpec]:
    variants = [BenchmarkVariant("firmhive", "firmhive")]
    variants.extend(BenchmarkVariant(name, "auto", ablation) for name, ablation in _AUTO_VARIANTS)
    manifest = ExperimentManifest(experiment_id, tuple(subjects), tuple(variants), tuple(repetitions))
    return build_experiment_run_specs(manifest, output_dir)


def build_experiment_run_specs(manifest: ExperimentManifest, output_dir: Path) -> list[BenchmarkRunSpec]:
    specs: list[BenchmarkRunSpec] = []
    controlled_variants = [variant for variant in manifest.variants if variant.runner == "auto"]
    external_variants = [variant for variant in manifest.variants if variant.runner != "auto"]
    for repetition_index, repetition in enumerate(manifest.repetitions):
        if controlled_variants:
            offset = repetition_index % len(controlled_variants)
            ordered_variants = controlled_variants[offset:] + controlled_variants[:offset]
        else:
            ordered_variants = []
        ordered_variants = [*external_variants, *ordered_variants]
        for subject in manifest.subjects:
            for variant in ordered_variants:
                run_id = make_run_id(subject.firmware_id, variant.name, repetition.trial, repetition.seed)
                specs.append(BenchmarkRunSpec(
                    run_id=run_id,
                    firmware=subject,
                    runner=variant.runner,
                    output_dir=canonical_run_dir(
                        output_dir, subject.firmware_id, variant.name, repetition.trial, repetition.seed
                    ),
                    ablation=variant.ablation,
                    variant=variant.name,
                    trial=repetition.trial,
                    seed=repetition.seed,
                    experiment_id=manifest.experiment_id,
                    price_table=manifest.price_table,
                ))
    return specs


def render_command(
    template: str,
    firmware_id: str,
    firmware_dir: Path,
    output_dir: Path,
    *,
    variant: str = "firmhive",
    trial: int = 1,
    seed: int = 42,
) -> list[str]:
    rendered = template.format(
        firmware_id=firmware_id,
        firmware_dir=firmware_dir.as_posix(),
        output_dir=output_dir.as_posix(),
        variant=variant,
        trial=trial,
        seed=seed,
    )
    return shlex.split(rendered)


def collect_auto_metrics(
    run_id: str,
    run_dir: Path,
    elapsed_seconds: float,
    exit_code: int,
    error: str = "",
    token_usage_path: Path | None = None,
    *,
    firmware_id: str | None = None,
    firmware_sha256: str | None = None,
    variant: str = "",
    trial: int = 1,
    seed: int = 42,
    prices: dict[str, ModelPrice] | None = None,
) -> BenchmarkMetrics:
    report_path = run_dir / "reports" / "report.json"
    report = _read_json(report_path) if report_path.exists() else {}
    summary = report.get("summary", {}) if isinstance(report, dict) else {}
    agent = report.get("agent", {}) if isinstance(report, dict) else {}
    findings = report.get("findings", []) if isinstance(report, dict) else []
    if not isinstance(findings, list):
        findings = []
    token_metrics = _collect_token_metrics(
        token_usage_path or run_dir / "artifacts" / "firmhive" / "token_usage.jsonl",
        run_id=run_id,
        required=exit_code == 0,
        filter_run_id=True,
        prices=prices,
    )
    runtime_metrics = _collect_runtime_metrics(_runtime_metrics_path(run_dir))
    knowledge_metrics = _collect_knowledge_metrics(run_dir, zero_counts=exit_code == 0)
    kb_records = _kb_record_count(run_dir)
    if exit_code == 0 and kb_records is None:
        kb_records = 0
    agent_tree = agent.get("agent_tree", []) if isinstance(agent, dict) else []
    if not isinstance(agent_tree, list):
        agent_tree = []
    return BenchmarkMetrics(
        run_id=run_id,
        firmware_id=firmware_id or _legacy_firmware_id(run_id),
        runner="auto",
        exit_code=exit_code,
        elapsed_seconds=elapsed_seconds,
        findings=len(findings),
        confirmed=int(summary.get("confirmed", 0) or 0),
        probable=int(summary.get("probable", 0) or 0),
        potential=int(summary.get("potential", 0) or 0),
        triage=int(summary.get("triage", 0) or 0),
        total_tokens=token_metrics["total_tokens"],
        error=error,
        firmware_sha256=firmware_sha256,
        variant=variant,
        trial=trial,
        seed=seed,
        prompt_tokens=token_metrics["prompt_tokens"],
        completion_tokens=token_metrics["completion_tokens"],
        cached_tokens=token_metrics["cached_tokens"],
        llm_calls=token_metrics["llm_calls"],
        llm_cache_hits=token_metrics["llm_cache_hits"],
        llm_transport_errors=token_metrics["llm_transport_errors"],
        llm_circuit_open_events=token_metrics["llm_circuit_open_events"],
        llm_saved_tokens=token_metrics["llm_saved_tokens"],
        duplicate_llm_submissions=token_metrics["duplicate_llm_submissions"],
        llm_latency_seconds=token_metrics["llm_latency_seconds"],
        tool_invocations=runtime_metrics["tool_invocations"],
        tool_cache_hits=runtime_metrics["tool_cache_hits"],
        tool_latency_seconds=runtime_metrics["tool_latency_seconds"],
        agent_count=len(agent_tree) if agent_tree else None,
        max_agent_depth=_max_agent_depth(agent_tree),
        analysis_seconds=runtime_metrics["analysis_seconds"],
        verification_seconds=runtime_metrics["verification_seconds"],
        kb_writes=knowledge_metrics["kb_writes"],
        kb_records_written=knowledge_metrics["kb_records_written"],
        kb_queries=knowledge_metrics["kb_queries"],
        kb_records=kb_records,
        kb_storage_bytes=_kb_storage_bytes(run_dir),
        artifact_storage_bytes=_artifact_storage_bytes(run_dir),
        kb_query_latency_p50_ms=knowledge_metrics["kb_query_latency_p50_ms"],
        kb_query_latency_p95_ms=knowledge_metrics["kb_query_latency_p95_ms"],
        monetary_cost_usd=token_metrics["monetary_cost_usd"],
    )


def collect_firmhive_metrics(
    spec: BenchmarkRunSpec,
    elapsed_seconds: float,
    exit_code: int,
    error: str = "",
    prices: dict[str, ModelPrice] | None = None,
    default_model: str | None = None,
    default_provider: str | None = None,
) -> BenchmarkMetrics:
    findings: list[dict[str, Any]] = []
    if (spec.output_dir / "knowledge_base.jsonl").exists():
        findings, _ = extract_firmhive_findings(spec.output_dir)
    token_metrics = _collect_token_metrics(
        spec.output_dir / "token_usage.jsonl",
        run_id=spec.run_id,
        required=exit_code == 0,
        filter_run_id=False,
        prices=prices,
        default_model=default_model,
        default_provider=default_provider,
        default_timestamp=_run_started_at(spec.output_dir),
    )
    runtime_metrics = _collect_firmhive_runtime_metrics(spec.output_dir)
    knowledge_metrics = _collect_knowledge_metrics(spec.output_dir)
    agent_count, max_agent_depth = _firmhive_agent_tree_metrics(spec.output_dir)
    return BenchmarkMetrics(
        run_id=spec.run_id,
        firmware_id=spec.firmware.firmware_id,
        runner="firmhive",
        exit_code=exit_code,
        elapsed_seconds=elapsed_seconds,
        findings=len(findings),
        confirmed=sum(1 for item in findings if str(item.get("status", "")).lower() == "confirmed"),
        probable=sum(1 for item in findings if str(item.get("status", "")).lower() == "probable"),
        potential=sum(1 for item in findings if str(item.get("status", "")).lower() == "potential"),
        triage=sum(1 for item in findings if str(item.get("status", "")).lower() in {"", "triage"}),
        total_tokens=token_metrics["total_tokens"],
        error=error,
        firmware_sha256=_optional_text(spec.firmware.metadata.get("sha256")),
        variant=spec.variant,
        trial=spec.trial,
        seed=spec.seed,
        prompt_tokens=token_metrics["prompt_tokens"],
        completion_tokens=token_metrics["completion_tokens"],
        cached_tokens=token_metrics["cached_tokens"],
        llm_calls=token_metrics["llm_calls"],
        llm_cache_hits=token_metrics["llm_cache_hits"],
        llm_transport_errors=token_metrics["llm_transport_errors"],
        llm_circuit_open_events=token_metrics["llm_circuit_open_events"],
        llm_saved_tokens=token_metrics["llm_saved_tokens"],
        duplicate_llm_submissions=token_metrics["duplicate_llm_submissions"],
        llm_latency_seconds=token_metrics["llm_latency_seconds"],
        tool_invocations=runtime_metrics["tool_invocations"],
        tool_cache_hits=runtime_metrics["tool_cache_hits"],
        tool_latency_seconds=runtime_metrics["tool_latency_seconds"],
        agent_count=agent_count,
        max_agent_depth=max_agent_depth,
        analysis_seconds=runtime_metrics["analysis_seconds"],
        verification_seconds=runtime_metrics["verification_seconds"],
        kb_writes=knowledge_metrics["kb_writes"],
        kb_records_written=knowledge_metrics["kb_records_written"],
        kb_queries=knowledge_metrics["kb_queries"],
        kb_records=_kb_record_count(spec.output_dir),
        kb_storage_bytes=_kb_storage_bytes(spec.output_dir),
        artifact_storage_bytes=_artifact_storage_bytes(spec.output_dir),
        kb_query_latency_p50_ms=knowledge_metrics["kb_query_latency_p50_ms"],
        kb_query_latency_p95_ms=knowledge_metrics["kb_query_latency_p95_ms"],
        monetary_cost_usd=token_metrics["monetary_cost_usd"],
    )


def write_summary_rows(output_dir: Path, metrics: list[BenchmarkMetrics]) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = [asdict(item) for item in metrics]
    json_tmp = output_dir / "summary.jsonl.tmp"
    with json_tmp.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    json_tmp.replace(output_dir / "summary.jsonl")
    csv_tmp = output_dir / "summary.csv.tmp"
    with csv_tmp.open("w", encoding="utf-8", newline="") as handle:
        fields = list(rows[0].keys()) if rows else list(BenchmarkMetrics.__dataclass_fields__.keys())
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    csv_tmp.replace(output_dir / "summary.csv")


def run_benchmark(
    manifest_path: Path,
    firmhive_command: str,
    config_path: Path,
    output_dir: Path,
    limit: int | None = None,
    resume: bool = True,
    dataset_root: Path | None = None,
    run_timeout_seconds: int | None = None,
    benchmark_workers: int = 1,
) -> dict[str, int]:
    if run_timeout_seconds is not None and run_timeout_seconds < 1:
        raise ValueError("run_timeout_seconds must be positive")
    if benchmark_workers < 1:
        raise ValueError("benchmark_workers must be positive")
    if manifest_path.suffix.lower() == ".json":
        manifest = load_experiment_manifest(manifest_path, dataset_root=dataset_root)
        if limit is not None:
            manifest = replace(manifest, subjects=manifest.subjects[:limit])
        specs = build_experiment_run_specs(manifest, output_dir)
    else:
        subjects = load_manifest(manifest_path)
        if limit is not None:
            subjects = subjects[:limit]
        specs = build_run_specs(subjects, output_dir)
    config = load_config(config_path)
    metrics_by_index: dict[int, BenchmarkMetrics] = {}
    pending_specs: list[tuple[int, BenchmarkRunSpec]] = []
    repo_root = Path(__file__).resolve().parents[3]
    for spec in specs:
        index = len(metrics_by_index) + len(pending_specs)
        completed = completed_run_metrics(spec.output_dir, spec.run_id) if spec.output_dir.exists() else None
        if completed is not None:
            if not resume:
                metrics_by_index[index] = _collision_metrics(spec, "completed run already exists")
            else:
                metrics_by_index[index] = completed
            continue
        if spec.output_dir.exists():
            if resume and (spec.output_dir / FAILED_MARKER_NAME).is_file() and (spec.output_dir / METRICS_NAME).is_file():
                metrics_by_index[index] = load_stored_metrics(spec.output_dir)
            else:
                metrics_by_index[index] = _collision_metrics(spec, "run directory exists without a valid completion marker")
            continue

        pending_specs.append((index, spec))

    def ordered_metrics() -> list[BenchmarkMetrics]:
        return [
            metrics_by_index[index]
            for index in range(len(specs))
            if index in metrics_by_index
        ]

    if pending_specs:
        if benchmark_workers == 1:
            for index, spec in pending_specs:
                metrics_by_index[index] = _run_benchmark_spec(
                    spec,
                    firmhive_command,
                    config_path,
                    repo_root,
                    config,
                    run_timeout_seconds,
                )
                write_summary_rows(output_dir, ordered_metrics())
                if _should_stop_for_llm_failure(
                    metrics_by_index[index].error,
                    metrics_by_index[index],
                ):
                    break
        else:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(benchmark_workers, len(pending_specs)),
            ) as executor:
                futures = {
                    executor.submit(
                        _run_benchmark_spec,
                        spec,
                        firmhive_command,
                        config_path,
                        repo_root,
                        config,
                        run_timeout_seconds,
                    ): index
                    for index, spec in pending_specs
                }
                for future in concurrent.futures.as_completed(futures):
                    index = futures[future]
                    metrics_by_index[index] = future.result()
                    write_summary_rows(output_dir, ordered_metrics())
                    if _should_stop_for_llm_failure(
                        metrics_by_index[index].error,
                        metrics_by_index[index],
                    ):
                        for pending_future in futures:
                            pending_future.cancel()
                        break

    metrics = ordered_metrics()
    write_summary_rows(output_dir, metrics)
    return {
        "scheduled": len(specs),
        "completed": sum(1 for item in metrics if item.exit_code == 0),
        "failed": sum(1 for item in metrics if item.exit_code != 0),
    }


def _run_benchmark_spec(
    spec: BenchmarkRunSpec,
    firmhive_command: str,
    config_path: Path,
    repo_root: Path,
    config: Any,
    run_timeout_seconds: int | None,
) -> BenchmarkMetrics:
    prices = load_price_table(spec.price_table)
    command = _command_for_spec(spec, firmhive_command, config_path)
    if run_timeout_seconds is not None:
        command = _timeout_command(command, run_timeout_seconds)
    initialize_run(spec, command, config_path, repo_root)
    started = time.perf_counter()
    exit_code = 0
    error = ""
    try:
        stdout_path = spec.output_dir / "stdout.log"
        stderr_path = spec.output_dir / "stderr.log"
        with stdout_path.open("x", encoding="utf-8") as stdout_handle, stderr_path.open(
            "x", encoding="utf-8"
        ) as stderr_handle:
            completed_process = subprocess.run(
                command,
                check=False,
                stdout=stdout_handle,
                stderr=stderr_handle,
                text=True,
            )
        exit_code = completed_process.returncode
        if exit_code != 0:
            error = (_tail_text(stderr_path) or _tail_text(stdout_path)).strip()[-1000:]
            if exit_code == 124 and not error:
                error = f"run timed out after {run_timeout_seconds} seconds"
    except Exception as exc:
        exit_code = 1
        error = f"{type(exc).__name__}: {str(exc)[:1000]}"
    elapsed = time.perf_counter() - started

    try:
        if spec.runner == "firmhive":
            item = collect_firmhive_metrics(
                spec,
                elapsed,
                exit_code,
                error,
                prices,
                default_model=config.llm.model,
                default_provider=config.llm.base_url,
            )
            knowledge_base = spec.output_dir / "knowledge_base.jsonl"
            findings, source = (
                extract_firmhive_findings(spec.output_dir)
                if exit_code == 0 and knowledge_base.is_file()
                else ([], "")
            )
        else:
            item = collect_auto_metrics(
                spec.run_id,
                spec.output_dir,
                elapsed,
                exit_code,
                error,
                token_usage_path=resolve_token_usage_path(config, spec.output_dir),
                firmware_id=spec.firmware.firmware_id,
                firmware_sha256=_optional_text(spec.firmware.metadata.get("sha256")),
                variant=spec.variant,
                trial=spec.trial,
                seed=spec.seed,
                prices=prices,
            )
            findings, source = extract_auto_findings(spec.output_dir) if exit_code == 0 else ([], "")
    except Exception as exc:
        item = _collision_metrics(spec, f"artifact collection failed: {type(exc).__name__}: {exc}")
    else:
        if item.exit_code == 0:
            finalize_run(spec, item, findings, source)
        else:
            record_failed_run(spec, item)
    return item




def _should_stop_for_llm_failure(error: str, item: BenchmarkMetrics) -> bool:
    fatal_markers = ("insufficient balance", "llm circuit is permanently open", "llm budget exceeded")
    return (
        any(marker in error.lower() for marker in fatal_markers)
        or int(item.llm_transport_errors or 0) > 0
    )


def _command_for_spec(spec: BenchmarkRunSpec, firmhive_command: str, config_path: Path) -> list[str]:
    if spec.runner == "firmhive":
        return render_command(
            firmhive_command,
            spec.firmware.firmware_id,
            spec.firmware.firmware_dir,
            spec.output_dir,
            variant=spec.variant,
            trial=spec.trial,
            seed=spec.seed,
        )
    return _auto_command(spec, config_path)


def _timeout_command(command: list[str], timeout_seconds: int) -> list[str]:
    return [
        "timeout",
        "--signal=TERM",
        "--kill-after=60s",
        f"{timeout_seconds}s",
        *command,
    ]


def _auto_command(spec: BenchmarkRunSpec, config_path: Path) -> list[str]:
    command = [
        "auto-firm-agent",
        spec.firmware.firmware_dir.as_posix(),
        "--config", config_path.as_posix(),
        "--output", spec.output_dir.as_posix(),
        "--silent",
        "--token-run-id", spec.run_id,
        "--llm-seed", str(spec.seed),
    ]
    if spec.ablation.get("disable_lua_tools"):
        command.append("--disable-lua-tools")
    if spec.ablation.get("disable_ida_tools"):
        command.append("--disable-ida-tools")
    if spec.ablation.get("disable_verification"):
        command.append("--disable-verification")
    knowledge_mode = spec.ablation.get("knowledge_mode")
    if isinstance(knowledge_mode, str):
        command.extend(["--knowledge-mode", knowledge_mode])
    if spec.ablation.get("tree_aware_retrieval"):
        command.append("--tree-aware-retrieval")
    return command


def _collision_metrics(spec: BenchmarkRunSpec, error: str) -> BenchmarkMetrics:
    return BenchmarkMetrics(
        run_id=spec.run_id,
        firmware_id=spec.firmware.firmware_id,
        runner=spec.runner,
        exit_code=2,
        elapsed_seconds=0.0,
        findings=0,
        confirmed=0,
        probable=0,
        potential=0,
        triage=0,
        total_tokens=None,
        error=error,
        firmware_sha256=_optional_text(spec.firmware.metadata.get("sha256")),
        variant=spec.variant,
        trial=spec.trial,
        seed=spec.seed,
    )


def _collect_token_metrics(
    path: Path,
    run_id: str,
    required: bool,
    filter_run_id: bool,
    prices: dict[str, ModelPrice] | None = None,
    default_model: str | None = None,
    default_provider: str | None = None,
    default_timestamp: str | None = None,
) -> dict[str, Any]:
    empty = {
        "prompt_tokens": None,
        "completion_tokens": None,
        "cached_tokens": None,
        "total_tokens": None,
        "llm_calls": None,
        "llm_cache_hits": 0,
        "llm_transport_errors": 0,
        "llm_circuit_open_events": 0,
        "llm_saved_tokens": 0,
        "duplicate_llm_submissions": 0,
        "llm_latency_seconds": None,
        "monetary_cost_usd": None,
    }
    if not path.is_file():
        if required:
            raise FileNotFoundError(f"required token usage file is missing: {path}")
        return empty
    rows = [row for row in _read_jsonl(path) if not filter_run_id or row.get("run_id") == run_id]
    if required and not rows:
        raise ValueError(f"token usage file has no records for run_id {run_id!r}: {path}")
    successful_rows = [
        row
        for row in rows
        if (
            row.get("event") == "llm_cache_hit"
            or (
                row.get("status", "success") != "error"
                and isinstance(row.get("total_tokens"), int)
                and not isinstance(row.get("total_tokens"), bool)
                and row["total_tokens"] > 0
            )
        )
    ]
    if required and not successful_rows:
        raise ValueError(f"token usage file has no successful LLM calls: {path}")
    if not rows:
        return empty
    rows = [
        {
            **row,
            "model": row.get("model") or default_model,
            "provider": row.get("provider") or default_provider,
            "timestamp": row.get("timestamp") or default_timestamp,
        }
        for row in rows
    ]
    request_counts = Counter(str(row["request_hash"]) for row in rows if row.get("request_hash"))
    return {
        "prompt_tokens": _sum_optional(rows, "prompt_tokens"),
        "completion_tokens": _sum_optional(rows, "completion_tokens"),
        "cached_tokens": _sum_optional(rows, "cached_tokens"),
        "total_tokens": _sum_optional(rows, "total_tokens"),
        "llm_calls": sum(row.get("event", "llm_call") == "llm_call" for row in rows),
        "llm_cache_hits": sum(row.get("event") == "llm_cache_hit" for row in rows),
        "llm_transport_errors": sum(
            row.get("status") == "error"
            and (
                row.get("event") == "llm_circuit_open"
                or str(row.get("error_type", "")).startswith(("API", "LLMTransport", "LLMCircuit", "LLMBudget"))
            )
            for row in rows
        ),
        "llm_circuit_open_events": sum(row.get("event") == "llm_circuit_open" for row in rows),
        "llm_saved_tokens": sum(
            row["source_total_tokens"]
            for row in rows
            if row.get("event") == "llm_cache_hit"
            and isinstance(row.get("source_total_tokens"), int)
            and not isinstance(row.get("source_total_tokens"), bool)
        ),
        "duplicate_llm_submissions": sum(max(0, count - 1) for count in request_counts.values()),
        "llm_latency_seconds": _sum_optional_float(rows, "latency_seconds"),
        "monetary_cost_usd": calculate_usage_cost(rows, prices or {}),
    }


def _collect_runtime_metrics(path: Path) -> dict[str, Any]:
    empty = {
        "tool_invocations": None,
        "tool_cache_hits": 0,
        "tool_latency_seconds": None,
        "analysis_seconds": None,
        "verification_seconds": None,
    }
    if not path.is_file():
        return empty
    rows = _read_jsonl(path)
    if not rows:
        return empty
    tool_rows = [row for row in rows if row.get("event") == "tool_call"]
    phase_rows = [row for row in rows if row.get("event") == "phase_summary"]
    return {
        "tool_invocations": len(tool_rows),
        "tool_cache_hits": sum(row.get("event") == "tool_cache_hit" for row in rows),
        "tool_latency_seconds": _sum_optional_float(tool_rows, "latency_seconds"),
        "analysis_seconds": _last_numeric(phase_rows, "analysis_seconds"),
        "verification_seconds": _last_numeric(phase_rows, "verification_seconds"),
    }


def _collect_firmhive_runtime_metrics(run_dir: Path) -> dict[str, Any]:
    metrics = _collect_runtime_metrics(_runtime_metrics_path(run_dir))
    tool_invocations = 0
    for path in run_dir.rglob("message.jsonl"):
        for row in _read_jsonl(path):
            if row.get("role") != "user" or row.get("type") != "tool_result":
                continue
            tool_invocations += 1
    metrics["tool_invocations"] = tool_invocations
    summary_path = run_dir / "summary.txt"
    if summary_path.is_file():
        summary = summary_path.read_text(encoding="utf-8", errors="replace")
        metrics["analysis_seconds"] = _summary_duration(summary, "Analysis Phase Duration")
        metrics["verification_seconds"] = _summary_duration(summary, "Verification Phase Duration")
    return metrics


def _summary_duration(summary: str, label: str) -> float | None:
    match = re.search(rf"^{re.escape(label)}:\s*([0-9]+(?:\.[0-9]+)?)\s+seconds$", summary, re.MULTILINE)
    return float(match.group(1)) if match else None


def _firmhive_agent_tree_metrics(run_dir: Path) -> tuple[int, int | None]:
    message_paths = list(run_dir.rglob("message.jsonl"))
    if not message_paths:
        return 0, None
    depths = [path.relative_to(run_dir).parts.count("subagents") for path in message_paths]
    return len(message_paths), max(depths)


def _run_started_at(run_dir: Path) -> str | None:
    path = run_dir / "run_manifest.json"
    if not path.is_file():
        return None
    return _optional_text(_read_json(path).get("started_at"))


def _collect_knowledge_metrics(
    run_dir: Path,
    *,
    zero_counts: bool = False,
) -> dict[str, int | float | None]:
    candidates = [
        run_dir / "artifacts" / "firmhive" / "knowledge_metrics.jsonl",
        run_dir / "knowledge_metrics.jsonl",
    ]
    path = next((candidate for candidate in candidates if candidate.is_file()), None)
    if path is None:
        count = 0 if zero_counts else None
        return {
            "kb_writes": count,
            "kb_records_written": count,
            "kb_queries": count,
            "kb_query_latency_p50_ms": None,
            "kb_query_latency_p95_ms": None,
        }
    rows = _read_jsonl(path)
    store_rows = [row for row in rows if str(row.get("operation") or "").lower() == "store"]
    query_rows = [row for row in rows if str(row.get("operation") or "").lower() == "query"]
    latencies = [
        float(row["latency_ms"])
        for row in query_rows
        if isinstance(row.get("latency_ms"), (int, float)) and not isinstance(row.get("latency_ms"), bool)
    ]
    return {
        "kb_writes": len(store_rows),
        "kb_records_written": sum(
            int(row["record_count"])
            for row in store_rows
            if isinstance(row.get("record_count"), int) and not isinstance(row.get("record_count"), bool)
        ),
        "kb_queries": len(query_rows),
        "kb_query_latency_p50_ms": _percentile(latencies, 0.50),
        "kb_query_latency_p95_ms": _percentile(latencies, 0.95),
    }


def _max_agent_depth(records: list[object]) -> int | None:
    parents: dict[str, str | None] = {}
    for row in records:
        if isinstance(row, dict) and row.get("agent_id"):
            parents[str(row["agent_id"])] = str(row["parent_agent_id"]) if row.get("parent_agent_id") else None
    if not parents:
        return None
    maximum = 0
    for agent_id in parents:
        depth = 0
        current = agent_id
        visited: set[str] = set()
        while parents.get(current) and current not in visited:
            visited.add(current)
            current = str(parents[current])
            depth += 1
        maximum = max(maximum, depth)
    return maximum


def _kb_record_count(run_dir: Path) -> int | None:
    paths = [run_dir / "artifacts" / "firmhive" / "knowledge_base.jsonl", run_dir / "knowledge_base.jsonl"]
    for path in paths:
        if path.is_file():
            return len(_read_jsonl(path))
    return None


def _kb_storage_bytes(run_dir: Path) -> int | None:
    candidates = [
        run_dir / "artifacts" / "firmhive" / "knowledge_base.jsonl",
        run_dir / "artifacts" / "firm_kb.json",
        run_dir / "knowledge_base.jsonl",
    ]
    sizes = [path.stat().st_size for path in candidates if path.is_file()]
    return sum(sizes) if sizes else None


def _artifact_storage_bytes(run_dir: Path) -> int | None:
    if not run_dir.is_dir():
        return None
    sizes = [path.stat().st_size for path in run_dir.rglob("*") if path.is_file()]
    return sum(sizes) if sizes else None


def _runtime_metrics_path(run_dir: Path) -> Path:
    artifact_path = run_dir / "artifacts" / "firmhive" / "runtime_metrics.jsonl"
    return artifact_path if artifact_path.is_file() else run_dir / "runtime_metrics.jsonl"


def _sum_optional(rows: list[dict[str, Any]], key: str) -> int | None:
    values = [row[key] for row in rows if isinstance(row.get(key), int) and not isinstance(row.get(key), bool)]
    return sum(values) if values else None


def _sum_optional_float(rows: list[dict[str, Any]], key: str) -> float | None:
    values = [float(row[key]) for row in rows if isinstance(row.get(key), (int, float)) and not isinstance(row.get(key), bool)]
    return sum(values) if values else None


def _last_numeric(rows: list[dict[str, Any]], key: str) -> float | None:
    for row in reversed(rows):
        value = row.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return None


def _percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object: {path}")
    return data


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSONL row {line_number}: {path}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"JSONL row {line_number} must be an object: {path}")
        rows.append(row)
    return rows


def _legacy_firmware_id(run_id: str) -> str:
    return run_id.split("/", 1)[0] if "/" in run_id else run_id.split("--", 1)[0]


def _optional_text(value: object) -> str | None:
    text = str(value or "").strip()
    return text or None


def _tail_text(path: Path, max_bytes: int = 4096) -> str:
    if not path.is_file():
        return ""
    with path.open("rb") as handle:
        handle.seek(0, 2)
        handle.seek(max(0, handle.tell() - max_bytes))
        return handle.read().decode("utf-8", errors="replace")
