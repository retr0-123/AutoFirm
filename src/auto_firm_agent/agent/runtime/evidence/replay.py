from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.runtime.evidence.graph import build_evidence_graph
from auto_firm_agent.agent.runtime.hypotheses.consolidator import consolidate_hypotheses
from auto_firm_agent.agent.runtime.hypotheses.gap_queue import build_gap_queue
from auto_firm_agent.agent.runtime.hypotheses.solver import DeterministicGapSolver
from auto_firm_agent.reporting.gate import REPORT_STATUSES


@dataclass(frozen=True)
class ReplayRunResult:
    run_id: str
    summary: dict[str, Any]


def replay_run(run_dir: Path, output_dir: Path) -> ReplayRunResult:
    metrics_path = run_dir / "metrics.json"
    if not metrics_path.is_file():
        raise ValueError(f"completed run has no metrics.json: {run_dir}")
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    kb_path = _kb_path(run_dir)
    records = _read_jsonl(kb_path) if kb_path is not None else []
    graph = build_evidence_graph(records)
    consolidation = consolidate_hypotheses(graph)
    initial_queue = build_gap_queue(consolidation.hypotheses)
    hypotheses, gap_tasks = DeterministicGapSolver(graph).solve_queue(
        consolidation.hypotheses,
        initial_queue.tasks(),
    )
    report_rows = _report_findings(run_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    _write_jsonl(output_dir / "evidence_fragments.jsonl", [item.model_dump(mode="json") for item in graph.fragments])
    _write_jsonl(output_dir / "evidence_edges.jsonl", [item.model_dump(mode="json") for item in graph.edges])
    _write_jsonl(output_dir / "hypotheses.jsonl", [item.model_dump(mode="json") for item in hypotheses])
    _write_jsonl(output_dir / "gap_queue.jsonl", [item.model_dump(mode="json") for item in gap_tasks])
    raw_statuses: dict[str, int] = {}
    final_statuses: dict[str, int] = {}
    for row in report_rows:
        status = str(row.get("status") or "triage")
        raw_statuses[status] = raw_statuses.get(status, 0) + 1
        final_status = status
        if final_status in REPORT_STATUSES:
            final_statuses[final_status] = final_statuses.get(final_status, 0) + 1
    summary = {
        "run_id": metrics.get("run_id"),
        "source_run_dir": run_dir.as_posix(),
        "kb_path": kb_path.as_posix() if kb_path is not None else None,
        "kb_records": len(records),
        "fragments": graph.fragment_count,
        "edges": graph.edge_count,
        "source_candidates": consolidation.source_candidate_count,
        "hypotheses": len(hypotheses),
        "merged_candidates": consolidation.merged_candidate_count,
        "gap_tasks": len(gap_tasks),
        "resolved_gap_tasks": sum(task.status == "resolved" for task in gap_tasks),
        "raw_report_findings": len(report_rows),
        "raw_report_statuses": dict(sorted(raw_statuses.items())),
        "final_report_statuses": dict(sorted(final_statuses.items())),
        "final_report_triage": 0,
    }
    _write_json(output_dir / "summary.json", summary)
    return ReplayRunResult(run_id=str(metrics.get("run_id") or run_dir.name), summary=summary)


def replay_completed_runs(run_root: Path, output_root: Path) -> dict[str, Any]:
    results: list[ReplayRunResult] = []
    for marker in sorted(run_root.rglob("complete.json")):
        run_dir = marker.parent
        result = replay_run(run_dir, output_root / "runs" / _safe_run_id(result_run_id(run_dir)))
        results.append(result)
    aggregate = {
        "schema_version": "afa.evidence-replay.v1",
        "completed_runs": len(results),
        "fragments": sum(item.summary["fragments"] for item in results),
        "edges": sum(item.summary["edges"] for item in results),
        "source_candidates": sum(item.summary["source_candidates"] for item in results),
        "hypotheses": sum(item.summary["hypotheses"] for item in results),
        "merged_candidates": sum(item.summary["merged_candidates"] for item in results),
        "gap_tasks": sum(item.summary["gap_tasks"] for item in results),
        "resolved_gap_tasks": sum(item.summary["resolved_gap_tasks"] for item in results),
        "raw_report_findings": sum(item.summary["raw_report_findings"] for item in results),
        "final_report_triage": sum(item.summary["final_report_triage"] for item in results),
    }
    _write_json(output_root / "replay_summary.json", aggregate)
    _write_jsonl(
        output_root / "runs_summary.jsonl",
        [item.summary for item in results],
    )
    return aggregate


def result_run_id(run_dir: Path) -> str:
    metrics_path = run_dir / "metrics.json"
    if metrics_path.is_file():
        try:
            value = json.loads(metrics_path.read_text(encoding="utf-8")).get("run_id")
            if value:
                return str(value)
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return run_dir.name


def _kb_path(run_dir: Path) -> Path | None:
    candidates = (
        run_dir / "artifacts" / "firmhive" / "knowledge_base.jsonl",
        run_dir / "knowledge_base.jsonl",
    )
    return next((path for path in candidates if path.is_file()), None)


def _report_findings(run_dir: Path) -> list[dict[str, Any]]:
    path = run_dir / "reports" / "report.json"
    if not path.is_file():
        return []
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return []
    findings = report.get("findings") if isinstance(report, dict) else None
    return [row for row in findings if isinstance(row, dict)] if isinstance(findings, list) else []


def _safe_run_id(value: str) -> str:
    return "".join(character if character.isalnum() or character in {"-", "_", "."} else "_" for character in value)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
