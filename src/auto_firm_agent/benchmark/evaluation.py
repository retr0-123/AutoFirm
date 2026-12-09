from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import statistics
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from auto_firm_agent.benchmark.artifacts import (
    COMPLETE_MARKER_NAME,
    FAILED_MARKER_NAME,
    METRICS_NAME,
    canonical_run_dir,
    completed_run_metrics,
    load_finding_ledger,
    load_stored_metrics,
    sha256_path,
)
from auto_firm_agent.benchmark.manifest import load_experiment_manifest
from auto_firm_agent.benchmark.models import (
    BENCHMARK_SCHEMA_VERSION,
    BenchmarkMetrics,
    BenchmarkRunSpec,
    ManualAuditDecision,
    FindingLedgerRecord,
)
from auto_firm_agent.benchmark.scheduler import build_experiment_run_specs


_AUDIT_DECISIONS = {"valid", "invalid", "uncertain"}
_RETAINED_AGENT_STATUSES = {"confirmed", "probable", "potential"}
_CHECKLIST_FIELDS = {
    "artifact_exists",
    "location_matches",
    "attacker_controlled",
    "handoff_supported",
    "guard_accounted_for",
    "sink_reachable",
    "effect_supported",
    "exploitability_supported",
}
_RQ1_CONTRASTS = (("layered_kb_only", "full"), ("pkh_memory", "full"))
_RQ2_CONTRASTS = (
    ("no_shared_memory", "flat_memory"),
    ("flat_memory", "pkh_memory"),
    ("pkh_memory", "layered_kb_only"),
    ("layered_kb_only", "full"),
)
_METRIC_FIELDS = (
    "elapsed_seconds",
    "prompt_tokens",
    "completion_tokens",
    "cached_tokens",
    "total_tokens",
    "llm_calls",
    "llm_latency_seconds",
    "tool_invocations",
    "tool_latency_seconds",
    "agent_count",
    "max_agent_depth",
    "analysis_seconds",
    "verification_seconds",
    "kb_writes",
    "kb_records_written",
    "kb_queries",
    "kb_records",
    "kb_storage_bytes",
    "artifact_storage_bytes",
    "kb_query_latency_p50_ms",
    "kb_query_latency_p95_ms",
    "monetary_cost_usd",
    "potential",
)


@dataclass(frozen=True)
class AuditResolution:
    candidate_id: str
    decision: str | None
    canonical_vulnerability_id: str | None
    checklist: dict[str, bool | None]
    validated_artifacts: tuple[str, ...]
    resolved: bool


@dataclass(frozen=True)
class PlannedRun:
    spec: BenchmarkRunSpec
    state: str
    metrics: BenchmarkMetrics | None
    findings: tuple[FindingLedgerRecord, ...]


def load_manual_audits(path: Path) -> list[ManualAuditDecision]:
    decisions: list[ManualAuditDecision] = []
    seen_candidate_ids: set[str] = set()
    for line_number, row in _read_jsonl(path):
        if row.get("schema_version") != BENCHMARK_SCHEMA_VERSION:
            raise ValueError(f"audit row {line_number} has unsupported schema_version")
        candidate_ids = _audit_candidate_ids(row, line_number)
        auditor_id = _required_text(row, "auditor_id", f"audit row {line_number}")
        decision = _required_text(row, "decision", f"audit row {line_number}").lower()
        if decision not in _AUDIT_DECISIONS:
            raise ValueError(
                f"audit row {line_number} decision must be one of {sorted(_AUDIT_DECISIONS)}"
            )
        checklist = row.get("checklist") or {}
        if not isinstance(checklist, dict) or set(checklist) != _CHECKLIST_FIELDS or any(
            value not in (True, False, None) for value in checklist.values()
        ):
            raise ValueError(f"audit row {line_number} must contain the complete validation checklist")
        raw_artifacts = row.get("validated_artifacts", [])
        if not isinstance(raw_artifacts, list) or any(
            not isinstance(item, str) or not item.strip() for item in raw_artifacts
        ):
            raise ValueError(f"audit row {line_number} validated_artifacts must be a list of paths")
        validated_artifacts = tuple(sorted({item.strip() for item in raw_artifacts}))
        if decision == "valid" and not validated_artifacts:
            raise ValueError(f"audit row {line_number} valid decision requires validated_artifacts")
        for candidate_id in candidate_ids:
            if candidate_id in seen_candidate_ids:
                raise ValueError(f"duplicate manual audit decision for candidate: {candidate_id!r}")
            seen_candidate_ids.add(candidate_id)
            decisions.append(ManualAuditDecision(
                candidate_id=candidate_id,
                auditor_id=auditor_id,
                decision=decision,
                reason=_required_text(row, "reason", f"audit row {line_number}"),
                canonical_vulnerability_id=_optional_text(row.get("canonical_vulnerability_id")),
                checklist=dict(checklist),
                validated_artifacts=validated_artifacts,
            ))
    return decisions


def resolve_manual_audits(
    decisions: Iterable[ManualAuditDecision],
) -> dict[str, AuditResolution]:
    resolutions: dict[str, AuditResolution] = {}
    for decision in decisions:
        if decision.candidate_id in resolutions:
            raise ValueError(
                f"duplicate manual audit decision for candidate: {decision.candidate_id!r}"
            )
        resolutions[decision.candidate_id] = AuditResolution(
            candidate_id=decision.candidate_id,
            decision=decision.decision,
            canonical_vulnerability_id=decision.canonical_vulnerability_id,
            checklist=dict(decision.checklist),
            validated_artifacts=decision.validated_artifacts,
            resolved=decision.decision in {"valid", "invalid"},
        )
    return resolutions


def collect_completed_findings(root: Path) -> list[FindingLedgerRecord]:
    records: list[FindingLedgerRecord] = []
    candidate_ids: set[str] = set()
    for marker in sorted((root / "runs").glob("*/*/trial-*/seed-*/" + COMPLETE_MARKER_NAME)):
        for record in load_finding_ledger(marker.parent):
            if record.candidate_id in candidate_ids:
                raise ValueError(f"duplicate candidate_id across completed runs: {record.candidate_id}")
            candidate_ids.add(record.candidate_id)
            records.append(record)
    return records


def collect_completed_runs(root: Path) -> list[tuple[BenchmarkMetrics, list[FindingLedgerRecord]]]:
    runs: list[tuple[BenchmarkMetrics, list[FindingLedgerRecord]]] = []
    candidate_ids: set[str] = set()
    for marker in sorted((root / "runs").glob("*/*/trial-*/seed-*/" + COMPLETE_MARKER_NAME)):
        metrics = completed_run_metrics(marker.parent)
        if metrics is None:
            continue
        records = load_finding_ledger(marker.parent)
        for record in records:
            if record.candidate_id in candidate_ids:
                raise ValueError(f"duplicate candidate_id across completed runs: {record.candidate_id}")
            candidate_ids.add(record.candidate_id)
        runs.append((metrics, records))
    return runs


def build_evaluation_report(
    root: Path,
    manifest_path: Path,
    *,
    audits: Iterable[ManualAuditDecision] = (),
) -> dict[str, Any]:
    audit_decisions = list(audits)
    resolutions = resolve_manual_audits(audit_decisions)
    manifest = load_experiment_manifest(manifest_path, require_paths=False)
    runs = _collect_planned_runs(root, build_experiment_run_specs(manifest, root))
    records = [record for run in runs for record in run.findings]
    unknown_audits = sorted(set(resolutions) - {record.candidate_id for record in records})
    if unknown_audits:
        raise ValueError(f"audit ledger references unknown candidates: {unknown_audits[:5]}")

    chain_details = {
        run.spec.run_id: _chain_details(root, run, resolutions)
        for run in runs
        if run.state == "complete"
    }
    per_run = [
        _evaluate_run(run, resolutions, chain_details.get(run.spec.run_id, {}))
        for run in runs
    ]
    per_firmware = _firmware_variant_rows(runs, per_run, resolutions, chain_details)
    rq1_overall = _rq1_overall_rows(per_firmware)
    rq2_stability = [
        {
            "firmware_id": row["firmware_id"],
            "variant": row["variant"],
            "complete_runs": row["complete_runs"],
            "planned_runs": row["planned_runs"],
            "unique_vulnerabilities_cv": row["unique_vulnerabilities_cv"],
            "total_tokens_cv": row["total_tokens_cv"],
            "elapsed_seconds_cv": row["elapsed_seconds_cv"],
        }
        for row in per_firmware
    ]
    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "experiment_id": manifest.experiment_id,
        "metric_definitions": {
            "completion_rate": "complete planned runs / all planned runs",
            "audit_valid": "retained findings marked valid by the manual artifact audit",
            "audit_invalid": "retained findings marked invalid by the manual artifact audit",
            "conditional_audit_precision": "audit-valid / (audit-valid + audit-invalid)",
            "unique_vulnerabilities": "distinct audit-valid retained findings by (firmware, canonical vulnerability ID)",
            "full_chain_vulnerabilities": "audit-valid retained findings with complete verified source-to-sink chains",
            "complete_chains": "audit-valid chains satisfying all required checklist predicates",
            "cross_agent_chains": "audit-valid chains using returned records from at least two producing agents",
            "cross_artifact_chains": "audit-valid chains supported by at least two audited firmware paths",
        },
        "per_run": per_run,
        "per_firmware": per_firmware,
        "rq1_overall": rq1_overall,
        "rq2_stability": rq2_stability,
        "rq1_pairwise": _contrast_rows(
            per_firmware,
            _RQ1_CONTRASTS,
            {
                "unique_vulnerabilities": "unique_vulnerabilities",
                "full_chain_vulnerabilities": "full_chain_vulnerabilities",
                "conditional_audit_precision": "conditional_audit_precision",
                "cost_per_unique_vulnerability_usd": "cost_per_unique_vulnerability_usd",
            },
        ),
        "rq2_components": _contrast_rows(
            per_firmware,
            _RQ2_CONTRASTS,
            {
                "unique_vulnerabilities": "unique_vulnerabilities",
                "full_chain_vulnerabilities": "full_chain_vulnerabilities",
                "conditional_audit_precision": "conditional_audit_precision",
                "complete_chains": "complete_chains",
                "cross_agent_chains": "cross_agent_chains",
                "cross_artifact_chains": "cross_artifact_chains",
                "agent_triage": "agent_triage",
                "cost_usd": "cost_usd",
            },
        ),
        "rq3_case_candidates": _case_candidates(runs, resolutions, chain_details),
        "dedup_mapping": _dedup_mapping(records, resolutions),
        "audit": {
            "method": "single_auditor_manual_artifact_audit",
            "excluded_context_fields": [
                "variant",
                "runner",
                "trial",
                "seed",
                "agent_status",
                "verification_kind",
            ],
            "decisions": len(resolutions),
            "auditor_ids": sorted({decision.auditor_id for decision in audit_decisions}),
            "resolved_candidates": sum(resolution.resolved for resolution in resolutions.values()),
            "unresolved_candidates": sum(not resolution.resolved for resolution in resolutions.values()),
            "invalid_checklist_failures": _invalid_checklist_failures(audit_decisions, resolutions),
        },
    }


def write_evaluation_artifacts(
    output_dir: Path,
    report: dict[str, Any],
    *,
    audit_path: Path | None = None,
    manifest_path: Path | None = None,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = dict(report)
    payload["input_sha256"] = {
        "manifest": sha256_path(manifest_path) if manifest_path else None,
        "manual_audit": sha256_path(audit_path) if audit_path else None,
    }
    _atomic_json(output_dir / "paper_evaluation.json", payload)
    _atomic_csv(output_dir / "paper_per_run.csv", payload["per_run"])
    _atomic_csv(output_dir / "paper_rq1_overall.csv", payload["rq1_overall"])
    _atomic_csv(output_dir / "paper_rq1_per_firmware.csv", payload["per_firmware"])
    _atomic_csv(output_dir / "paper_rq2_stability.csv", payload["rq2_stability"])
    _atomic_csv(output_dir / "paper_rq1_pairwise.csv", payload["rq1_pairwise"])
    _atomic_csv(output_dir / "paper_rq2_components.csv", payload["rq2_components"])
    _atomic_jsonl(output_dir / "paper_rq3_case_candidates.jsonl", payload["rq3_case_candidates"])
    _atomic_jsonl(output_dir / "dedup_mapping.jsonl", payload["dedup_mapping"])


def write_manual_audit_queue(root: Path, output_path: Path) -> None:
    """Write strict duplicate clusters with only the evidence needed for manual review."""
    grouped: dict[tuple[str, str, str], list[FindingLedgerRecord]] = defaultdict(list)
    for record in collect_completed_findings(root):
        if record.agent_status not in _RETAINED_AGENT_STATUSES:
            continue
        audit_finding = _manual_audit_finding(record.finding)
        evidence_digest = hashlib.sha256(
            json.dumps(audit_finding, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        grouped[(record.firmware_id, record.dedup_basis, evidence_digest)].append(record)
    rows = []
    for (firmware_id, dedup_basis, evidence_digest), cluster in grouped.items():
        audit_item_id = "audit-" + hashlib.sha256(
            f"{firmware_id}\n{dedup_basis}\n{evidence_digest}".encode("utf-8")
        ).hexdigest()[:20]
        rows.append({
            "schema_version": BENCHMARK_SCHEMA_VERSION,
            "audit_item_id": audit_item_id,
            "candidate_ids": sorted(record.candidate_id for record in cluster),
            "firmware_id": firmware_id,
            "finding": _manual_audit_finding(cluster[0].finding),
            "artifact_path_checks": list(cluster[0].artifact_path_checks),
        })
    rows.sort(key=lambda row: hashlib.sha256(str(row["audit_item_id"]).encode("utf-8")).hexdigest())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_jsonl(output_path, rows)


def _collect_planned_runs(root: Path, specs: list[BenchmarkRunSpec]) -> list[PlannedRun]:
    runs: list[PlannedRun] = []
    candidate_ids: set[str] = set()
    for spec in specs:
        run_dir = canonical_run_dir(root, spec.firmware.firmware_id, spec.variant, spec.trial, spec.seed)
        metrics: BenchmarkMetrics | None = None
        findings: tuple[FindingLedgerRecord, ...] = ()
        if (run_dir / COMPLETE_MARKER_NAME).is_file():
            state = "complete"
            metrics = completed_run_metrics(run_dir, spec.run_id)
            findings = tuple(load_finding_ledger(run_dir))
            for record in findings:
                if record.candidate_id in candidate_ids:
                    raise ValueError(f"duplicate candidate_id across completed runs: {record.candidate_id}")
                candidate_ids.add(record.candidate_id)
        elif (run_dir / FAILED_MARKER_NAME).is_file():
            state = "failed"
            if (run_dir / METRICS_NAME).is_file():
                metrics = load_stored_metrics(run_dir)
        elif run_dir.is_dir():
            state = "running"
        else:
            state = "pending"
        runs.append(PlannedRun(spec, state, metrics, findings))
    return runs


def _evaluate_run(
    run: PlannedRun,
    resolutions: dict[str, AuditResolution],
    chains: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    confirmed = [record for record in run.findings if record.agent_confirmed]
    retained = [record for record in run.findings if record.agent_status in _RETAINED_AGENT_STATUSES]
    valid = [record for record in retained if _decision(record, resolutions) == "valid"]
    invalid = [record for record in retained if _decision(record, resolutions) == "invalid"]
    uncertain = [record for record in retained if _decision(record, resolutions) == "uncertain"]
    reviewed = {record.candidate_id for record in [*valid, *invalid, *uncertain]}
    canonical_ids = {_canonical_id(record, resolutions) for record in valid}
    full_chain_ids = {
        _canonical_id(record, resolutions)
        for record in valid
        if record.finding.get("full_chain") is True
    }
    confirmed_ids = {
        _canonical_id(record, resolutions)
        for record in valid
        if record.agent_status == "confirmed"
    }
    full_chain_ids.update(
        canonical_id for canonical_id, chain in chains.items()
        if chain["complete"] and canonical_id in confirmed_ids
    )
    row: dict[str, Any] = {
        "run_id": run.spec.run_id,
        "firmware_id": run.spec.firmware.firmware_id,
        "variant": run.spec.variant,
        "runner": run.spec.runner,
        "trial": run.spec.trial,
        "seed": run.spec.seed,
        "state": run.state,
        "complete": int(run.state == "complete"),
        "candidates": len(run.findings) if run.state == "complete" else None,
        "agent_confirmed": len(confirmed) if run.state == "complete" else None,
        "agent_possible": sum(record.agent_status == "potential" for record in run.findings)
        if run.state == "complete" else None,
        "agent_triage": sum(
            record.agent_status in {"open", "triage", "probable", "potential"}
            for record in run.findings
        ) if run.state == "complete" else None,
        "agent_rejected": sum(record.agent_status == "rejected" for record in run.findings)
        if run.state == "complete" else None,
        "audit_valid": len(valid) if run.state == "complete" else None,
        "audit_invalid": len(invalid) if run.state == "complete" else None,
        "audit_uncertain": len(uncertain) if run.state == "complete" else None,
        "audit_unreviewed": len(retained) - len(reviewed) if run.state == "complete" else None,
        "conditional_audit_precision": _ratio(len(valid), len(valid) + len(invalid)),
        "unique_vulnerabilities": len(canonical_ids) if run.state == "complete" else None,
        "full_chain_vulnerabilities": len(full_chain_ids) if run.state == "complete" else None,
        "duplicate_reports": len(valid) - len(canonical_ids) if run.state == "complete" else None,
        "complete_chains": sum(bool(chain["complete"]) for chain in chains.values()),
        "cross_agent_chains": sum(bool(chain["cross_agent"]) for chain in chains.values()),
        "cross_artifact_chains": sum(bool(chain["cross_artifact"]) for chain in chains.values()),
        "cost_per_unique_vulnerability_usd": None,
    }
    for field in _METRIC_FIELDS:
        row[field] = getattr(run.metrics, field) if run.metrics is not None else None
    cost = row["monetary_cost_usd"]
    if isinstance(cost, (int, float)) and canonical_ids:
        row["cost_per_unique_vulnerability_usd"] = float(cost) / len(canonical_ids)
    return row


def _firmware_variant_rows(
    runs: list[PlannedRun],
    per_run: list[dict[str, Any]],
    resolutions: dict[str, AuditResolution],
    chain_details: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    run_rows = {str(row["run_id"]): row for row in per_run}
    grouped: dict[tuple[str, str], list[PlannedRun]] = defaultdict(list)
    for run in runs:
        grouped[(run.spec.firmware.firmware_id, run.spec.variant)].append(run)
    rows: list[dict[str, Any]] = []
    for (firmware_id, variant), group in sorted(grouped.items()):
        completed = [run for run in group if run.state == "complete"]
        valid_records = [
            record for run in completed for record in run.findings
            if record.agent_status in _RETAINED_AGENT_STATUSES
            and _decision(record, resolutions) == "valid"
        ]
        unique_ids = {_canonical_id(record, resolutions) for record in valid_records}
        scopes = [chain_details.get(run.spec.run_id, {}) for run in completed]
        complete_ids = {
            canonical_id for scope in scopes for canonical_id, chain in scope.items() if chain["complete"]
        }
        full_chain_ids = {
            _canonical_id(record, resolutions)
            for record in valid_records
            if record.finding.get("full_chain") is True
        }
        confirmed_ids = {
            _canonical_id(record, resolutions)
            for record in valid_records
            if record.agent_status == "confirmed"
        }
        full_chain_ids.update(
            canonical_id for canonical_id in complete_ids if canonical_id in confirmed_ids
        )
        cross_agent_ids = {
            canonical_id for scope in scopes for canonical_id, chain in scope.items() if chain["cross_agent"]
        }
        cross_artifact_ids = {
            canonical_id for scope in scopes for canonical_id, chain in scope.items() if chain["cross_artifact"]
        }
        aggregate_rows = [run_rows[run.spec.run_id] for run in completed]
        audit_valid = _sum_numeric(aggregate_rows, "audit_valid")
        audit_invalid = _sum_numeric(aggregate_rows, "audit_invalid")
        costs = [run.metrics.monetary_cost_usd for run in group if run.metrics is not None]
        cost = _strict_sum(costs)
        rows.append({
            "firmware_id": firmware_id,
            "variant": variant,
            "planned_runs": len(group),
            "complete_runs": len(completed),
            "failed_runs": sum(run.state == "failed" for run in group),
            "completion_rate": _ratio(len(completed), len(group)),
            "candidates": _sum_numeric(aggregate_rows, "candidates"),
            "agent_confirmed": _sum_numeric(aggregate_rows, "agent_confirmed"),
            "agent_possible": _sum_numeric(aggregate_rows, "agent_possible"),
            "agent_triage": _sum_numeric(aggregate_rows, "agent_triage"),
            "audit_valid": audit_valid,
            "audit_invalid": audit_invalid,
            "audit_uncertain": _sum_numeric(aggregate_rows, "audit_uncertain"),
            "audit_unreviewed": _sum_numeric(aggregate_rows, "audit_unreviewed"),
            "conditional_audit_precision": _ratio(audit_valid, audit_valid + audit_invalid),
            "unique_vulnerabilities": len(unique_ids),
            "full_chain_vulnerabilities": len(full_chain_ids),
            "complete_chains": len(complete_ids),
            "cross_agent_chains": len(cross_agent_ids),
            "cross_artifact_chains": len(cross_artifact_ids),
            "cost_usd": cost,
            "cost_per_unique_vulnerability_usd": cost / len(unique_ids)
            if cost is not None and unique_ids else None,
            "total_tokens": _strict_sum([
                run.metrics.total_tokens for run in group if run.metrics is not None
            ]),
            "llm_calls": _strict_sum([
                run.metrics.llm_calls for run in group if run.metrics is not None
            ]),
            "tool_invocations": _strict_sum([
                run.metrics.tool_invocations for run in group if run.metrics is not None
            ]),
            "elapsed_seconds": _strict_sum([
                run.metrics.elapsed_seconds for run in group if run.metrics is not None
            ]),
            "unique_vulnerabilities_cv": _cv([
                float(run_rows[run.spec.run_id]["unique_vulnerabilities"]) for run in completed
            ]),
            "total_tokens_cv": _cv([
                float(run.metrics.total_tokens) for run in completed
                if run.metrics is not None and run.metrics.total_tokens is not None
            ]),
            "elapsed_seconds_cv": _cv([
                float(run.metrics.elapsed_seconds) for run in completed if run.metrics is not None
            ]),
        })
    return rows


def _rq1_overall_rows(per_firmware: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in per_firmware:
        grouped[str(row["variant"])].append(row)
    rows: list[dict[str, Any]] = []
    for variant, group in sorted(grouped.items()):
        valid = _sum_numeric(group, "audit_valid")
        invalid = _sum_numeric(group, "audit_invalid")
        unique = _sum_numeric(group, "unique_vulnerabilities")
        full_chain = _sum_numeric(group, "full_chain_vulnerabilities")
        cost = _strict_sum([row["cost_usd"] for row in group])
        planned = _sum_numeric(group, "planned_runs")
        complete = _sum_numeric(group, "complete_runs")
        rows.append({
            "variant": variant,
            "planned_runs": planned,
            "complete_runs": complete,
            "completion_rate": _ratio(complete, planned),
            "candidates": _sum_numeric(group, "candidates"),
            "agent_confirmed": _sum_numeric(group, "agent_confirmed"),
            "agent_possible": _sum_numeric(group, "agent_possible"),
            "audit_valid": valid,
            "audit_invalid": invalid,
            "audit_uncertain": _sum_numeric(group, "audit_uncertain"),
            "unique_vulnerabilities": unique,
            "full_chain_vulnerabilities": full_chain,
            "conditional_audit_precision": _ratio(valid, valid + invalid),
            "cost_usd": cost,
            "cost_per_unique_vulnerability_usd": cost / unique
            if cost is not None and unique else None,
        })
    return rows


def _contrast_rows(
    per_firmware: list[dict[str, Any]],
    contrasts: tuple[tuple[str, str], ...],
    metrics: dict[str, str],
) -> list[dict[str, Any]]:
    indexed = {(str(row["firmware_id"]), str(row["variant"])): row for row in per_firmware}
    firmware_ids = sorted({str(row["firmware_id"]) for row in per_firmware})
    rows: list[dict[str, Any]] = []
    for left_variant, right_variant in contrasts:
        for metric_name, field in metrics.items():
            differences: list[float] = []
            for firmware_id in firmware_ids:
                left = indexed.get((firmware_id, left_variant))
                right = indexed.get((firmware_id, right_variant))
                if left is None or right is None:
                    continue
                if left["complete_runs"] != left["planned_runs"] or right["complete_runs"] != right["planned_runs"]:
                    continue
                left_value = left.get(field)
                right_value = right.get(field)
                if not _is_number(left_value) or not _is_number(right_value):
                    continue
                differences.append(float(right_value) - float(left_value))
            if not differences:
                continue
            ci_low, ci_high = _paired_bootstrap_median(
                differences, seed_text=f"{metric_name}:{left_variant}:{right_variant}"
            )
            rows.append({
                "left_variant": left_variant,
                "right_variant": right_variant,
                "metric": metric_name,
                "paired_firmware": len(differences),
                "median_delta": statistics.median(differences),
                "q1_delta": _quantile(differences, 0.25),
                "q3_delta": _quantile(differences, 0.75),
                "bootstrap_ci95_low": ci_low,
                "bootstrap_ci95_high": ci_high,
                "wins": sum(value > 0 for value in differences),
                "ties": sum(value == 0 for value in differences),
                "losses": sum(value < 0 for value in differences),
            })
    return rows


def _chain_details(
    root: Path,
    run: PlannedRun,
    resolutions: dict[str, AuditResolution],
) -> dict[str, dict[str, Any]]:
    chains: dict[str, dict[str, Any]] = {}
    candidate_to_chains: dict[str, set[str]] = defaultdict(set)
    raw_chain_to_chains: dict[str, set[str]] = defaultdict(set)
    for record in run.findings:
        resolution = resolutions.get(record.candidate_id)
        if (
            record.agent_status not in _RETAINED_AGENT_STATUSES
            or resolution is None
            or resolution.decision != "valid"
        ):
            continue
        canonical_id = _canonical_id(record, resolutions)
        chain = chains.setdefault(canonical_id, {
            "candidate_ids": set(), "raw_candidate_ids": set(), "raw_chain_ids": set(),
            "validated_artifacts": set(), "complete": False, "query_events": [],
            "store_events": [], "producer_agent_ids": set(), "producer_task_ids": set(),
            "returned_record_ids": set(), "stored_record_ids": set(),
        })
        chain["candidate_ids"].add(record.candidate_id)
        raw_candidate_id = _optional_text(record.finding.get("candidate_id")) or record.source_finding_id
        raw_chain_id = _optional_text(record.finding.get("chain_id"))
        if raw_candidate_id:
            chain["raw_candidate_ids"].add(raw_candidate_id)
            candidate_to_chains[raw_candidate_id].add(canonical_id)
        if raw_chain_id:
            chain["raw_chain_ids"].add(raw_chain_id)
            raw_chain_to_chains[raw_chain_id].add(canonical_id)
        chain["validated_artifacts"].update(resolution.validated_artifacts)
        chain["complete"] = chain["complete"] or _is_complete_chain(resolution)

    run_dir = canonical_run_dir(root, run.spec.firmware.firmware_id, run.spec.variant, run.spec.trial, run.spec.seed)
    for _, event in _read_jsonl(_knowledge_metrics_path(run_dir)):
        operation = str(event.get("operation") or "").lower()
        reference_key = "returned_records" if operation == "query" else "stored_records"
        references = event.get(reference_key)
        if operation not in {"query", "store"} or not isinstance(references, list):
            continue
        matched_by_chain: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for reference in references:
            if not isinstance(reference, dict):
                continue
            matched = set(candidate_to_chains.get(str(reference.get("candidate_id") or ""), ()))
            matched.update(raw_chain_to_chains.get(str(reference.get("chain_id") or ""), ()))
            for canonical_id in matched:
                matched_by_chain[canonical_id].append(reference)
                record_id = _optional_text(reference.get("record_id"))
                if record_id:
                    chains[canonical_id][
                        "returned_record_ids" if operation == "query" else "stored_record_ids"
                    ].add(record_id)
                producer = _optional_text(reference.get("producer_agent_id"))
                consumer = _optional_text(event.get("consumer_agent_id"))
                if producer and producer != consumer:
                    chains[canonical_id]["producer_agent_ids"].add(producer)
                task_id = _optional_text(reference.get("producer_task_id"))
                if task_id:
                    chains[canonical_id]["producer_task_ids"].add(task_id)
        for canonical_id, matched in matched_by_chain.items():
            compact_event = {
                "timestamp": event.get("timestamp"), "agent_id": event.get("agent_id"),
                "agent_name": event.get("agent_name"), "stage": event.get("stage"),
                "query_key": event.get("query_key"), "query_value": event.get("query_value"),
                reference_key: matched,
            }
            chains[canonical_id]["query_events" if operation == "query" else "store_events"].append(compact_event)

    for chain in chains.values():
        chain["cross_agent"] = len(chain["producer_agent_ids"]) >= 2
        chain["cross_artifact"] = len(chain["validated_artifacts"]) >= 2
        chain["lineage_complete"] = bool(chain["returned_record_ids"]) and chain[
            "returned_record_ids"
        ].issubset(chain["stored_record_ids"])
    return chains


def _case_candidates(
    runs: list[PlannedRun],
    resolutions: dict[str, AuditResolution],
    chain_details: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    indexed = {
        (run.spec.firmware.firmware_id, run.spec.variant, run.spec.trial, run.spec.seed): run
        for run in runs
    }
    rows: list[dict[str, Any]] = []
    for run in runs:
        if run.spec.variant != "full" or run.state != "complete":
            continue
        for canonical_id, chain in sorted(chain_details.get(run.spec.run_id, {}).items()):
            artifacts = sorted(chain["validated_artifacts"])
            producers = sorted(chain["producer_agent_ids"])
            rows.append({
                "run_id": run.spec.run_id,
                "firmware_id": run.spec.firmware.firmware_id,
                "trial": run.spec.trial,
                "seed": run.spec.seed,
                "canonical_vulnerability_id": canonical_id,
                "measurable_eligible": bool(
                    chain["complete"] and len(artifacts) >= 3 and len(producers) >= 2
                    and chain["lineage_complete"]
                ),
                "complete_chain": bool(chain["complete"]),
                "validated_artifacts": artifacts,
                "producer_agent_ids": producers,
                "producer_task_ids": sorted(chain["producer_task_ids"]),
                "lineage_complete": bool(chain["lineage_complete"]),
                "store_events": chain["store_events"],
                "query_events": chain["query_events"],
                "weak_settings": {
                    variant: _weak_setting_status(
                        indexed.get((run.spec.firmware.firmware_id, variant, run.spec.trial, run.spec.seed)),
                        canonical_id, resolutions, chain_details,
                    )
                    for variant in ("pkh_memory", "layered_kb_only")
                },
            })
    rows.sort(key=lambda row: (
        not bool(row["measurable_eligible"]), -len(row["validated_artifacts"]),
        -len(row["producer_agent_ids"]), str(row["run_id"]),
        str(row["canonical_vulnerability_id"]),
    ))
    return rows


def _weak_setting_status(
    run: PlannedRun | None,
    canonical_id: str,
    resolutions: dict[str, AuditResolution],
    chain_details: dict[str, dict[str, dict[str, Any]]],
) -> dict[str, Any]:
    if run is None:
        return {"state": "not_planned", "reported": False, "agent_confirmed": False, "audit_valid": False}
    matching = [record for record in run.findings if _canonical_id(record, resolutions) == canonical_id]
    chain = chain_details.get(run.spec.run_id, {}).get(canonical_id)
    return {
        "state": run.state, "reported": bool(matching),
        "agent_confirmed": any(record.agent_confirmed for record in matching),
        "audit_valid": chain is not None, "complete_chain": bool(chain and chain["complete"]),
        "cross_agent": bool(chain and chain["cross_agent"]),
        "cross_artifact": bool(chain and chain["cross_artifact"]),
    }


def _manual_audit_finding(finding: dict[str, Any]) -> dict[str, Any]:
    hidden = {
        "agent_id", "agent_name", "agent_confirmed", "agent_status", "candidate_id",
        "chain_id", "confidence", "independent_correctness", "parent_agent_id", "risk_score",
        "run_id", "runner", "runtime_finding_id", "seed", "source_finding_id", "stage",
        "status", "task_id", "trial", "variant", "verification_kind", "verification_result",
        "verification_results", "chain_status", "full_chain",
    }
    return {key: value for key, value in finding.items() if key not in hidden}


def _is_complete_chain(resolution: AuditResolution) -> bool:
    required_true = (
        "artifact_exists", "location_matches", "attacker_controlled", "sink_reachable",
        "effect_supported", "exploitability_supported",
    )
    optional_when_applicable = ("handoff_supported", "guard_accounted_for")
    return (
        resolution.decision == "valid"
        and all(resolution.checklist.get(field) is True for field in required_true)
        and all(resolution.checklist.get(field) is not False for field in optional_when_applicable)
    )


def _decision(record: FindingLedgerRecord, resolutions: dict[str, AuditResolution]) -> str | None:
    resolution = resolutions.get(record.candidate_id)
    return resolution.decision if resolution else None


def _canonical_id(record: FindingLedgerRecord, resolutions: dict[str, AuditResolution]) -> str:
    resolution = resolutions.get(record.candidate_id)
    return (
        resolution.canonical_vulnerability_id
        if resolution and resolution.canonical_vulnerability_id else record.canonical_vulnerability_id
    )


def _dedup_mapping(
    records: list[FindingLedgerRecord], resolutions: dict[str, AuditResolution]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in sorted(records, key=lambda item: item.candidate_id):
        resolution = resolutions.get(record.candidate_id)
        rows.append({
            "candidate_id": record.candidate_id, "run_id": record.run_id,
            "firmware_id": record.firmware_id, "variant": record.variant,
            "canonical_vulnerability_id": _canonical_id(record, resolutions),
            "mapping_source": "manual_audit"
            if resolution and resolution.canonical_vulnerability_id else "deterministic_fingerprint",
            "dedup_basis": record.dedup_basis,
        })
    return rows


def _knowledge_metrics_path(run_dir: Path) -> Path:
    candidates = (
        run_dir / "artifacts" / "firmhive" / "knowledge_metrics.jsonl",
        run_dir / "knowledge_metrics.jsonl",
    )
    return next((path for path in candidates if path.is_file()), candidates[0])


def _paired_bootstrap_median(
    differences: list[float], *, seed_text: str, iterations: int = 5000
) -> tuple[float, float]:
    seed = int(hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:16], 16)
    generator = random.Random(seed)
    medians = [
        statistics.median(generator.choices(differences, k=len(differences)))
        for _ in range(iterations)
    ]
    return _quantile(medians, 0.025), _quantile(medians, 0.975)


def _quantile(values: list[float], quantile: float) -> float:
    if not values:
        raise ValueError("quantile requires at least one value")
    ordered = sorted(float(value) for value in values)
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _cv(values: list[float]) -> float | None:
    if len(values) < 2:
        return 0.0 if values and values[0] != 0 else None
    mean = statistics.fmean(values)
    return statistics.stdev(values) / abs(mean) if mean != 0 else None


def _sum_numeric(rows: list[dict[str, Any]], field: str) -> int | float:
    return sum(value for value in (row.get(field) for row in rows) if _is_number(value))


def _strict_sum(values: list[object]) -> float | int | None:
    if not values or any(not _is_number(value) for value in values):
        return None
    return sum(values)  # type: ignore[arg-type]


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    return float(numerator) / float(denominator) if denominator else None


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _invalid_checklist_failures(
    decisions: list[ManualAuditDecision], resolutions: dict[str, AuditResolution]
) -> dict[str, int]:
    failed_candidates: dict[str, set[str]] = {field: set() for field in sorted(_CHECKLIST_FIELDS)}
    for decision in decisions:
        resolution = resolutions.get(decision.candidate_id)
        if resolution is None or resolution.decision != "invalid":
            continue
        for field, value in decision.checklist.items():
            if value is False:
                failed_candidates[field].add(decision.candidate_id)
    return {field: len(candidate_ids) for field, candidate_ids in failed_candidates.items()}


def _read_jsonl(path: Path) -> list[tuple[int, dict[str, Any]]]:
    rows: list[tuple[int, dict[str, Any]]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return rows
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSONL row {line_number}: {path}") from error
        if not isinstance(row, dict):
            raise ValueError(f"JSONL row {line_number} must be an object: {path}")
        rows.append((line_number, row))
    return rows


def _required_text(data: dict[str, Any], key: str, context: str) -> str:
    value = str(data.get(key) or "").strip()
    if not value:
        raise ValueError(f"{context} missing {key}")
    return value


def _audit_candidate_ids(row: dict[str, Any], line_number: int) -> list[str]:
    single = _optional_text(row.get("candidate_id"))
    multiple = row.get("candidate_ids")
    if single and multiple is not None:
        raise ValueError(f"audit row {line_number} cannot contain both candidate_id and candidate_ids")
    if single:
        return [single]
    if not isinstance(multiple, list) or not multiple:
        raise ValueError(f"audit row {line_number} must contain candidate_id or candidate_ids")
    candidate_ids = [str(value).strip() for value in multiple]
    if any(not value for value in candidate_ids) or len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError(f"audit row {line_number} candidate_ids must be non-empty and unique")
    return candidate_ids


def _optional_text(value: object) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def _atomic_json(path: Path, payload: object) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _atomic_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    temporary.replace(path)


def _atomic_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    fieldnames = list(rows[0]) if rows else []
    with temporary.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        if fieldnames:
            writer.writeheader()
            writer.writerows(rows)
    temporary.replace(path)
