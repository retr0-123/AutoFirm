from __future__ import annotations
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding


REPORT_STATUSES = {"confirmed", "probable", "potential", "rejected"}
TECHNICAL_LIMITATION_MARKERS = (
    "format_error_budget_exceeded",
    "tool_usage_error_budget_exceeded",
    "max_iterations",
    "technical_error",
    "transport_error",
)


@dataclass(frozen=True)
class ReportPartition:
    report_findings: list[Finding]
    deferred_candidates: list[dict[str, Any]]
    technical_errors: list[dict[str, Any]]


def partition_report_findings(findings: list[Finding]) -> ReportPartition:
    report_findings: list[Finding] = []
    deferred_candidates: list[dict[str, Any]] = []
    technical_errors: list[dict[str, Any]] = []
    for finding in findings:
        if finding.status in REPORT_STATUSES:
            report_findings.append(finding)
            continue
        row = finding.model_dump(mode="json")
        if _is_technical_failure(finding):
            row["technical_status"] = "technical_error"
            technical_errors.append(row)
        else:
            row["deferred_status"] = "needs_evidence"
            deferred_candidates.append(row)
    return ReportPartition(
        report_findings=report_findings,
        deferred_candidates=deferred_candidates,
        technical_errors=technical_errors,
    )


def write_partition_artifacts(
    partition: ReportPartition,
    output_dir: Path,
) -> tuple[Path, Path]:
    deferred_path = output_dir / "deferred_candidates.jsonl"
    technical_path = output_dir / "technical_errors.jsonl"
    _write_jsonl(deferred_path, partition.deferred_candidates)
    _write_jsonl(technical_path, partition.technical_errors)
    return deferred_path, technical_path


def _is_technical_failure(finding: Finding) -> bool:
    return any(
        marker in limitation.lower()
        for limitation in finding.limitations
        for marker in TECHNICAL_LIMITATION_MARKERS
    )


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
