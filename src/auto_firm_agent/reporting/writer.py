from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.reporting.gate import partition_report_findings, write_partition_artifacts
from auto_firm_agent.reporting.json import write_json_report
from auto_firm_agent.reporting.markdown import write_markdown_report


@dataclass(frozen=True)
class ReportPaths:
    markdown: Path
    json: Path
    deferred_candidates: Path | None = None
    technical_errors: Path | None = None


def write_reports(
    findings: list[Finding],
    reports_dir: Path,
    inventory_summary: dict[str, int] | None = None,
    ida_targets: list[dict[str, Any]] | None = None,
    artifacts: list[str] | None = None,
    limitations: list[str] | None = None,
    agent: dict[str, Any] | None = None,
) -> ReportPaths:
    reports_dir.mkdir(parents=True, exist_ok=True)
    partition = partition_report_findings(findings)
    deferred_path, technical_path = write_partition_artifacts(partition, reports_dir)
    return ReportPaths(
        markdown=write_markdown_report(
            partition.report_findings,
            reports_dir,
            inventory_summary,
            ida_targets,
            limitations,
            agent,
        ),
        json=write_json_report(
            partition.report_findings,
            reports_dir,
            inventory_summary,
            ida_targets,
            artifacts,
            limitations,
            agent,
        ),
        deferred_candidates=deferred_path,
        technical_errors=technical_path,
    )
