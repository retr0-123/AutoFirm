from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.inventory.models import Inventory
from auto_firm_agent.reporting.writer import ReportPaths, write_reports


@dataclass(frozen=True)
class ScanResult:
    reports: ReportPaths
    confirmed: int
    probable: int
    triage: int


def inventory_summary(inventory: Inventory) -> dict[str, int]:
    summary: dict[str, int] = {}
    for asset in inventory.assets:
        summary[asset.kind] = summary.get(asset.kind, 0) + 1
    return summary


def build_scan_result(
    findings: list[Finding],
    reports_dir: Path,
    *,
    inventory: Inventory | None,
    artifacts: list[str],
    limitations: list[str],
    agent: dict[str, Any] | None,
    ida_targets: list[dict[str, Any]] | None = None,
) -> ScanResult:
    reports = write_reports(
        findings,
        reports_dir,
        inventory_summary=inventory_summary(inventory) if inventory is not None else {},
        ida_targets=ida_targets or [],
        artifacts=list(dict.fromkeys(artifacts)),
        limitations=limitations,
        agent=agent,
    )
    return ScanResult(
        reports=reports,
        confirmed=sum(1 for finding in findings if finding.status == "confirmed"),
        probable=sum(1 for finding in findings if finding.status == "probable"),
        triage=sum(1 for finding in findings if finding.status == "triage"),
    )
