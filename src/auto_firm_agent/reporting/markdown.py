from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding

_MISSING = "Not recorded in this finding."
_BINARY_MARKERS = (
    "elf",
    "binary",
    "restore_cfg",
    "sysupgrade",
    "cgi-bin",
    ".cgi",
    "readelf",
    "strings",
    "ida",
)
_BINARY_EVIDENCE_MARKERS = (
    "elf",
    "readelf",
    "strings",
    "ida",
    "import",
    "symbol",
    "pseudocode",
    "decompile",
)


def write_markdown_report(
    findings: list[Finding],
    output_dir: Path,
    inventory_summary: dict[str, int] | None = None,
    ida_targets: list[dict[str, Any]] | None = None,
    limitations: list[str] | None = None,
    agent: dict[str, Any] | None = None,
) -> Path:
    path = output_dir / "report.md"
    insights = _agent_insights(agent)
    lines = ["# Firmware Vulnerability Report", ""]
    lines.extend(_summary(findings))
    lines.extend(_inventory_lines(inventory_summary or {}))
    lines.extend(_ida_target_lines(ida_targets or []))
    for status, title in [
        ("confirmed", "Confirmed Findings"),
        ("probable", "Probable Findings"),
        ("potential", "Potential Findings"),
        ("triage", "Triage Findings"),
        ("rejected", "Rejected Findings"),
    ]:
        lines.extend(["", f"## {title}", ""])
        group = [finding for finding in findings if finding.status == status]
        if not group:
            lines.append("No findings.")
            continue
        for finding in group:
            lines.extend(_finding_lines(finding, insights.get(finding.id)))
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in (limitations or ["No explicit limitations recorded."]))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _summary(findings: list[Finding]) -> list[str]:
    return [
        "## Summary",
        "",
        f"- Confirmed: {sum(1 for finding in findings if finding.status == 'confirmed')}",
        f"- Probable: {sum(1 for finding in findings if finding.status == 'probable')}",
        f"- Potential: {sum(1 for finding in findings if finding.status == 'potential')}",
        f"- Full-chain: {sum(1 for finding in findings if finding.full_chain)}",
        f"- Triage: {sum(1 for finding in findings if finding.status == 'triage')}",
        f"- Rejected: {sum(1 for finding in findings if finding.status == 'rejected')}",
    ]


def _inventory_lines(summary: dict[str, int]) -> list[str]:
    lines = ["", "## Asset Summary", ""]
    if not summary:
        lines.append("No inventory summary available.")
    else:
        lines.extend(f"- {kind}: {count}" for kind, count in sorted(summary.items()))
    return lines


def _ida_target_lines(targets: list[dict[str, Any]]) -> list[str]:
    lines = ["", "## Selected IDA Targets", ""]
    if not targets:
        lines.append("No IDA targets selected.")
    else:
        for target in targets:
            asset = target.get("asset", {})
            lines.append(f"- {asset.get('relative_path', '<unknown>')}: score {target.get('score', 0)}")
    return lines


def _finding_lines(finding: Finding, insight: dict[str, Any] | None = None) -> list[str]:
    lines = [
        f"### {finding.id} {finding.type}",
        "",
        "#### Verdict",
        "",
        f"- Status: {finding.status}",
        f"- Severity: {finding.severity}",
        f"- Confidence: {finding.confidence}",
        f"- Root cause: {_value_or_missing(finding.root_cause)}",
        f"- Verification: {_verification_summary(insight)}",
    ]
    if finding.duplicate_of:
        lines.append(f"- Duplicate of: {finding.duplicate_of}")
    elif finding.duplicate_count:
        lines.append(f"- Duplicate count: {finding.duplicate_count}")
    if finding.cluster_id:
        lines.append(f"- Cluster: {finding.cluster_id}")
    lines.extend([
        "",
        "#### Attack Chain",
        "",
        f"1. Entry: {_entry_summary(finding)}",
        f"2. Guard / precondition: {_value_or_missing(finding.external_trigger_evidence)}",
        f"3. Handoff: {_route_summary(finding)}",
        f"4. Sink: {_sink_summary(finding)}",
        f"5. Impact: {_value_or_missing(finding.impact)}",
        "",
        "#### Evidence Map",
        "",
        f"- Entry evidence: {_entry_evidence(finding)}",
        f"- Handoff evidence: {_route_summary(finding)}",
        f"- Sink evidence: {_sink_evidence(finding)}",
        f"- Effect evidence: {_value_or_missing(finding.impact)}",
        "",
        "#### Binary Analysis",
        "",
    ])
    lines.extend(_binary_analysis_lines(finding))
    lines.extend([
        "",
        "#### PoC / Exploit Sketch",
        "",
        f"- {_value_or_missing(finding.poc)}",
        "",
        "#### Limitations",
        "",
    ])
    lines.extend(_limitations_lines(finding))
    if insight:
        lines.extend(_agent_insight_lines(insight))
    lines.extend(["", "#### Raw Evidence", ""])
    lines.extend(f"- {item}" for item in (finding.raw_evidence_refs or [_MISSING]))
    lines.append("")
    return lines


def _agent_insights(agent: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    insights: dict[str, dict[str, Any]] = {}
    agent = agent or {}
    agent_names = [str(node.get("agent_name") or node.get("agent_id")) for node in agent.get("agent_tree", []) if isinstance(node, dict)]
    for verification in agent.get("verification_results", []):
        if not isinstance(verification, dict):
            continue
        finding_id = str(verification.get("finding_id", ""))
        if finding_id:
            insights[finding_id] = {
                "runtime_model": agent.get("runtime_model"),
                "verification_status": verification.get("status"),
                "verification_evidence": verification.get("evidence", []),
                "agent_count": len(agent_names),
                "agents": agent_names,
            }
    return insights


def _value_or_missing(value: object) -> str:
    text = str(value or "").strip()
    return text if text else _MISSING


def _entry_summary(finding: Finding) -> str:
    if not finding.entry_points:
        return _MISSING
    entries = []
    for entry in finding.entry_points:
        external = f" via {', '.join(entry.external_input)}" if entry.external_input else ""
        entries.append(f"{entry.kind} at {entry.file}{external}")
    return "; ".join(entries)


def _entry_evidence(finding: Finding) -> str:
    if not finding.entry_points:
        return _MISSING
    return "; ".join(_value_or_missing(entry.evidence) for entry in finding.entry_points)


def _sink_summary(finding: Finding) -> str:
    if not finding.sinks:
        return _MISSING
    return "; ".join(f"{sink.kind} at {sink.file}:{sink.line}" for sink in finding.sinks)


def _sink_evidence(finding: Finding) -> str:
    if not finding.sinks:
        return _MISSING
    return "; ".join(_value_or_missing(sink.evidence) for sink in finding.sinks)


def _route_summary(finding: Finding) -> str:
    return " -> ".join(finding.route) if finding.route else _MISSING


def _limitations_lines(finding: Finding) -> list[str]:
    if not finding.limitations:
        return [f"- {_MISSING}"]
    return [f"- {item}" for item in finding.limitations]


def _binary_analysis_lines(finding: Finding) -> list[str]:
    text = " ".join([
        finding.root_cause,
        finding.external_trigger_evidence,
        finding.impact,
        " ".join(finding.route),
        " ".join(finding.raw_evidence_refs),
        " ".join(str(path) for path in finding.affected_files),
        " ".join(sink.evidence for sink in finding.sinks),
    ]).lower()
    relevant = any(marker in text for marker in _BINARY_MARKERS)
    evidence = [item for item in finding.raw_evidence_refs if _mentions_binary_evidence(item)]
    sink_evidence = [sink.evidence for sink in finding.sinks if _mentions_binary_evidence(sink.evidence)]
    if relevant and (evidence or sink_evidence):
        return [
            "- Coverage: Binary handoff indicated; binary evidence recorded.",
            f"- Evidence: {'; '.join(evidence + sink_evidence)}",
            f"- Limitation: {_binary_limitation(finding)}",
        ]
    if relevant:
        return [
            "- Coverage: Binary handoff indicated; binary evidence not recorded.",
            f"- Evidence: {_MISSING}",
            f"- Limitation: {_binary_limitation(finding)}",
        ]
    return [
        "- Coverage: Binary analysis not applicable from recorded evidence.",
        f"- Evidence: {_MISSING}",
        f"- Limitation: {_MISSING}",
    ]


def _mentions_binary(value: object) -> bool:
    text = str(value or "").lower()
    return any(marker in text for marker in _BINARY_MARKERS)


def _mentions_binary_evidence(value: object) -> bool:
    text = str(value or "").lower()
    return any(marker in text for marker in _BINARY_EVIDENCE_MARKERS)


def _binary_limitation(finding: Finding) -> str:
    for limitation in finding.limitations:
        if _mentions_binary(limitation):
            return limitation
    return _MISSING


def _verification_summary(insight: dict[str, Any] | None) -> str:
    if not insight:
        return _MISSING
    status = _value_or_missing(insight.get("verification_status"))
    evidence = [str(item) for item in insight.get("verification_evidence", []) if item]
    if evidence:
        return f"{status} - {evidence[0]}"
    return status


def _agent_insight_lines(insight: dict[str, Any]) -> list[str]:
    lines = ["", "#### Verification and Provenance", ""]
    if insight.get("runtime_model"):
        lines.append(f"- Runtime: {insight['runtime_model']}")
    if insight.get("verification_status"):
        lines.append(f"- Verification status: {insight['verification_status']}")
    evidence = [item for item in insight.get("verification_evidence", []) if item]
    if evidence:
        lines.append(f"- Verification evidence: {'; '.join(evidence)}")
    agents = [agent for agent in insight.get("agents", []) if agent]
    if agents:
        lines.append(f"- Agent provenance: {insight.get('agent_count', len(agents))} agents recorded")
        lines.append(f"- Agent roles: {', '.join(_unique_preserving_order(agents)[:5])}")
    return lines


def _unique_preserving_order(values: list[str]) -> list[str]:
    seen = set()
    unique = []
    for value in values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
    return unique
