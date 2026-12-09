import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding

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


def _finding_payload(finding: Finding, insights: dict[str, dict[str, Any]]) -> dict[str, Any]:
    payload = finding.model_dump(mode="json")
    if finding.id in insights:
        payload["agent_insight"] = insights[finding.id]
    return payload


def write_json_report(
    findings: list[Finding],
    output_dir: Path,
    inventory_summary: dict[str, int] | None = None,
    ida_targets: list[dict[str, Any]] | None = None,
    artifacts: list[str] | None = None,
    limitations: list[str] | None = None,
    agent: dict[str, Any] | None = None,
) -> Path:
    path = output_dir / "report.json"
    insights = _agent_insights(agent)
    agent_payload = _normalized_agent_payload(agent, findings)
    payload = {
        "summary": {
            "confirmed": sum(1 for finding in findings if finding.status == "confirmed"),
            "probable": sum(1 for finding in findings if finding.status == "probable"),
            "potential": sum(1 for finding in findings if finding.status == "potential"),
            "full_chain": sum(1 for finding in findings if finding.full_chain),
            "triage": sum(1 for finding in findings if finding.status == "triage"),
            "rejected": sum(1 for finding in findings if finding.status == "rejected"),
        },
        "inventory_summary": inventory_summary or {},
        "tool_coverage": {"ida": bool(ida_targets)},
        "agent": agent_payload,
        "ida_targets": ida_targets or [],
        "findings": [_finding_payload(finding, insights) for finding in findings],
        "artifacts": artifacts or [],
        "limitations": limitations or [],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _normalized_agent_payload(agent: dict[str, Any] | None, findings: list[Finding]) -> dict[str, Any]:
    if not agent:
        return {"mode": "deterministic"}
    payload = deepcopy(agent)
    finding_types = {finding.id: finding.type for finding in findings}
    sink_kinds = {
        finding.id: {sink.id: sink.kind for sink in finding.sinks}
        for finding in findings
    }
    for finding_payload in payload.get("findings", []):
        if not isinstance(finding_payload, dict):
            continue
        finding_id = str(finding_payload.get("id") or "")
        finding_type = finding_types.get(finding_id)
        if finding_type:
            finding_payload["type"] = finding_type
        for sink_payload in finding_payload.get("sinks", []):
            if not isinstance(sink_payload, dict):
                continue
            sink_id = str(sink_payload.get("id") or "")
            sink_kind = sink_kinds.get(finding_id, {}).get(sink_id) or finding_type
            if sink_kind:
                sink_payload["kind"] = sink_kind
    return payload
