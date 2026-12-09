from pathlib import Path
from typing import Any

from auto_firm_agent.agent.runtime.verification import verification_payload
from auto_firm_agent.analysis.models import Finding


def build_agent_trace(
    firmhive_output: Path,
    findings: list[Finding],
    kb_records: list[dict[str, Any]],
    verification_records: list[dict[str, Any]],
    agent_tree: list[dict[str, Any]],
    finding_record_count: int,
) -> dict[str, Any]:
    return {
        "mode": "llm",
        "runtime_model": "firmhive_source",
        "firmhive": {
            "output_dir": firmhive_output.as_posix(),
            "knowledge_base_records": len(kb_records),
            "finding_records": finding_record_count,
            "normalized_findings": len(findings),
            "verification_records": len(verification_records),
            "agent_tree_records": len(agent_tree),
        },
        "agent_tree": agent_tree,
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "verification_results": [
            verification_payload(finding, verification_records)
            for finding in findings
            if verification_payload(finding, verification_records)
        ],
        "artifacts": firmhive_artifacts(firmhive_output),
    }


def firmhive_artifacts(firmhive_output: Path) -> list[str]:
    if not firmhive_output.exists():
        return []
    artifacts: list[str] = []
    for path in sorted(firmhive_output.rglob("*")):
        if path.is_file():
            artifacts.append(f"artifacts/firmhive/{path.relative_to(firmhive_output).as_posix()}")
    return artifacts
