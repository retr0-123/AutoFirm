from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import DataflowFact, KnowledgePatch
from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import StaticAnalyzer


def build_prescan_knowledge_patch(assets: list[Asset], prescan_tools: list[StaticAnalyzer]) -> KnowledgePatch:
    dataflow: list[DataflowFact] = []
    observations: list[dict[str, Any]] = []
    for tool in prescan_tools:
        for asset in assets:
            if not tool.supports(asset):
                continue
            result = tool.analyze(asset)
            observations.append({
                "kind": "prescan_result",
                "tool": result.tool,
                "path": result.target.as_posix(),
                "evidence_count": len(result.evidence),
                "artifact": result.artifact.as_posix() if result.artifact is not None else None,
            })
            for evidence in result.evidence:
                metadata = evidence.metadata.get("luabyte") if isinstance(evidence.metadata, dict) else None
                if not isinstance(metadata, dict):
                    continue
                dataflow.append(DataflowFact(
                    id=f"prescan-{result.tool}-{len(dataflow) + 1}",
                    source=_path_indexed_endpoint(metadata.get("source"), evidence.file),
                    sink=_path_indexed_endpoint(metadata.get("sink"), evidence.file),
                    via=[],
                    confidence="high" if metadata.get("sanitized") is False else "medium",
                    evidence=[evidence.evidence],
                ))
    return KnowledgePatch(dataflow_facts=dataflow, agent_observations=observations)


def _path_indexed_endpoint(value: object, fallback_file: Path) -> dict[str, object]:
    endpoint = dict(value) if isinstance(value, dict) else {}
    endpoint["file"] = str(endpoint.get("file") or fallback_file.as_posix())
    return endpoint
