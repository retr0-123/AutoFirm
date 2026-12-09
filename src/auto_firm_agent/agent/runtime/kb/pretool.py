from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import (
    ConnectivityFact,
    DataflowFact,
    ExternalEntryKnowledge,
    FirmwareStructureKnowledge,
    HandoffFact,
    KnowledgePatch,
    ProtocolFact,
)
from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import PreTool


def build_pretool_knowledge_patch(firmware_path: Path, assets: list[Asset], pretools: list[PreTool]) -> KnowledgePatch:
    observations: list[dict[str, Any]] = []
    structure: FirmwareStructureKnowledge | None = None
    external_entries: list[ExternalEntryKnowledge] = []
    protocol_facts: list[ProtocolFact] = []
    connectivity_facts: list[ConnectivityFact] = []
    handoff_facts: list[HandoffFact] = []
    dataflow_facts: list[DataflowFact] = []
    for tool in pretools:
        result = _pretool_payload(tool.run(firmware_path, assets))
        observations.append({
            "kind": "pretool_result",
            "tool": result.get("tool") or getattr(tool, "name", "pretool"),
            "summary": result.get("summary", ""),
            "raw_knowledge": result.get("raw_knowledge", []),
            "artifact": _artifact_path(result.get("artifact")),
        })
        structure = _merge_structure(structure, result.get("firmware_structure"))
        external_entries.extend(_models(result.get("external_entries"), ExternalEntryKnowledge))
        protocol_facts.extend(_models(result.get("protocol_facts"), ProtocolFact))
        connectivity_facts.extend(_models(result.get("connectivity_facts"), ConnectivityFact))
        handoff_facts.extend(_models(result.get("handoff_facts"), HandoffFact))
        dataflow_facts.extend(_models(result.get("dataflow_facts"), DataflowFact))
    return KnowledgePatch(
        firmware_structure=structure,
        external_entries=external_entries,
        protocol_facts=protocol_facts,
        connectivity_facts=connectivity_facts,
        handoff_facts=handoff_facts,
        dataflow_facts=dataflow_facts,
        agent_observations=observations,
    )


def _pretool_payload(result: object) -> dict[str, Any]:
    if hasattr(result, "model_dump"):
        return result.model_dump()
    return dict(result) if isinstance(result, dict) else {}


def _merge_structure(existing: FirmwareStructureKnowledge | None, value: object) -> FirmwareStructureKnowledge | None:
    if value is None:
        return existing
    update = value if isinstance(value, FirmwareStructureKnowledge) else FirmwareStructureKnowledge.model_validate(value)
    if existing is None:
        return update
    return FirmwareStructureKnowledge(
        filesystem_layout={**existing.filesystem_layout, **update.filesystem_layout},
        runtime_stack=list(dict.fromkeys(existing.runtime_stack + update.runtime_stack)),
        interesting_assets=list(dict.fromkeys(existing.interesting_assets + update.interesting_assets)),
    )


def _models(values: object, model: type[Any]) -> list[Any]:
    if not isinstance(values, list):
        return []
    return [value if isinstance(value, model) else model.model_validate(value) for value in values]


def _artifact_path(value: object) -> str | None:
    return value.as_posix() if isinstance(value, Path) else str(value) if value else None
