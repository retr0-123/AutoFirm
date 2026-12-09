from __future__ import annotations

from typing import TYPE_CHECKING, Any, TypeVar

from pydantic import BaseModel

if TYPE_CHECKING:
    from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase, KnowledgePatch


KnowledgeModel = TypeVar("KnowledgeModel", bound=BaseModel)


def apply_knowledge_patch(kb: FirmKnowledgeBase, patch: KnowledgePatch) -> None:
    if patch.firmware_structure is not None:
        kb.layer_0_inventory.filesystem_layout.update(patch.firmware_structure.filesystem_layout)
        kb.layer_0_inventory.runtime_stack = _dedupe(kb.layer_0_inventory.runtime_stack + patch.firmware_structure.runtime_stack)
        kb.layer_0_inventory.interesting_assets = _dedupe(kb.layer_0_inventory.interesting_assets + patch.firmware_structure.interesting_assets)
    if patch.external_entries:
        kb.layer_1_surface.external_entries = _merge_by_id(kb.layer_1_surface.external_entries, patch.external_entries)
    if patch.vulnerability_points:
        kb.layer_4_vulnerability.vulnerability_points = _merge_by_id(kb.layer_4_vulnerability.vulnerability_points, patch.vulnerability_points)
    if patch.confirmed_findings:
        kb.layer_4_vulnerability.confirmed_findings = _merge_by_id(kb.layer_4_vulnerability.confirmed_findings, patch.confirmed_findings)
    if patch.protocol_facts:
        kb.layer_1_surface.protocol_facts = _merge_by_id(kb.layer_1_surface.protocol_facts, patch.protocol_facts)
    if patch.connectivity_facts:
        kb.layer_2_connectivity.connectivity_facts = _merge_by_id(kb.layer_2_connectivity.connectivity_facts, patch.connectivity_facts)
    if patch.handoff_facts:
        kb.layer_2_connectivity.handoff_facts = _merge_by_id(kb.layer_2_connectivity.handoff_facts, patch.handoff_facts)
    if patch.dataflow_facts:
        kb.layer_3_dataflow.dataflow_facts = _merge_by_id(kb.layer_3_dataflow.dataflow_facts, patch.dataflow_facts)
    if patch.vulnerability_effects:
        kb.layer_4_vulnerability.vulnerability_effects = _merge_by_id(kb.layer_4_vulnerability.vulnerability_effects, patch.vulnerability_effects)
    if patch.decision_events:
        kb.layer_5_agent_memory.decision_events.extend(patch.decision_events)
    if patch.agent_observations:
        kb.layer_5_agent_memory.observations.extend(patch.agent_observations[-200:])
        kb.layer_5_agent_memory.observations = kb.layer_5_agent_memory.observations[-1000:]


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _dedupe_values(values: list[Any]) -> list[Any]:
    deduped: list[Any] = []
    seen: set[str] = set()
    for value in values:
        key = value.model_dump_json() if isinstance(value, BaseModel) else repr(value)
        if key not in seen:
            seen.add(key)
            deduped.append(value)
    return deduped


def _merge_by_id(existing: list[KnowledgeModel], updates: list[KnowledgeModel]) -> list[KnowledgeModel]:
    merged = {str(item.id): item for item in existing}
    for item in updates:
        key = str(item.id)
        if key in merged:
            item = _merge_model(merged[key], item)
        merged[key] = item
    return list(merged.values())


def _merge_model(existing: KnowledgeModel, update: KnowledgeModel) -> KnowledgeModel:
    values = existing.model_dump()
    for field in update.model_fields_set:
        update_value = getattr(update, field)
        existing_value = getattr(existing, field, None)
        if isinstance(update_value, list) and isinstance(existing_value, list):
            values[field] = _dedupe_values(existing_value + update_value)
        elif isinstance(update_value, dict) and isinstance(existing_value, dict):
            values[field] = {**existing_value, **update_value}
        else:
            values[field] = update_value
    return type(existing).model_validate(values)
