from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from auto_firm_agent.agent.knowledge.identity import estimated_record_tokens, record_identity

if TYPE_CHECKING:
    from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase


class FirmKbQueryAgent:
    def __init__(self, kb: FirmKnowledgeBase) -> None:
        self.kb = kb

    def query(
        self,
        paths: list[Path] | None = None,
        finding_ids: list[str] | None = None,
        agent_context: dict[str, Any] | None = None,
        top_k: int | None = None,
        token_budget: int | None = None,
    ) -> dict[str, Any]:
        return query_firm_kb(
            self.kb,
            paths=paths,
            finding_ids=finding_ids,
            agent_context=agent_context,
            top_k=top_k,
            token_budget=token_budget,
        )


def query_firm_kb(
    kb: FirmKnowledgeBase,
    paths: list[Path] | None = None,
    finding_ids: list[str] | None = None,
    agent_context: dict[str, Any] | None = None,
    top_k: int | None = None,
    token_budget: int | None = None,
) -> dict[str, Any]:
    path_values = _path_values(paths or [])
    finding_values = set(finding_ids or [])
    result: dict[str, Any] = {
        "firmware_structure": kb.firmware_structure.model_dump(mode="json"),
        "external_entries": [
            entry.model_dump(mode="json")
            for entry in kb.layer_1_surface.external_entries
            if _matches_text(path_values, entry.asset, entry.handler, *entry.reachable_from, *entry.evidence)
        ],
        "protocol_facts": [
            fact.model_dump(mode="json")
            for fact in kb.layer_1_surface.protocol_facts
            if _matches_text(path_values, fact.endpoint, *fact.evidence)
        ],
        "connectivity_facts": [
            fact.model_dump(mode="json")
            for fact in kb.layer_2_connectivity.connectivity_facts
            if _matches_text(path_values, fact.source, fact.target, *fact.evidence)
        ],
        "handoff_facts": [
            fact.model_dump(mode="json")
            for fact in kb.layer_2_connectivity.handoff_facts
            if not path_values or _matches_text(path_values, fact.source, fact.target, *fact.evidence)
        ],
        "dataflow_facts": [
            fact.model_dump(mode="json")
            for fact in kb.layer_3_dataflow.dataflow_facts
            if not path_values
            or _matches_mapping(path_values, fact.source)
            or _matches_mapping(path_values, fact.sink)
            or any(_matches_mapping(path_values, item) for item in fact.via)
        ],
        "vulnerability_points": [
            point.model_dump(mode="json")
            for point in kb.layer_4_vulnerability.vulnerability_points
            if not finding_values or any(ref in finding_values for ref in [point.id, *point.source_refs, *point.sink_refs])
        ],
        "confirmed_findings": [
            finding.model_dump(mode="json")
            for finding in kb.layer_4_vulnerability.confirmed_findings
            if not finding_values or finding.id in finding_values or any(ref in finding_values for ref in finding.vulnerability_refs)
        ],
        "vulnerability_effects": [
            effect.model_dump(mode="json")
            for effect in kb.layer_4_vulnerability.vulnerability_effects
            if not finding_values or effect.finding_id in finding_values or effect.id in finding_values
        ],
        "decision_events": [
            event.model_dump(mode="json")
            for event in kb.layer_5_agent_memory.decision_events
            if not path_values or _matches_text(path_values, event.file_path, event.reason)
        ],
        "agent_observations": [
            observation
            for observation in kb.layer_5_agent_memory.observations
            if not path_values or _matches_observation(path_values, observation)
        ],
    }
    category_metadata: dict[str, dict[str, Any]] = {}
    for category, records in tuple(result.items()):
        if not isinstance(records, list):
            continue
        selected, metadata = retrieve_records(
            records,
            agent_context=agent_context,
            top_k=top_k,
            token_budget=token_budget,
        )
        result[category] = selected
        category_metadata[category] = metadata
    result["retrieval"] = {
        "ordering": AGENT_RELATION_ORDERING,
        "scope": "per_layer",
        "top_k": top_k,
        "token_budget": token_budget,
        "categories": category_metadata,
    }
    return result


AGENT_RELATION_ORDERING = "parent, direct_child, sibling, self, unrelated; ties preserve append order"


def retrieve_records(
    records: list[dict[str, Any]],
    *,
    agent_context: dict[str, Any] | None,
    top_k: int | None = None,
    token_budget: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Rank a deterministic prefix, then apply optional count and estimated-token limits."""
    ranked = sorted(
        enumerate(records),
        key=lambda item: (_agent_relation(item[1], agent_context)[0], item[0]),
    )
    count_limit = len(ranked) if top_k is None else max(0, int(top_k))
    budget_limit = None if token_budget is None else max(0, int(token_budget))
    selected: list[dict[str, Any]] = []
    ranked_metadata: list[dict[str, Any]] = []
    estimated_tokens = 0
    truncated_by: list[str] = []
    for _, record in ranked:
        if len(selected) >= count_limit:
            truncated_by.append("top_k")
            break
        token_count = estimated_record_tokens(record)
        if budget_limit is not None and estimated_tokens + token_count > budget_limit:
            truncated_by.append("token_budget")
            break
        relation_priority, relation = _agent_relation(record, agent_context)
        selected.append(record)
        estimated_tokens += token_count
        ranked_metadata.append({
            "rank": len(selected),
            "record_id": record_identity(record),
            "agent_relation": relation,
            "relation_priority": relation_priority,
            "estimated_tokens": token_count,
        })
    return selected, {
        "ordering": AGENT_RELATION_ORDERING,
        "available_count": len(records),
        "returned_count": len(selected),
        "top_k": top_k,
        "token_budget": token_budget,
        "estimated_tokens": estimated_tokens,
        "truncated": len(selected) < len(records),
        "truncated_by": list(dict.fromkeys(truncated_by)),
        "records": ranked_metadata,
    }


def rank_records_by_agent_relation(
    records: list[dict[str, Any]],
    agent_context: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    ranked, _ = retrieve_records(records, agent_context=agent_context)
    return ranked


def _agent_relation(record: dict[str, Any], agent_context: dict[str, Any] | None) -> tuple[int, str]:
    if not agent_context:
        return 0, "unranked"
    current_agent_id = agent_context.get("agent_id")
    parent_agent_id = agent_context.get("parent_agent_id")
    record_agent_id = _record_value(record, "agent_id")
    record_parent_id = _record_value(record, "parent_agent_id")
    if parent_agent_id and record_agent_id == parent_agent_id:
        return 0, "parent"
    if current_agent_id and record_parent_id == current_agent_id:
        return 1, "direct_child"
    if parent_agent_id and record_parent_id == parent_agent_id and record_agent_id != current_agent_id:
        return 2, "sibling"
    if current_agent_id and record_agent_id == current_agent_id:
        return 3, "self"
    return 4, "unrelated"


def _record_value(record: dict[str, Any], key: str) -> object:
    if record.get(key) is not None:
        return record[key]
    for nested_key in ("record", "finding"):
        nested = record.get(nested_key)
        if isinstance(nested, dict) and nested.get(key) is not None:
            return nested[key]
    return None


def _path_values(paths: list[Path]) -> set[str]:
    values: set[str] = set()
    for path in paths:
        text = path.as_posix()
        values.add(text)
        values.add(text.lstrip("/"))
    return values


def _matches_mapping(path_values: set[str], value: dict[str, Any]) -> bool:
    return _matches_text(path_values, *(str(item) for item in value.values()))


def _matches_observation(path_values: set[str], observation: dict[str, Any]) -> bool:
    return _matches_text(path_values, str(observation))


def _matches_text(path_values: set[str], *values: str | None) -> bool:
    if not path_values:
        return True
    text = "\n".join(value or "" for value in values)
    return any(path in text for path in path_values)
