from typing import Any

from pathlib import Path

from auto_firm_agent.agent.knowledge.query import FirmKbQueryAgent, retrieve_records
from auto_firm_agent.agent_core.firmware.tools.kb_record_builder import kb_from_records
from auto_firm_agent.agent_core.firmware.tools.kb_records import paths_for_query


def disabled_query_result(query_key: str, query_value: Any) -> dict[str, Any]:
    return _query_result("DisabledKnowledgeBase", query_key, query_value, 0, {})


def flat_query_result(query_key: str, query_value: Any, matched_records: list[dict[str, Any]]) -> dict[str, Any]:
    return _query_result("FlatMemoryQuery", query_key, query_value, len(matched_records), {"flat_records": matched_records})


def pkh_query_result(
    query_key: str,
    query_value: Any,
    matched_count: int,
    records: list[dict[str, Any]],
    retrieval: dict[str, Any],
) -> dict[str, Any]:
    return _query_result(
        "PkhStructuredQuery",
        query_key,
        query_value,
        matched_count,
        {"records": records, "retrieval": retrieval},
    )


def layered_query_result(
    query_key: str,
    query_value: Any,
    matched_count: int,
    payload: dict[str, Any],
) -> dict[str, Any]:
    return _query_result("FirmKbQueryAgent", query_key, query_value, matched_count, payload)


def layered_query_payload(
    firmware_root: Path,
    records: list[dict[str, Any]],
    query_key: str,
    query_value: Any,
    matched_records: list[dict[str, Any]],
    agent_context: dict[str, Any] | None = None,
    exposure: str = "compact",
    top_k: int | None = None,
    token_budget: int | None = None,
) -> dict[str, Any]:
    kb = kb_from_records(firmware_root, records)
    payload = FirmKbQueryAgent(kb).query(
        paths=paths_for_query(query_key, query_value, matched_records),
        finding_ids=[],
        agent_context=agent_context,
        top_k=top_k,
        token_budget=token_budget,
    )
    ordered_records, matching_metadata = retrieve_records(
        matched_records,
        agent_context=agent_context,
        top_k=top_k,
        token_budget=token_budget,
    )
    payload["retrieval"]["matching_records"] = matching_metadata
    if exposure == "full":
        payload["matching_records"] = ordered_records
        return payload

    payload["agent_observations"] = []
    payload["matching_records"] = [_compact_record(record) for record in ordered_records]
    return payload


def _query_result(
    query_agent: str,
    query_key: str,
    query_value: Any,
    matched_count: int,
    payload: dict[str, Any],
) -> dict[str, Any]:
    return {
        "query_agent": query_agent,
        "query": {"key": query_key, "value": query_value},
        "matched_count": matched_count,
        "payload": payload,
    }


def _compact_record(record: dict[str, Any]) -> dict[str, Any]:
    source = record.get("record")
    if not isinstance(source, dict):
        source = record.get("finding")
    if not isinstance(source, dict):
        source = record

    compact: dict[str, Any] = {}
    for key in (
        "record_type",
        "kind",
        "id",
        "file_path",
        "dir_path",
        "agent_id",
        "agent_name",
        "parent_agent_id",
        "record_id",
        "candidate_id",
        "chain_id",
        "source_finding_id",
        "supports",
        "refutes",
        "supersedes",
        "evidence_status",
        "role_source",
        "derivation_rule",
    ):
        if key in record:
            compact[key] = record[key]

    finding_id = source.get("id") or source.get("name") or record.get("source_finding_id")
    if finding_id:
        compact["finding_id"] = finding_id

    for key in ("title", "name", "location", "risk_score", "confidence", "effect"):
        if key in source:
            compact[key] = source[key]

    if "file_path" not in compact and source.get("file_path"):
        compact["file_path"] = source["file_path"]
    if "dir_path" not in compact and source.get("dir_path"):
        compact["dir_path"] = source["dir_path"]
    return compact
