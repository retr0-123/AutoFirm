from __future__ import annotations

from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import (
    ConfirmedFindingKnowledge,
    ConnectivityFact,
    DataflowFact,
    EvidenceDecisionEvent,
    ExternalEntryKnowledge,
    HandoffFact,
    ProtocolFact,
    VulnerabilityEffect,
    VulnerabilityPointKnowledge,
)
from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers, stable_record_id


PROVENANCE_KEYS = (
    "run_id",
    "task_id",
    "agent_id",
    "agent_name",
    "parent_agent_id",
    "agent_log_dir",
    "stage",
    "file_path",
)
LIFECYCLE_STATUSES = {"proposed", "supported", "contradicted", "rejected", "superseded"}
ROLE_RECORD_MODELS = {
    "external_entry": ExternalEntryKnowledge,
    "protocol_fact": ProtocolFact,
    "connectivity_fact": ConnectivityFact,
    "handoff_fact": HandoffFact,
    "dataflow_fact": DataflowFact,
    "vulnerability_point": VulnerabilityPointKnowledge,
    "confirmed_finding": ConfirmedFindingKnowledge,
    "vulnerability_effect": VulnerabilityEffect,
}


def layered_records_from_finding(finding: dict[str, Any]) -> list[dict[str, Any]]:
    enriched = ensure_finding_identifiers(finding)
    records = [_agent_observation_record(enriched)]
    explicit_records = _explicit_role_records(enriched)
    if explicit_records is not None:
        records.extend(explicit_records)
    else:
        records.extend(record.model_dump(mode="json") | {"record_type": "handoff_fact"} for record in _handoffs(enriched))
        records.extend(record.model_dump(mode="json") | {"record_type": "dataflow_fact"} for record in _dataflows(enriched))
        records.extend(record.model_dump(mode="json") | {"record_type": "vulnerability_effect"} for record in _vulnerability_effects(enriched))
    records.extend(record.model_dump(mode="json") | {"record_type": "evidence_decision"} for record in _decision_events(enriched))
    return records


def layered_models_from_finding(finding: dict[str, Any]) -> dict[str, list[Any]]:
    finding = ensure_finding_identifiers(finding)
    return {
        "handoffs": _handoffs(finding),
        "dataflows": _dataflows(finding),
        "vulnerability_effects": _vulnerability_effects(finding),
        "decision_events": _decision_events(finding),
    }


def _agent_observation_record(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "record_type": "agent_observation",
        "kind": "firmhive_finding",
        "record": finding,
        **_evidence_metadata(finding, "agent_observation"),
    }


def _explicit_role_records(finding: dict[str, Any]) -> list[dict[str, Any]] | None:
    raw_records = finding.get("role_records")
    if raw_records is None:
        return None
    if not isinstance(raw_records, list):
        raise ValueError("role_records must be a list")
    records: list[dict[str, Any]] = []
    for index, raw_record in enumerate(raw_records, start=1):
        if not isinstance(raw_record, dict):
            raise ValueError("each role_records item must be an object")
        record_type = str(raw_record.get("record_type") or "")
        model_class = ROLE_RECORD_MODELS.get(record_type)
        if model_class is None:
            raise ValueError(f"unsupported role record type: {record_type or '<missing>'}")
        values = {
            **raw_record,
            **_evidence_metadata(
                finding,
                record_type,
                [index, raw_record.get("id")],
                role_source="explicit",
            ),
        }
        records.append(model_class.model_validate(values).model_dump(mode="json") | {"record_type": record_type})
    return records


def _handoffs(finding: dict[str, Any]) -> list[HandoffFact]:
    target = _record_file_path(finding)
    finding_id = _finding_id(finding)
    evidence = _record_evidence(finding)
    return [
        HandoffFact(
            id=f"raw-handoff-{finding_id}-{index}",
            source=source,
            target=target,
            channel=_handoff_channel(finding),
            source_kind=_path_kind(source),
            target_kind=_path_kind(target),
            confidence=_record_confidence(finding),
            evidence=evidence,
            **_evidence_metadata(
                finding,
                "handoff_fact",
                index,
                role_source="heuristic",
                derivation_rule="link_identifier_path_to_finding_path",
            ),
        )
        for index, source in enumerate(_linked_paths(finding), start=1)
        if source != target
    ]


def _dataflows(finding: dict[str, Any]) -> list[DataflowFact]:
    target = _record_file_path(finding)
    finding_id = _finding_id(finding)
    evidence = _record_evidence(finding)
    return [
        DataflowFact(
            id=f"raw-dataflow-{finding_id}-{index}",
            source={"file": source},
            sink={"file": target, "operation": _sink_operation(finding)},
            confidence=_record_confidence(finding),
            evidence=evidence,
            **_evidence_metadata(
                finding,
                "dataflow_fact",
                index,
                role_source="heuristic",
                derivation_rule="link_identifier_path_to_finding_path",
            ),
        )
        for index, source in enumerate(_linked_paths(finding), start=1)
        if source != target
    ]


def _vulnerability_effects(finding: dict[str, Any]) -> list[VulnerabilityEffect]:
    finding_id = _finding_id(finding)
    return [VulnerabilityEffect(
        id=f"raw-effect-{finding_id}",
        finding_id=finding_id,
        effect=str(finding.get("description") or finding.get("notes") or finding.get("name") or "FirmHive finding"),
        evidence=_record_evidence(finding),
        confidence=_record_confidence(finding),
        **_evidence_metadata(
            finding,
            "vulnerability_effect",
            role_source="heuristic",
            derivation_rule="finding_description_as_effect",
        ),
    )]


def _decision_events(finding: dict[str, Any]) -> list[EvidenceDecisionEvent]:
    subject_record_id = stable_record_id("agent_observation", finding)
    relationships = (
        ("support", _reference_values(finding, "supports")),
        ("refute", _reference_values(finding, "refutes")),
        ("supersede", _reference_values(finding, "supersedes")),
    )
    events = [
        _decision_event(finding, subject_record_id, decision, related)
        for decision, related in relationships
        if related
    ]
    if _evidence_status(finding) == "rejected":
        events.append(_decision_event(finding, subject_record_id, "reject", []))
    return events


def _decision_event(
    finding: dict[str, Any],
    subject_record_id: str,
    decision: str,
    related_record_ids: list[str],
) -> EvidenceDecisionEvent:
    event_id = stable_record_id("evidence_decision", finding, [decision, related_record_ids])
    return EvidenceDecisionEvent(
        id=event_id,
        record_id=event_id,
        subject_record_id=subject_record_id,
        decision=decision,
        related_record_ids=related_record_ids,
        reason=str(finding.get("notes") or finding.get("description") or "") or None,
        **_evidence_metadata(finding, "evidence_decision", [decision, related_record_ids], include_record_id=False),
    )


def _record_file_path(record: dict[str, Any]) -> str:
    value = record.get("file_path") or record.get("location") or "unknown"
    return str(value).split(":", 1)[0]


def _linked_paths(record: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for value in record.get("link_identifiers") or []:
        if isinstance(value, str) and _looks_like_path(value):
            paths.append(value.split(":", 1)[0])
    return list(dict.fromkeys(paths))


def _looks_like_path(value: str) -> bool:
    return "/" in value or value.startswith(".")


def _record_evidence(record: dict[str, Any]) -> list[str]:
    return [
        str(value)
        for value in (record.get("location"), record.get("description"), record.get("code_snippet"), record.get("notes"))
        if value
    ]


def _record_confidence(record: dict[str, Any]) -> str:
    try:
        score = float(record.get("confidence") or record.get("risk_score") or 0)
    except (TypeError, ValueError):
        return "medium"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _handoff_channel(record: dict[str, Any]) -> str:
    text = _record_text(record).lower()
    if "uci" in text or "/etc/config" in text:
        return "config"
    if "luci" in text or "lua" in text:
        return "lua"
    if "init.d" in text or "service" in text:
        return "service"
    return "unknown"


def _path_kind(path: str) -> str:
    if "/etc/config" in path:
        return "config"
    if "init.d" in path:
        return "service_script"
    if path.endswith(".lua") or "/lua/" in path:
        return "lua"
    return "file"


def _sink_operation(record: dict[str, Any]) -> str:
    text = _record_text(record).lower()
    for token in ("os.execute", "system", "exec"):
        if token in text:
            return token
    return "unknown"


def _record_text(record: dict[str, Any]) -> str:
    return "\n".join(str(value) for value in record.values())


def _finding_id(record: dict[str, Any]) -> str:
    return str(record.get("source_finding_id") or record.get("id") or record.get("name") or record["candidate_id"])


def _evidence_metadata(
    record: dict[str, Any],
    record_type: str,
    discriminator: object | None = None,
    *,
    include_record_id: bool = True,
    role_source: str | None = None,
    derivation_rule: str | None = None,
) -> dict[str, Any]:
    enriched = ensure_finding_identifiers(record)
    metadata: dict[str, Any] = {
        "candidate_id": enriched["candidate_id"],
        "chain_id": enriched["chain_id"],
        "source_finding_id": enriched["source_finding_id"],
        "supports": _reference_values(enriched, "supports"),
        "refutes": _reference_values(enriched, "refutes"),
        "supersedes": _reference_values(enriched, "supersedes"),
        "evidence_status": _evidence_status(enriched),
        "role_source": role_source,
        "derivation_rule": derivation_rule,
        **_provenance(enriched),
    }
    if include_record_id:
        metadata["record_id"] = stable_record_id(record_type, enriched, discriminator)
    return metadata


def _reference_values(record: dict[str, Any], key: str) -> list[str]:
    values = record.get(key) or []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return []
    return list(dict.fromkeys(str(value) for value in values if str(value).strip()))


def _evidence_status(record: dict[str, Any]) -> str:
    status = str(record.get("evidence_status") or "proposed").lower()
    return status if status in LIFECYCLE_STATUSES else "proposed"


def _provenance(record: dict[str, Any]) -> dict[str, Any]:
    return {key: record[key] for key in PROVENANCE_KEYS if record.get(key)}
