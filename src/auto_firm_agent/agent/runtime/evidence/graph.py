from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from auto_firm_agent.agent_core.firmware.tools.kb_records import source_finding_record
from auto_firm_agent.agent.runtime.evidence.schema import EvidenceEdge, EvidenceFragment, EvidenceGraph


ROLE_KINDS = {
    "external_entry": "source",
    "protocol_fact": "source",
    "connectivity_fact": "route",
    "handoff_fact": "handoff",
    "dataflow_fact": "route",
    "vulnerability_point": "sink",
    "confirmed_finding": "impact",
    "vulnerability_effect": "impact",
}
SOURCE_MARKERS = (
    "attacker-controlled",
    "attacker controlled",
    "http",
    "cgi",
    "formvalue",
    "query_string",
    "post ",
    "upload",
    "remote ",
    "network",
)
GUARD_MARKERS = ("auth", "login", "session", "csrf", "signature", "validation", "permission")


def build_evidence_graph(records: Iterable[dict[str, Any]]) -> EvidenceGraph:
    fragments: list[EvidenceFragment] = []
    edges: list[EvidenceEdge] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        record_type = str(record.get("record_type") or "")
        nested_finding = source_finding_record(record)
        if record_type in ROLE_KINDS:
            fragments.append(_role_fragment(record, record_type))
            edges.extend(_role_edges(record, record_type))
        elif nested_finding:
            fragments.extend(_candidate_fragments(record, nested_finding))
            edges.extend(_candidate_edges(record, nested_finding))
    return EvidenceGraph(
        fragments=list(_dedupe_fragments(fragments)),
        edges=_dedupe_edges(edges),
    )


def _candidate_fragments(record: dict[str, Any], finding: dict[str, Any]) -> list[EvidenceFragment]:
    artifact = _artifact_from_record(finding)
    claim = _claim_from_record(finding)
    metadata = _metadata(record, finding)
    fragments = [
        _fragment("sink", claim, artifact, finding, metadata),
        _fragment("impact", claim, artifact, finding, metadata),
    ]
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("description", "notes", "name", "location", "code_snippet")
    ).lower()
    if _contains_marker(text, SOURCE_MARKERS):
        fragments.append(_fragment("source", claim, artifact, finding, metadata))
    if _contains_marker(text, GUARD_MARKERS):
        fragments.append(_fragment("guard", claim, artifact, finding, metadata))
    return fragments


def _role_fragment(record: dict[str, Any], record_type: str) -> EvidenceFragment:
    nested = record.get("record") if isinstance(record.get("record"), dict) else record.get("finding")
    source = nested if isinstance(nested, dict) else record
    artifact = _artifact_from_role(record, source)
    claim = _claim_from_role(record, source, record_type)
    return _fragment(ROLE_KINDS[record_type], claim, artifact, source, _metadata(record, source))


def _fragment(
    kind: str,
    claim: str,
    artifact: str,
    finding: dict[str, Any],
    metadata: dict[str, Any],
) -> EvidenceFragment:
    identifiers = _identifiers(finding)
    identity = {
        "kind": kind,
        "claim": claim,
        "artifact": artifact,
        "identifiers": identifiers,
        "producer_record_id": metadata.get("producer_record_id"),
    }
    return EvidenceFragment(
        fragment_id="frag-" + _digest(identity),
        kind=kind,
        claim=claim,
        artifact=artifact,
        lines=_lines(str(finding.get("location") or "")),
        quote=_quote(finding),
        identifiers=identifiers,
        candidate_ids=metadata["candidate_ids"],
        chain_ids=metadata["chain_ids"],
        producer_record_id=metadata.get("producer_record_id"),
        provenance=metadata["provenance"],
    )


def _candidate_edges(record: dict[str, Any], finding: dict[str, Any]) -> list[EvidenceEdge]:
    target = _artifact_from_record(finding)
    metadata = _metadata(record, finding)
    edges: list[EvidenceEdge] = []
    for identifier in _identifiers(finding):
        if _looks_like_path(identifier) and identifier != target:
            source = _normalize_artifact(identifier)
            edges.append(_edge(source, target, "linked_artifact", target, metadata))
    return edges


def _role_edges(record: dict[str, Any], record_type: str) -> list[EvidenceEdge]:
    source = str(record.get("source") or record.get("endpoint") or record.get("asset") or "")
    target = str(record.get("target") or "")
    if record_type == "dataflow_fact":
        source = str((record.get("source") or {}).get("file") or source)
        target = str((record.get("sink") or {}).get("file") or target)
    if not source or not target:
        return []
    metadata = _metadata(record, record)
    relation = record_type.removesuffix("_fact")
    return [_edge(_normalize_artifact(source), _normalize_artifact(target), relation, _normalize_artifact(target), metadata)]


def _edge(
    source: str,
    target: str,
    relation: str,
    artifact: str,
    metadata: dict[str, Any],
) -> EvidenceEdge:
    identity = {"source": source, "target": target, "relation": relation, **metadata}
    return EvidenceEdge(
        edge_id="edge-" + _digest(identity),
        source=source,
        target=target,
        relation=relation,
        artifact=artifact,
        candidate_ids=metadata["candidate_ids"],
        confidence=str(metadata.get("confidence") or "medium"),
    )


def _metadata(record: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    candidate_ids = [str(value) for value in (record.get("candidate_id"), finding.get("candidate_id")) if value]
    chain_ids = [str(value) for value in (record.get("chain_id"), finding.get("chain_id")) if value]
    return {
        "candidate_ids": list(dict.fromkeys(candidate_ids)),
        "chain_ids": list(dict.fromkeys(chain_ids)),
        "producer_record_id": str(record.get("record_id") or "") or None,
        "provenance": {
            key: record.get(key)
            for key in ("run_id", "agent_id", "agent_name", "stage", "file_path")
            if record.get(key) is not None
        },
    }


def _claim_from_record(finding: dict[str, Any]) -> str:
    return str(finding.get("description") or finding.get("name") or "FirmHive evidence")


def _claim_from_role(record: dict[str, Any], source: dict[str, Any], record_type: str) -> str:
    if record_type == "vulnerability_effect":
        return str(record.get("effect") or source.get("description") or "Vulnerability effect")
    if record_type == "external_entry":
        return str(record.get("handler") or source.get("description") or "External entry")
    return str(source.get("description") or record.get("relation") or record_type)


def _artifact_from_record(finding: dict[str, Any]) -> str:
    value = finding.get("file_path") or finding.get("location") or finding.get("affected_files") or "unknown"
    if isinstance(value, list) and value:
        value = value[0]
    return _normalize_artifact(str(value))


def _artifact_from_role(record: dict[str, Any], source: dict[str, Any]) -> str:
    value = (
        (record.get("sink") or {}).get("file")
        if isinstance(record.get("sink"), dict)
        else None
    )
    value = value or record.get("target") or record.get("asset") or record.get("file_path") or source.get("file_path")
    return _normalize_artifact(str(value or "unknown"))


def _normalize_artifact(value: str) -> str:
    token = value.split(":", 1)[0]
    token = re.split(r"\s+\(|;", token, maxsplit=1)[0].strip()
    return token or "unknown"


def _lines(location: str) -> str | None:
    match = re.search(r"(\d+\s*-\s*\d+|\d+)", location)
    return match.group(1).replace(" ", "") if match else None


def _quote(finding: dict[str, Any]) -> str | None:
    value = finding.get("code_snippet") or finding.get("evidence")
    if isinstance(value, list):
        return "\n".join(str(item) for item in value) if value else None
    return str(value) if value else None


def _identifiers(finding: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for key in ("link_identifiers", "identifiers"):
        value = finding.get(key)
        if isinstance(value, list):
            values.extend(str(item) for item in value)
        elif value:
            values.append(str(value))
    return list(dict.fromkeys(value for value in values if value))


def _looks_like_path(value: str) -> bool:
    return "/" in value or value.startswith(".")


def _contains_marker(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)


def _dedupe_fragments(fragments: list[EvidenceFragment]) -> list[EvidenceFragment]:
    return list({fragment.fragment_id: fragment for fragment in fragments}.values())


def _dedupe_edges(edges: list[EvidenceEdge]) -> list[EvidenceEdge]:
    return list({edge.edge_id: edge for edge in edges}.values())


def _digest(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]
