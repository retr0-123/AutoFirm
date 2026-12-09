from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from auto_firm_agent.agent.runtime.evidence.schema import EvidenceFragment, EvidenceGraph
from auto_firm_agent.agent.runtime.hypotheses.schema import Hypothesis


@dataclass(frozen=True)
class HypothesisConsolidation:
    hypotheses: list[Hypothesis]
    fragment_count: int
    source_candidate_count: int
    merged_candidate_count: int


def consolidate_hypotheses(graph: EvidenceGraph) -> HypothesisConsolidation:
    groups = _candidate_groups(graph.fragments)
    grouped: dict[str, list[EvidenceFragment]] = {}
    for candidate_id, fragments in groups.items():
        sink = _first(fragments, "sink")
        claim = sink.claim if sink is not None else _first_claim(fragments)
        artifact = sink.artifact if sink is not None else _first_artifact(fragments)
        vulnerability_type = _vulnerability_type(claim)
        impact_class = _impact_class(claim)
        key = _dedup_key(artifact, vulnerability_type)
        grouped.setdefault(key, []).extend(fragments)
        grouped[key].append(EvidenceFragment(
            fragment_id=f"candidate-{candidate_id}",
            kind="sink",
            claim=candidate_id,
            artifact=artifact,
            candidate_ids=[candidate_id],
        ))

    hypotheses: list[Hypothesis] = []
    for key, fragments in grouped.items():
        fragments = _dedupe_fragments(fragments)
        candidate_ids = _values(fragments, "candidate_ids")
        sink = _first(fragments, "sink")
        claim = sink.claim if sink is not None else _first_claim(fragments)
        artifact = sink.artifact if sink is not None else _first_artifact(fragments)
        source_ids = [fragment.fragment_id for fragment in fragments if fragment.kind == "source"]
        route_ids = [
            fragment.fragment_id
            for fragment in fragments
            if fragment.kind in {"route", "handoff"}
        ]
        sink_ids = [fragment.fragment_id for fragment in fragments if fragment.kind == "sink"]
        impact_ids = [fragment.fragment_id for fragment in fragments if fragment.kind == "impact"]
        guard_ids = [fragment.fragment_id for fragment in fragments if fragment.kind == "guard"]
        route_edge_ids = [
            edge.edge_id
            for edge in graph.edges
            if set(edge.candidate_ids) & set(candidate_ids)
        ]
        route_ids.extend(route_edge_ids)
        missing = _missing_evidence(source_ids, route_ids, sink_ids, impact_ids)
        hypotheses.append(Hypothesis(
            hypothesis_id="hyp-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:20],
            claim=claim,
            artifact=artifact,
            vulnerability_type=_vulnerability_type(claim),
            impact_class=_impact_class(claim),
            dedup_key=key,
            candidate_ids=candidate_ids,
            chain_ids=_values(fragments, "chain_ids"),
            source_fragment_ids=source_ids,
            route_fragment_ids=route_ids,
            sink_fragment_ids=sink_ids,
            impact_fragment_ids=impact_ids,
            guard_fragment_ids=guard_ids,
            missing_evidence=missing,
        ))
    hypotheses.sort(key=lambda hypothesis: hypothesis.hypothesis_id)
    source_count = len(groups)
    merged_count = sum(len(hypothesis.candidate_ids) for hypothesis in hypotheses)
    return HypothesisConsolidation(
        hypotheses=hypotheses,
        fragment_count=graph.fragment_count,
        source_candidate_count=source_count,
        merged_candidate_count=merged_count,
    )


def _candidate_groups(fragments: list[EvidenceFragment]) -> dict[str, list[EvidenceFragment]]:
    groups: dict[str, list[EvidenceFragment]] = defaultdict(list)
    for fragment in fragments:
        identities = fragment.candidate_ids or ([fragment.producer_record_id] if fragment.producer_record_id else [])
        if not identities:
            identities = [fragment.fragment_id]
        for identity in identities:
            groups[identity].append(fragment)
    return dict(groups)


def _dedup_key(artifact: str, vulnerability_type: str) -> str:
    return json.dumps(
        {
            "artifact": _normalize_key(artifact),
            "vulnerability_type": _normalize_key(vulnerability_type),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _missing_evidence(
    source_ids: list[str],
    route_ids: list[str],
    sink_ids: list[str],
    impact_ids: list[str],
) -> list[str]:
    missing: list[str] = []
    if not source_ids:
        missing.append("source_controlled")
    if not sink_ids:
        missing.append("sink_artifact")
    if source_ids and sink_ids and not route_ids:
        missing.append("route_from_source_to_sink")
    if not impact_ids:
        missing.append("security_impact")
    return missing


def _first(fragments: list[EvidenceFragment], kind: str) -> EvidenceFragment | None:
    return next((fragment for fragment in fragments if fragment.kind == kind), None)


def _first_claim(fragments: list[EvidenceFragment]) -> str:
    return fragments[0].claim if fragments else "FirmHive hypothesis"


def _first_artifact(fragments: list[EvidenceFragment]) -> str:
    return fragments[0].artifact if fragments else "unknown"


def _values(fragments: list[EvidenceFragment], field: str) -> list[str]:
    values: list[str] = []
    for fragment in fragments:
        values.extend(str(value) for value in getattr(fragment, field) if value)
    return list(dict.fromkeys(value for value in values if value))


def _dedupe_fragments(fragments: list[EvidenceFragment]) -> list[EvidenceFragment]:
    return list({fragment.fragment_id: fragment for fragment in fragments}.values())


def _vulnerability_type(claim: str) -> str:
    text = claim.lower()
    if any(marker in text for marker in ("command", "exec", "rce", "shell")):
        return "command_injection"
    if any(marker in text for marker in ("credential", "private key", "password")):
        return "credential_exposure"
    if "upload" in text or "file write" in text:
        return "unrestricted_upload"
    if "config" in text:
        return "configuration_weakness"
    if "auth" in text or "unauthorized" in text:
        return "unauthorized_access"
    if "path" in text and ("traversal" in text or "write" in text):
        return "path_traversal"
    if "disclosure" in text or "info" in text:
        return "info_disclosure"
    return "security_effect"


def _impact_class(claim: str) -> str:
    text = claim.lower()
    if "command execution" in text or "rce" in text or "shell" in text:
        return "code_execution"
    if "credential" in text or "password" in text or "private key" in text:
        return "credential_exposure"
    if "config" in text and ("overwrite" in text or "restore" in text):
        return "configuration_integrity"
    if "upload" in text or "file write" in text:
        return "file_integrity"
    if "disclosure" in text or "leak" in text:
        return "information_disclosure"
    if "authorization" in text or "unauthorized" in text:
        return "access_control"
    return "security_effect"


def _normalize_key(value: str) -> str:
    return "".join(character.lower() if character.isalnum() else "_" for character in value).strip("_")
