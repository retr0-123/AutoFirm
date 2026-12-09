from __future__ import annotations

import json
import os
import re
from typing import Any

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers
from auto_firm_agent.agent.runtime.evidence.graph import build_evidence_graph
from auto_firm_agent.agent.runtime.hypotheses.consolidator import consolidate_hypotheses
from auto_firm_agent.agent.runtime.hypotheses.gap_queue import build_gap_queue
from auto_firm_agent.agent.runtime.hypotheses.solver import DeterministicGapSolver
from auto_firm_agent.agent_core.firmware.tools.kb_records import source_finding_record


def hypothesis_verification_candidates(
    records: list[dict[str, Any]],
    output_dir: str,
    *,
    max_findings: int = 0,
) -> list[dict[str, Any]]:
    source_records = [
        finding
        for finding in (source_finding_record(record) for record in records)
        if _is_vulnerability_report(finding)
    ]
    graph = build_evidence_graph(records)
    consolidation = consolidate_hypotheses(graph)
    semantic_gaps = {
        hypothesis.hypothesis_id: _semantic_missing_evidence(hypothesis, source_records)
        for hypothesis in consolidation.hypotheses
    }
    hypotheses = [
        hypothesis.model_copy(update={
            "missing_evidence": sorted(set(hypothesis.missing_evidence) | set(semantic_gaps[hypothesis.hypothesis_id]))
        })
        for hypothesis in consolidation.hypotheses
    ]
    queue = build_gap_queue(hypotheses)
    hypotheses, gap_tasks = DeterministicGapSolver(graph).solve_queue(
        hypotheses,
        queue.tasks(),
    )
    hypotheses = [
        hypothesis.model_copy(update={
            "missing_evidence": sorted(set(hypothesis.missing_evidence) | set(semantic_gaps[hypothesis.hypothesis_id]))
        })
        for hypothesis in hypotheses
    ]
    records_by_candidate: dict[str, dict[str, Any]] = {}
    for finding in source_records:
        enriched = ensure_finding_identifiers(finding)
        records_by_candidate.setdefault(str(enriched["candidate_id"]), enriched)
    blocking_gaps = {
        "source_controlled",
        "sink_artifact",
        "security_impact",
        "semantic_source_uncertain",
        "semantic_chain_uncertain",
        "semantic_guard_uncertain",
        "semantic_impact_uncertain",
    }
    selected: list[dict[str, Any]] = []
    manifest: list[dict[str, Any]] = []
    for hypothesis in hypotheses:
        if set(hypothesis.missing_evidence) & blocking_gaps:
            continue
        candidate_id = next(
            (identity for identity in hypothesis.candidate_ids if identity in records_by_candidate),
            None,
        )
        if candidate_id is None:
            continue
        finding = dict(records_by_candidate[candidate_id])
        finding.update({
            "hypothesis_id": hypothesis.hypothesis_id,
            "merged_candidate_ids": hypothesis.candidate_ids,
            "missing_evidence": hypothesis.missing_evidence,
            "verification_scope": "hypothesis",
        })
        selected.append(finding)
        manifest.append({
            "hypothesis_id": hypothesis.hypothesis_id,
            "candidate_id": candidate_id,
            "merged_candidate_ids": hypothesis.candidate_ids,
            "artifact": hypothesis.artifact,
            "missing_evidence": hypothesis.missing_evidence,
        })
    if max_findings > 0:
        selected = selected[:max_findings]
        manifest = manifest[:max_findings]
    _write_jsonl(os.path.join(output_dir, "verification_input_manifest.jsonl"), manifest)
    _write_jsonl(
        os.path.join(output_dir, "verification_gap_queue.jsonl"),
        [task.model_dump(mode="json") for task in gap_tasks],
    )
    return selected


def _is_vulnerability_report(record: dict[str, Any]) -> bool:
    try:
        risk_score = float(record.get("risk_score", 0) or 0)
    except (TypeError, ValueError):
        return False
    text = " ".join(
        str(record.get(key) or "")
        for key in ("description", "notes", "name", "impact", "limitations")
    ).lower()
    informational_anchor_patterns = (
        r"\bnot itself a vulnerability\b",
        r"\b(?:entry-point|handoff|evidence|correlation|reachability) anchor\b",
        r"\bcontext catalog(?:u|ed|ued)\b",
        r"\bno (?:vulnerability|security impact|exploit path|auth bypass)"
        r".{0,80}\b(?:proven|established)\b",
    )
    is_informational_anchor = any(
        re.search(pattern, text, flags=re.IGNORECASE)
        for pattern in informational_anchor_patterns
    )
    return (
        risk_score > 0.5
        and not is_informational_anchor
        and bool(record.get("description") or record.get("name"))
    )


def _semantic_missing_evidence(hypothesis: Any, source_records: list[dict[str, Any]]) -> list[str]:
    records = [
        record
        for record in source_records
        if str(ensure_finding_identifiers(record).get("candidate_id")) in hypothesis.candidate_ids
    ]
    text = " ".join(
        " ".join(str(record.get(key) or "") for key in ("description", "notes", "name"))
        for record in records
    ).lower()
    missing: list[str] = []
    if _matches_any(text, (
        r"\bmissing chain\b",
        r"\bmissing chain segment\b",
        r"\bcannot be confirmed\b",
        r"\bnot yet identified\b",
        r"\brequires? further analysis\b",
        r"\bcorrelation candidate\b",
        r"\bcorrelation-grade\b",
        r"\bunconfirmed correlation candidate\b",
        r"\bfull attack chain cannot\b",
        r"\bchain(?: is| remains)? unproven\b",
        r"\bmissing prerequisites\b",
    )):
        missing.append("semantic_chain_uncertain")
    if _matches_any(text, (
        r"\bno concrete caller\b",
        r"\bcaller.{0,80}(?:unknown|not identified|not found)\b",
        r"\bentry point.{0,80}(?:unknown|not identified|not found)\b",
        r"\b(?:external or )?attacker-controlled input ever reaches\b",
        r"\battacker control.{0,80}(?:unknown|not confirmed)\b",
        r"\breachability.{0,80}(?:not confirmed|unknown)\b",
    )):
        missing.append("semantic_source_uncertain")
    if _matches_any(text, (
        r"\bauth(?:entication)? policy not evidenced\b",
        r"\bauth(?:entication)?(?: policy)?\b.{0,80}\b(?:not evidenced|not verified|unknown|unverified)\b",
        r"\bproof that\b.{0,120}\b(?:auth|authentication|pre-authentication)\b",
        r"\bpre-authentication\b.{0,80}(?:unknown|not established)\b",
        r"\bserver-level auth",
        r"\b(?:session|token|acl|authorization|authentication) boundary.{0,80}(?:unknown|not verified|not evidenced)\b",
    )):
        missing.append("semantic_guard_uncertain")
    if _matches_any(text, (
        r"\bimpact.{0,80}(?:unknown|not established)\b",
        r"\bsecurity effect.{0,80}(?:unknown|not established)\b",
        r"\bno evidence of (?:a concrete )?(?:security )?impact\b",
        r"\b(?:real|concrete) impact requires\b",
        r"\bconcrete (?:security )?(?:impact|effect|privilege escalation|command injection)"
        r".{0,100}(?:must be proven|is not established|none is claimed)\b",
    )):
        missing.append("semantic_impact_uncertain")
    return missing


def _matches_any(text: str, patterns: tuple[str, ...]) -> bool:
    return any(re.search(pattern, text, flags=re.IGNORECASE) for pattern in patterns)


def _write_jsonl(path: str, rows: list[dict[str, Any]]) -> None:
    try:
        with open(path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as error:
        print(f"Warning: failed to write {path}: {error}")
