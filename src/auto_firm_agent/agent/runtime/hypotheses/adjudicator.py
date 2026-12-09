from __future__ import annotations

from auto_firm_agent.agent.runtime.hypotheses.schema import (
    Hypothesis,
    SupportLevel,
    VerifierChecklist,
    VerifierVerdict,
)


def adjudicate(hypothesis: Hypothesis, verdict: VerifierVerdict) -> Hypothesis:
    if verdict.hypothesis_id != hypothesis.hypothesis_id:
        raise ValueError("verdict hypothesis_id does not match hypothesis")
    checklist = verdict.checklist
    status = _status(checklist)
    missing = sorted(set(verdict.missing_evidence) | {
        field
        for field, value in checklist.model_dump().items()
        if value == "unknown"
    })
    return hypothesis.model_copy(update={
        "status": status,
        "report_eligible": status in {"confirmed", "probable", "potential"},
        "missing_evidence": [] if status in {"confirmed", "rejected"} else missing,
    })


def _status(checklist: VerifierChecklist) -> str:
    if checklist.artifact_correct == "no":
        return "rejected"
    if checklist.source_controlled == "no" or checklist.chain_complete == "no":
        return "rejected"
    if checklist.security_impact == "no":
        return "rejected"
    if checklist.artifact_correct not in {"yes", "partial", "not_applicable"}:
        return "deferred"
    if checklist.source_controlled != "yes" or checklist.chain_complete != "yes":
        if checklist.security_impact in {"yes", "partial"}:
            return "potential"
        return "deferred"
    if checklist.security_impact == "yes":
        return "confirmed"
    if checklist.security_impact == "partial":
        return "probable"
    return "deferred"


def checklist_from_values(
    *,
    artifact_correct: SupportLevel,
    source_controlled: SupportLevel,
    chain_complete: SupportLevel,
    security_impact: SupportLevel,
) -> VerifierChecklist:
    return VerifierChecklist(
        artifact_correct=artifact_correct,
        source_controlled=source_controlled,
        chain_complete=chain_complete,
        security_impact=security_impact,
    )
