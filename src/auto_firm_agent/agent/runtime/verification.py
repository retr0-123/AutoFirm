import ast
import json
import re
from typing import Any

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers
from auto_firm_agent.analysis.models import Finding


def verification_payload(finding: Finding, verification_records: list[dict[str, Any]]) -> dict[str, Any]:
    record = _verification_for_finding(finding, verification_records)
    if record is None:
        return {}
    result = verification_result_for_finding(finding, record)
    status = verification_status(result)
    evidence = json.dumps(result, ensure_ascii=False) if isinstance(result, dict) else str(result)
    return {
        "finding_id": finding.id,
        "status": status,
        "evidence": [evidence],
        "source": "firmhive",
        "verification_kind": "internal_agent_confirmation",
        "independent_correctness": False,
    }


def verification_result_for_record(record: dict[str, Any], verification_records: list[dict[str, Any]]) -> object:
    verification = _verification_for_record(record, verification_records)
    if verification is None:
        embedded = record.get("verification_result")
        return embedded if isinstance(embedded, dict) else {}
    return _verification_result_for_source_record(record, verification)


def _verification_result_for_source_record(record: dict[str, Any], verification: dict[str, Any]) -> object:
    matched_index, task_finding = _matching_task_finding(record, verification.get("verification_task"))
    structured_results = _structured_verification_results(verification.get("verification_result"))
    expected_ids = _candidate_ids(record) | _candidate_ids(task_finding or {})
    for result in structured_results:
        result_ids = _explicit_candidate_ids(result)
        if expected_ids & result_ids:
            return result
        if not result_ids and matched_index is not None and result.get("index") == matched_index:
            return result
    if matched_index is None and len(structured_results) == 1:
        return structured_results[0]
    return _normalize_unstructured_verification_result(verification.get("verification_result") or "")


def finding_status(verification_status_value: str) -> str:
    if verification_status_value in {"confirmed", "probable", "rejected", "potential"}:
        return verification_status_value
    return "triage"


def finding_limitations(verification_status_value: str, verification_result: object, verified: bool) -> list[str]:
    if verified:
        return []
    reason = _verification_reason(verification_result)
    if verification_status_value in {
        "max_iterations",
        "technical_error",
        "format_error_budget_exceeded",
        "tool_usage_error_budget_exceeded",
    }:
        return [reason] if reason else [f"FirmHive verification ended with {verification_status_value}."]
    if verification_status_value == "rejected":
        return [reason] if reason else ["FirmHive verification rejected this finding."]
    if verification_status_value == "potential":
        return [reason] if reason else ["Potential vulnerability requires attacker-controlled reachability evidence before confirmation."]
    if verification_status_value == "probable":
        return [reason] if reason else ["Source-to-sink evidence is supported; security impact remains partial."]
    if reason:
        return [reason]
    return ["Finding requires FirmHive verification before confirmation."]


def verification_status(result: object) -> str:
    if isinstance(result, dict):
        if result.get("status") == "technical_error":
            return str(result.get("error_type") or "technical_error")
        status = str(result.get("status") or result.get("grade") or "").lower()
        if status == "triage" and result.get("vulnerability") is True:
            return "potential"
        if status in {"confirmed", "probable", "potential", "rejected", "triage", "deferred"}:
            if status == "rejected":
                return "rejected"
            if status == "confirmed" and _complete_confirmation_checklist(result):
                return "confirmed"
            if status == "probable" and _probable_confirmation_checklist(result):
                return "probable"
            if _potential_confirmation_checklist(result):
                return "potential"
            return "triage"
        if result.get("vulnerability") is True:
            return "confirmed" if _complete_confirmation_checklist(result) else "potential"
        if result.get("vulnerability") is False:
            return "rejected"
    return "triage"


def verification_result_for_finding(finding: Finding, verification: dict[str, Any]) -> object:
    return _verification_result_for_source_record(_record_from_finding(finding), verification)


def _verification_reason(result: object) -> str:
    if isinstance(result, dict):
        reason = result.get("reason") or result.get("evidence")
        if reason:
            return str(reason)
        if result.get("status") == "technical_error":
            error_type = str(result.get("error_type") or "technical_error")
            business_iterations = result.get("business_iterations")
            format_errors = result.get("format_errors")
            tool_usage_errors = result.get("tool_usage_errors")
            return (
                f"{error_type}: business_iterations={business_iterations}, "
                f"format_errors={format_errors}, tool_usage_errors={tool_usage_errors}"
            )
    if isinstance(result, str):
        return result
    return ""


def _verification_for_finding(finding: Finding, verification_records: list[dict[str, Any]]) -> dict[str, Any] | None:
    source_record = _record_from_finding(finding)
    fallback: dict[str, Any] | None = None
    for verification in reversed(verification_records):
        task = verification.get("verification_task")
        matched = _finding_index_in_task(source_record, task) is not None
        if matched:
            if fallback is None:
                fallback = verification
            if _is_decisive_verification_result(_verification_result_for_source_record(source_record, verification)):
                return verification
    return fallback


def _verification_for_record(record: dict[str, Any], verification_records: list[dict[str, Any]]) -> dict[str, Any] | None:
    fallback: dict[str, Any] | None = None
    for verification in reversed(verification_records):
        task = verification.get("verification_task")
        matched = _finding_index_in_task(record, task) is not None
        if matched:
            if fallback is None:
                fallback = verification
            if _is_decisive_verification_result(_verification_result_for_source_record(record, verification)):
                return verification
    return fallback


def _is_decisive_verification_result(result: object) -> bool:
    return verification_status(result) in {"confirmed", "probable", "rejected", "deferred", "potential"}


def _record_from_finding(finding: Finding) -> dict[str, Any]:
    location = finding.raw_evidence_refs[0] if finding.raw_evidence_refs else ""
    return {
        "runtime_finding_id": finding.id,
        "description": finding.root_cause,
        "location": location,
        "code_snippet": next((ref for ref in finding.raw_evidence_refs if ref != location and ref != finding.root_cause), ""),
    }


def _finding_index_in_task(record: dict[str, Any], task: object) -> int | None:
    index, _ = _matching_task_finding(record, task)
    return index


def _matching_task_finding(record: dict[str, Any], task: object) -> tuple[int | None, dict[str, Any] | None]:
    if not isinstance(task, dict):
        return None, None
    findings = task.get("findings")
    if not isinstance(findings, list):
        findings = [task] if any(key in task for key in ("candidate_id", "runtime_finding_id", "location", "description")) else []
    record_candidate_ids = _direct_candidate_ids(record)
    for index, task_finding in enumerate(findings):
        if not isinstance(task_finding, dict):
            continue
        task_candidate_ids = _direct_candidate_ids(task_finding)
        if record_candidate_ids and task_candidate_ids:
            if record_candidate_ids & task_candidate_ids:
                return index, task_finding
            continue
        if _candidate_ids(record) & _candidate_ids(task_finding):
            return index, task_finding
        if not task_finding.get("candidate_id") and not task_finding.get("runtime_finding_id"):
            if _legacy_candidate_ids(record) & _legacy_candidate_ids(task_finding):
                return index, task_finding
    return None, None


def _candidate_ids(record: dict[str, Any]) -> set[str]:
    explicit_candidate_id = str(record.get("candidate_id") or "").strip()
    identifiers = {
        str(record[key]).strip()
        for key in ("candidate_id", "runtime_finding_id")
        if record.get(key)
    }
    if not explicit_candidate_id and any(
        record.get(key) for key in ("location", "description", "file_path", "name", "id")
    ):
        identifiers.add(str(ensure_finding_identifiers(record)["candidate_id"]))
        for legacy_key in ("location", "description"):
            if record.get(legacy_key):
                identifiers.add(str(ensure_finding_identifiers({legacy_key: record[legacy_key]})["candidate_id"]))
    return {identifier for identifier in identifiers if identifier}


def _explicit_candidate_ids(record: dict[str, Any]) -> set[str]:
    return {
        str(record[key]).strip()
        for key in ("candidate_id", "runtime_finding_id")
        if record.get(key)
    }


def _direct_candidate_ids(record: dict[str, Any]) -> set[str]:
    value = str(record.get("candidate_id") or "").strip()
    return {value} if value else set()


def _legacy_candidate_ids(record: dict[str, Any]) -> set[str]:
    identifiers: set[str] = set()
    if any(record.get(key) for key in ("location", "description", "file_path", "name", "id")):
        identifiers.add(str(ensure_finding_identifiers({
            key: record[key]
            for key in ("location", "description")
            if record.get(key)
        })["candidate_id"]))
    for key in ("location", "description"):
        if record.get(key):
            identifiers.add(str(ensure_finding_identifiers({key: record[key]})["candidate_id"]))
    return identifiers


def _structured_verification_results(raw_result: object) -> list[dict[str, Any]]:
    payload = _verification_payload_object(raw_result)
    if not isinstance(payload, dict):
        return []
    action_input = payload.get("action_input")
    if isinstance(action_input, str):
        nested_payload = _verification_payload_object(action_input)
        if isinstance(nested_payload, dict):
            payload = nested_payload
    elif isinstance(action_input, dict):
        payload = action_input
    final_response = payload.get("final_response")
    if isinstance(final_response, str):
        nested_payload = _verification_payload_object(final_response)
        if isinstance(nested_payload, dict):
            payload = nested_payload
    elif isinstance(final_response, dict):
        payload = final_response
    results = payload.get("results")
    if isinstance(results, list):
        return [result for result in results if isinstance(result, dict)]
    if (
        "status" in payload
        or "grade" in payload
        or "vulnerability" in payload
        or any(field in payload for field in (
            "artifact_correct",
            "source_controlled",
            "chain_complete",
            "security_impact",
        ))
    ):
        return [payload]
    return []


def _verification_payload_object(raw_result: object) -> object:
    if not isinstance(raw_result, str):
        return raw_result
    try:
        return json.loads(raw_result)
    except json.JSONDecodeError:
        try:
            return ast.literal_eval(raw_result)
        except (SyntaxError, ValueError):
            return raw_result


def _normalize_unstructured_verification_result(raw_result: object) -> object:
    payload = _verification_payload_object(raw_result)
    if isinstance(payload, dict):
        return payload
    text = str(payload or "")
    if "Max iterations reached" in text or text.startswith("Max iterations."):
        return {
            "status": "technical_error",
            "error_type": "max_iterations",
            "reason": text,
        }
    if re.search(r"\bsupported findings\b|\bevidence-backed candidates\b", text, flags=re.IGNORECASE):
        return {
            "status": "potential",
            "artifact_correct": "partial",
            "source_controlled": "partial",
            "chain_complete": "partial",
            "security_impact": "partial",
            "reason": text,
        }
    return payload


def _complete_confirmation_checklist(result: dict[str, Any]) -> bool:
    flat_fields = (
        "artifact_correct",
        "source_controlled",
        "chain_complete",
        "security_impact",
    )
    if all(field in result for field in flat_fields):
        return all(result.get(field) == "yes" for field in flat_fields)
    checklist = result.get("decision_checklist")
    if not isinstance(checklist, dict) or checklist.get("vulnerability", result.get("vulnerability")) is not True:
        return False
    required = (
        "artifact_exists",
        "location_matches",
        "attacker_controlled",
        "sink_reachable",
        "effect_supported",
        "exploitability_supported",
    )
    optional = ("handoff_supported", "guard_accounted_for")
    return (
        all(checklist.get(field) is True for field in required)
        and all(checklist.get(field) is not False for field in optional)
    )


def _probable_confirmation_checklist(result: dict[str, Any]) -> bool:
    flat_fields = ("artifact_correct", "source_controlled", "chain_complete")
    if all(field in result for field in flat_fields):
        return (
            all(result.get(field) == "yes" for field in flat_fields)
            and result.get("security_impact") in {"yes", "partial"}
        )
    checklist = result.get("decision_checklist")
    if not isinstance(checklist, dict):
        return False
    return (
        checklist.get("artifact_exists") is True
        and checklist.get("attacker_controlled") is True
        and checklist.get("sink_reachable") is True
        and checklist.get("effect_supported") is not False
    )


def _potential_confirmation_checklist(result: dict[str, Any]) -> bool:
    flat_fields = ("artifact_correct", "source_controlled", "chain_complete", "security_impact")
    if all(field in result for field in flat_fields):
        return (
            result.get("artifact_correct") != "no"
            and result.get("security_impact") in {"yes", "partial"}
        )
    checklist = result.get("decision_checklist")
    if not isinstance(checklist, dict):
        return False
    return (
        checklist.get("artifact_exists") is True
        and checklist.get("sink_reachable") is True
        and checklist.get("effect_supported") is not False
    )
