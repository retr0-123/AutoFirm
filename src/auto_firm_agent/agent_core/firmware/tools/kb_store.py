"""
Knowledge base storage tool for firmware analysis findings.
"""
import json
import os
import fcntl
import time
from typing import Dict, List, Any

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers, stable_record_id
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.firmware.kb_schema import (
    FINDING_SCHEMA,
    FINDING_SCHEMA_REQUIRED_FIELDS,
    KnowledgeBaseMixin,
)
from auto_firm_agent.agent_core.firmware.tools.kb_normalize import PROVENANCE_KEYS, layered_records_from_finding
from auto_firm_agent.agent_core.firmware.tools.kb_metrics import record_kb_metric


EVIDENCE_LIFECYCLE_SCHEMA: Dict[str, Dict[str, Any]] = {
    "semantic_type": {"type": "string", "description": "PKH-compatible semantic type for the finding."},
    "candidate_id": {"type": "string", "description": "Stable identifier for the vulnerability candidate."},
    "chain_id": {"type": "string", "description": "Stable identifier shared by records in one evidence chain."},
    "supports": {"type": "array", "items": {"type": "string"}, "description": "Record IDs supported by this evidence."},
    "refutes": {"type": "array", "items": {"type": "string"}, "description": "Record IDs contradicted by this evidence."},
    "supersedes": {"type": "array", "items": {"type": "string"}, "description": "Record IDs replaced by this evidence."},
    "evidence_status": {
        "type": "string",
        "enum": ["proposed", "supported", "contradicted", "rejected", "superseded"],
        "description": "Current evidence lifecycle state; changes are also stored as append-only decision events.",
    },
    "role_records": {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {"record_type": {"type": "string"}},
            "required": ["record_type"],
        },
        "description": "Optional explicit role-specific FirmKB records. When supplied, heuristic role expansion is skipped.",
    },
}


class StoreFindingsTool(ExecutableTool, KnowledgeBaseMixin):
    name: str = "StoreStructuredFindings"
    description: str = "Stores structured firmware analysis findings into the knowledge base in append mode. Each finding must include detailed path and condition constraints to ensure traceability and verifiability."
    parameters: Dict = {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {**FINDING_SCHEMA, **EVIDENCE_LIFECYCLE_SCHEMA},
                    "required": FINDING_SCHEMA_REQUIRED_FIELDS
                },
                "description": "A list of findings to be stored. Each object in the list should follow the defined schema. Contextual information (like 'file_path') will be added automatically by the tool."
            }
        },
        "required": ["findings"]
    }

    def __init__(self, context: FlexibleContext):
        ExecutableTool.__init__(self, context)
        KnowledgeBaseMixin._initialize_kb(self, context)

    def execute(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        started = time.perf_counter()
        context_file_path = self.context.get("file_path")
        context_dir = self.context.get("current_dir")
        context_base_path = self.context.get("base_path")
        context_stage = self.context.get("stage")

        context_dir_path = None
        if context_dir and context_base_path:
            try:
                context_dir_path = os.path.relpath(context_dir, context_base_path)
            except ValueError:
                context_dir_path = context_dir

        if not findings:
            return _store_result(
                self.context,
                started,
                {"status": "info", "message": "Info: No findings provided for storage."},
                [],
            )

        enriched_findings = []
        for finding_dict in findings:
            if isinstance(finding_dict, dict):
                finding_copy = finding_dict.copy()

                if context_file_path:
                    finding_copy['file_path'] = os.path.relpath(context_file_path, context_base_path)
                elif context_dir_path:
                    finding_copy['dir_path'] = os.path.relpath(context_dir, context_base_path)
                if context_stage:
                    finding_copy['stage'] = context_stage
                for context_key in ("run_id", "task_id", "agent_id", "agent_name", "parent_agent_id", "agent_log_dir"):
                    context_value = self.context.get(context_key)
                    if context_value:
                        finding_copy[context_key] = context_value

                enriched_findings.append(ensure_finding_identifiers(finding_copy))
            else:
                print(f"Warning: Non-dictionary item found in findings list and was ignored: {finding_dict}")

        if not enriched_findings:
            return _store_result(
                self.context,
                started,
                {"status": "info", "message": "Info: No valid findings were processed for storage."},
                [],
            )

        if self.context.get("kb_read_only", False):
            return _store_result(self.context, started, {
                "status": "info",
                "message": "Info: Knowledge storage is read-only in this analysis stage.",
                "stored_count": 0,
                "reason": "kb_read_only",
            }, [])

        knowledge_mode = self.context.get("knowledge_mode", "layered")
        if knowledge_mode == "none":
            return _store_result(self.context, started, {
                "status": "info",
                "message": "Info: Shared knowledge storage is disabled.",
                "stored_count": 0,
            }, [])
        try:
            if knowledge_mode == "flat":
                kb_records = [_flat_record(finding) for finding in enriched_findings]
            elif knowledge_mode == "pkh":
                kb_records = [_pkh_record(finding) for finding in enriched_findings]
            else:
                kb_records = [record for finding in enriched_findings for record in layered_records_from_finding(finding)]
        except (TypeError, ValueError) as error:
            message = f"Invalid knowledge record: {error}"
            return _store_result(self.context, started, {"status": "error", "message": message}, [])

        try:
            with open(self.kb_file_path, 'ab+') as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    existing_ids = _existing_record_ids(f)
                    new_records = []
                    for record in kb_records:
                        record_id = str(record.get("record_id") or "")
                        if record_id and record_id in existing_ids:
                            continue
                        if record_id:
                            existing_ids.add(record_id)
                        new_records.append(record)
                    if not new_records:
                        return _store_result(self.context, started, {
                            "status": "info",
                            "message": "Info: All findings already exist in the knowledge base.",
                            "stored_count": 0,
                            "reason": "duplicate_record_ids",
                        }, [])
                    for record in new_records:
                        try:
                            json_string = json.dumps(record, ensure_ascii=False)
                            f.write(json_string.encode('utf-8'))
                            f.write(b'\n')
                        except TypeError as te:
                            print(f"CRITICAL: Could not serialize KB record, skipped. Error: {te}. Content: {str(record)[:200]}...")
                            continue
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)

            num_stored = len(new_records)
            message = f"Successfully appended {num_stored} {knowledge_mode} records to the knowledge base."
            print(f"{message}")
            return _store_result(
                self.context,
                started,
                {"status": "success", "message": message, "stored_count": num_stored},
                new_records,
            )

        except Exception as e:
            error_message = f"Error storing findings: {str(e)}"
            print(f"{error_message} (Details: {e})")
            return _store_result(
                self.context,
                started,
                {"status": "error", "message": error_message},
                [],
            )


def _store_result(
    context: FlexibleContext,
    started: float,
    result: Dict[str, Any],
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    result["metrics"] = record_kb_metric(
        context,
        operation="store",
        started=started,
        record_count=len(records),
        payload=records,
        outcome=result.get("status"),
        stored_records=_stored_record_references(records),
    )
    return result


def _stored_record_references(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    for record in records:
        source = record.get("record")
        if not isinstance(source, dict):
            source = record.get("finding")
        if not isinstance(source, dict):
            source = {}
        reference = {
            "record_id": record.get("record_id") or source.get("record_id"),
            "candidate_id": record.get("candidate_id") or source.get("candidate_id"),
            "chain_id": record.get("chain_id") or source.get("chain_id"),
            "record_type": record.get("record_type") or source.get("record_type"),
            "producer_agent_id": record.get("agent_id") or source.get("agent_id"),
            "producer_task_id": record.get("task_id") or source.get("task_id"),
            "producer_stage": record.get("stage") or source.get("stage"),
        }
        references.append({key: value for key, value in reference.items() if value not in (None, "")})
    return references


def _existing_record_ids(handle) -> set[str]:
    handle.seek(0)
    existing_ids: set[str] = set()
    for raw_line in handle:
        try:
            record = json.loads(raw_line.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(record, dict) and record.get("record_id"):
            existing_ids.add(str(record["record_id"]))
    handle.seek(0, 2)
    return existing_ids


def _flat_record(finding: Dict[str, Any]) -> Dict[str, Any]:
    finding = ensure_finding_identifiers(finding)
    record = {
        "record_type": "flat_observation",
        "finding": finding,
        "record_id": stable_record_id("flat_observation", finding),
        "candidate_id": finding["candidate_id"],
        "chain_id": finding["chain_id"],
        "source_finding_id": finding["source_finding_id"],
    }
    for key in PROVENANCE_KEYS:
        value = finding.get(key)
        if value:
            record[key] = value
    return record


def _pkh_record(finding: Dict[str, Any]) -> Dict[str, Any]:
    finding = ensure_finding_identifiers(finding)
    record = {
        "record_type": "pkh_finding",
        "record_id": stable_record_id("pkh_finding", finding),
        "candidate_id": finding["candidate_id"],
        "chain_id": finding["chain_id"],
        "source_finding_id": finding["source_finding_id"],
        "finding": finding,
        **{key: finding[key] for key in PROVENANCE_KEYS if finding.get(key)},
    }
    if finding.get("semantic_type"):
        record["semantic_type"] = finding["semantic_type"]
    return record
