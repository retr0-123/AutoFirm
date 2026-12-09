import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional, Union

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.core.builder import AgentConfig
from auto_firm_agent.agent_core.firmware.blueprint import create_firmware_analysis_blueprint
from auto_firm_agent.agent_core.firmware.prompt.verification_prompt import (
    DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE,
    DEFAULT_VERIFICATION_TASK_TEMPLATE,
    DEFAULT_VERIFIER_RETRY_SYSTEM_PROMPT,
)
from auto_firm_agent.agent_core.firmware.tools.kb_records import source_finding_record
from auto_firm_agent.agent_core.firmware.utils.convert2md import load_knowledge_base
from auto_firm_agent.agent_core.firmware.utils.final_findings import collect_finish_finding_records


def _is_vulnerability_report(record: Dict[str, Any]) -> bool:
    if not isinstance(record, dict):
        return False
    try:
        risk_score = float(record.get("risk_score", 0) or 0)
    except (TypeError, ValueError):
        return False
    return risk_score > 0.5 and bool(record.get("description") or record.get("name"))


def _batches(items: List[Dict[str, Any]], batch_size: int) -> List[List[Dict[str, Any]]]:
    size = batch_size if batch_size > 0 else len(items) or 1
    return [items[index:index + size] for index in range(0, len(items), size)]


def _bounded_tool_evidence(messages: List[Any], character_limit: int = 6000) -> str:
    evidence: List[str] = []
    for message in messages:
        role = getattr(message, "role", None)
        message_type = getattr(message, "type", None)
        if role == "user" and message_type == "tool_result":
            content = getattr(message, "content", "")
            if content:
                evidence.append(str(content))
    joined = "\n\n".join(evidence)[-character_limit:]
    return joined


def _prepare_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    prepared: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for finding in findings:
        enriched = ensure_finding_identifiers(finding)
        candidate_id = str(enriched["candidate_id"])
        if candidate_id in seen:
            continue
        seen.add(candidate_id)
        enriched.setdefault("runtime_finding_id", f"FIRMHIVE-{len(prepared) + 1:03d}")
        prepared.append(enriched)
    return prepared


class FirmwareVerificationRunner:
    def __init__(
        self,
        *,
        output_dir: str,
        context: FlexibleContext,
        max_findings: int,
        batch_size: int,
        max_levels: int,
        max_iterations: int,
        build_agent: Callable[[AgentConfig, FlexibleContext], Any],
        token_usage: Callable[[], int],
        hypothesis_candidate_selector: Callable[[List[Dict[str, Any]], str], List[Dict[str, Any]]] | None = None,
    ) -> None:
        self.output_dir = output_dir
        self.context = context
        self.max_findings = max_findings
        self.batch_size = batch_size
        self.max_levels = max_levels
        self.max_iterations = max_iterations
        self._build_agent = build_agent
        self._token_usage = token_usage
        self._hypothesis_candidate_selector = hypothesis_candidate_selector
        self.duration = 0.0
        self._write_lock = threading.Lock()

    def get_findings_to_process(
        self,
        finding_to_verify: Optional[Union[Dict[str, Any], str]] = None,
    ) -> List[Dict[str, Any]]:
        if finding_to_verify:
            print("\n--- Starting verification of specified finding ---")
            if isinstance(finding_to_verify, str):
                return _prepare_findings([{"description": finding_to_verify}])
            if isinstance(finding_to_verify, dict):
                finding = source_finding_record(finding_to_verify)
                return _prepare_findings([finding]) if _is_vulnerability_report(finding) else []
            return []

        print("\n--- Starting verification of vulnerability reports from knowledge base ---")
        kb_file_path = os.path.join(self.output_dir, "knowledge_base.jsonl")
        if not os.path.exists(kb_file_path):
            if self.context.get("knowledge_mode") == "none":
                findings = [
                    finding
                    for finding in collect_finish_finding_records(self.output_dir)
                    if _is_vulnerability_report(finding)
                ]
                if self.context.get("hypothesis_verification", False) is True and self._hypothesis_candidate_selector is not None:
                    findings = self._hypothesis_candidate_selector(findings, self.output_dir)
                    print(
                        f"Loaded {len(findings)} hypothesis-backed vulnerability candidates "
                        f"from agent finish logs."
                    )
                if self.max_findings > 0:
                    findings = findings[:self.max_findings]
                print(f"Loaded {len(findings)} vulnerability reports from agent finish logs for verification.")
                return _prepare_findings(findings)
            print(f"Knowledge base file '{kb_file_path}' does not exist, skipping verification.")
            return []

        records = load_knowledge_base(kb_file_path)
        if not records:
            print("Knowledge base is empty, no verification needed.")
            return []
        if self.context.get("hypothesis_verification", False) is True:
            selector = self._hypothesis_candidate_selector
            if selector is None:
                print("Hypothesis verification is enabled but no selector is configured; using raw finding candidates.")
            else:
                selected = selector(records, self.output_dir)
                print(
                    f"Loaded {len(selected)} hypothesis-backed vulnerability candidates "
                    f"from {len(records)} knowledge-base records."
                )
                return _prepare_findings(selected)
            print(
                f"Loaded {len(selected)} hypothesis-backed vulnerability candidates "
                f"from {len(records)} knowledge-base records."
            )
            return _prepare_findings(selected)
        findings = [
            finding
            for finding in (source_finding_record(record) for record in records)
            if _is_vulnerability_report(finding)
        ]
        if self.max_findings > 0:
            findings = findings[:self.max_findings]
        print(f"Loaded {len(findings)} vulnerability reports from knowledge base for verification.")
        return _prepare_findings(findings)


    def verification_context(self, finding_name_for_log: str, verification_task: str) -> FlexibleContext:
        return self.context.child_context(
            stage=f"verify_{finding_name_for_log}",
            user_input=verification_task,
            kb_read_only=True,
            verification_kind="internal_agent_confirmation",
            agent_log_dir=os.path.join(self.output_dir, "verify_tasks", f"verify_{finding_name_for_log}_logs"),
        )

    def verification_batch_context(self, batch_index: int, verification_task: str) -> FlexibleContext:
        return self.context.child_context(
            stage=f"verify_batch_{batch_index}",
            user_input=verification_task,
            kb_read_only=True,
            verification_kind="internal_agent_confirmation",
            agent_log_dir=os.path.join(self.output_dir, "verify_tasks", f"verify_batch_{batch_index}_logs"),
        )

    def verify_finding_batch(
        self,
        batch_index: int,
        findings: List[Dict[str, Any]],
        verification_analyzer_config: AgentConfig,
    ) -> None:
        finding_details = [
            {key: value for key, value in finding.items() if key in {
                "candidate_id", "runtime_finding_id", "chain_id", "source_finding_id",
                "name", "location", "description", "file_path", "affected_files", "code_snippet", "risk_score"
            }}
            for finding in findings
        ]
        plural = "report" if len(finding_details) == 1 else "reports"
        verification_finding_details = (
            f"Verify the following vulnerability {plural}. Return one structured conclusion for every listed index:\n"
            f"```json\n{json.dumps(finding_details, indent=2, ensure_ascii=False)}\n```\n"
            "**Requirements**:\n"
            "1.  **Evidence-first**: Judge from the provided description, location, and code snippet before using tools.\n"
            "2.  **Targeted Follow-up Only**: If evidence is insufficient, inspect only the named file/function/path.\n"
            f"3.  **Per-Report Result**: Return exactly {len(finding_details)} verdict object(s), preserving each candidate_id, with indexes 0 through {len(finding_details) - 1}, and grade confirmed, probable, rejected, or deferred.\n"
            "4.  **Internal Scope**: This is automated evidence-chain confirmation. Do not describe it as independent or human correctness validation.\n"
            "5.  **Decision Checklist**: For every report, return the four required support levels. Confirmation requires yes for artifact, source, chain, and impact with cited artifact evidence.\n"
        )
        verification_task = DEFAULT_VERIFICATION_TASK_TEMPLATE.format(
            verification_finding_details=verification_finding_details
        )
        verification_prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task=verification_task)
        task_context = self.verification_batch_context(batch_index, verification_task)

        started = time.time()
        tokens_before = self._token_usage()
        verification_agent = self._build_agent(verification_analyzer_config, task_context)
        verification_result = verification_agent.run(user_input=verification_prompt)
        retry_result = None
        retry_attempted = self._should_retry_verification(verification_result)
        if retry_attempted:
            retry_result = self._retry_verification(
                batch_index,
                finding_details,
                verification_agent,
            )
            if retry_result is not None:
                verification_result = retry_result
        elapsed = time.time() - started
        tokens_after = self._token_usage()
        record = {
            "verification_task": {
                "batch_index": batch_index,
                "findings": finding_details,
                "verification_kind": "internal_agent_confirmation",
            },
            "verification_result": verification_result,
            "verification_retry": (
                {
                    "attempted": retry_attempted,
                    "successful": retry_result is not None,
                }
                if retry_attempted
                else {"attempted": False, "successful": False}
            ),
            "verification_kind": "internal_agent_confirmation",
            "independent_correctness": False,
            "verification_duration_seconds": elapsed,
            "verification_token_usage": tokens_after - tokens_before,
        }
        results_path = os.path.join(self.output_dir, "verification_results.jsonl")
        try:
            with self._write_lock:
                with open(results_path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            print(f"   Batch verification results written to: {results_path}")
        except IOError as error:
            print(f"   Failed to write verification results file: {error}")

    def _analyzer_config(self) -> AgentConfig:
        knowledge_mode = str(self.context.get("knowledge_mode", "layered"))
        return create_firmware_analysis_blueprint(
            include_kb=True,
            max_levels=self.max_levels,
            max_iterations_per_agent=self.max_iterations,
            subagent_max_iterations=self.max_iterations,
            knowledge_mode=knowledge_mode,
        )

    def _should_retry_verification(self, result: object) -> bool:
        if not isinstance(result, dict):
            return True
        return (
            result.get("status") == "technical_error"
            and result.get("error_type")
            in {"format_error_budget_exceeded", "tool_usage_error_budget_exceeded", "max_iterations"}
        )

    def _retry_verification(
        self,
        batch_index: int,
        finding_details: List[Dict[str, Any]],
        failed_agent: Any,
    ) -> Dict[str, Any] | None:
        evidence = _bounded_tool_evidence(getattr(failed_agent, "messages", []))
        retry_task = (
            "Retry the failed verification as a tool-free adjudication.\n"
            "Return exactly one finish action whose final_response is the flat verdict.\n"
            f"Candidate:\n```json\n{json.dumps(finding_details, ensure_ascii=False, indent=2)}\n```\n"
            f"Bounded evidence from the failed attempt:\n{evidence or 'No tool evidence was recorded.'}\n"
        )
        retry_context = self.context.child_context(
            stage=f"verify_retry_batch_{batch_index}",
            user_input=retry_task,
            kb_read_only=True,
            verification_kind="internal_agent_confirmation",
            agent_log_dir=os.path.join(
                self.output_dir, "verify_tasks", f"verify_retry_batch_{batch_index}_logs"
            ),
        )
        retry_config = AgentConfig(
            system_prompt=DEFAULT_VERIFIER_RETRY_SYSTEM_PROMPT,
            max_iterations=1,
            agent_instance_name="FirmwareVerifierRetryAgent",
        )
        retry_agent = self._build_agent(retry_config, retry_context)
        result = retry_agent.run(user_input=retry_task)
        return _normalize_retry_verdict(result, finding_details)


    def _record_duration(self, started: float) -> float:
        elapsed = time.time() - started
        self.duration += elapsed
        return elapsed

    def verify(
        self,
        finding_to_verify: Optional[Union[Dict[str, Any], str]] = None,
        *,
        findings_loader: Optional[Callable[[Optional[Union[Dict[str, Any], str]]], List[Dict[str, Any]]]] = None,
        batch_verifier: Optional[Callable[[int, List[Dict[str, Any]], AgentConfig], None]] = None,
    ) -> None:
        started = time.time()
        findings = (findings_loader or self.get_findings_to_process)(finding_to_verify)
        if not findings:
            print("No findings selected for verification.")
            return
        print(f"Total of {len(findings)} findings will be verified [sequentially].")
        verifier = batch_verifier or self.verify_finding_batch
        config = self._analyzer_config()
        for batch_index, batch in enumerate(_batches(findings, self.batch_size), start=1):
            print(f"--- (Sequential) Verifying batch {batch_index} ({len(batch)} findings) ---")
            verifier(batch_index, batch, config)
        elapsed = self._record_duration(started)
        print(f"\nThis sequential verification took {elapsed:.2f} seconds. Total verification time accumulated: {self.duration:.2f} seconds.")
        print("This round of sequential verification tasks is complete.")

    def verify_concurrently(
        self,
        max_workers: int = 5,
        finding_to_verify: Optional[Union[Dict[str, Any], str]] = None,
        *,
        findings_loader: Optional[Callable[[Optional[Union[Dict[str, Any], str]]], List[Dict[str, Any]]]] = None,
        batch_verifier: Optional[Callable[[int, List[Dict[str, Any]], AgentConfig], None]] = None,
    ) -> None:
        started = time.time()
        findings = (findings_loader or self.get_findings_to_process)(finding_to_verify)
        if not findings:
            print("No findings selected for verification.")
            return
        print(f"Total of {len(findings)} findings will be verified [concurrently], using {max_workers} worker threads.")
        verifier = batch_verifier or self.verify_finding_batch
        config = self._analyzer_config()
        batches = _batches(findings, self.batch_size)
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(verifier, batch_index, batch, config)
                for batch_index, batch in enumerate(batches, start=1)
            ]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as error:
                    print(f"A verification task generated an exception: {error}")
        elapsed = self._record_duration(started)
        print(f"\nThis concurrent verification took {elapsed:.2f} seconds. Total verification time accumulated: {self.duration:.2f} seconds.")
        print("This round of concurrent verification tasks is complete.")

def _normalize_retry_verdict(
    result: object,
    finding_details: List[Dict[str, Any]],
) -> Dict[str, Any] | None:
    verdict = _coerce_retry_verdict(result)
    if not isinstance(verdict, dict) or not finding_details:
        return None
    values = {
        field: _normalize_retry_value(verdict.get(field))
        for field in ("artifact_correct", "source_controlled", "chain_complete", "security_impact")
    }
    if any(value not in {"yes", "partial", "no", "unknown", "not_applicable"} for value in values.values()):
        return None
    expected = finding_details[0]
    normalized = {
        "candidate_id": str(expected.get("candidate_id") or ""),
        "index": 0,
        "grade": _retry_grade(
            values,
            verdict.get("grade") or verdict.get("verdict") or verdict.get("flat_verdict"),
        ),
        **values,
        "reason": str(verdict.get("reason") or verdict.get("summary") or ""),
    }
    missing_evidence = verdict.get("missing_evidence")
    if isinstance(missing_evidence, list):
        normalized["missing_evidence"] = [str(item) for item in missing_evidence]
    evidence_ids = verdict.get("evidence_ids")
    if isinstance(evidence_ids, list):
        normalized["evidence_ids"] = [str(item) for item in evidence_ids]
    return normalized


def _coerce_retry_verdict(result: object) -> object:
    if not isinstance(result, str):
        return result
    text = result.strip()
    if text.startswith("{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return result
    entries = {
        match.group("key").lower(): match.group("value").strip().strip("\"'")
        for match in re.finditer(
            r"(?:^|;)\s*(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*"
            r"(?P<value>.*?)(?=;\s*[A-Za-z_][A-Za-z0-9_]*\s*:|$)",
            text,
            flags=re.DOTALL | re.MULTILINE,
        )
    }
    return entries or result


def _retry_grade(values: Dict[str, str], explicit_verdict: object = None) -> str:
    aliases = {
        "no_supported_finding": "deferred",
    }
    explicit_verdict = aliases.get(str(explicit_verdict), explicit_verdict)
    if explicit_verdict in {"confirmed", "probable", "potential", "rejected"}:
        return str(explicit_verdict)
    if any(values[field] == "no" for field in values):
        return "rejected"
    if all(values[field] == "yes" for field in values):
        return "confirmed"
    if (
        values["artifact_correct"] != "no"
        and values["source_controlled"] == "yes"
        and values["chain_complete"] == "yes"
        and values["security_impact"] == "partial"
    ):
        return "probable"
    if (
        values["artifact_correct"] == "yes"
        and values["security_impact"] in {"yes", "partial"}
    ):
        return "potential"
    return "deferred"


def _normalize_retry_value(value: object) -> object:
    if value in {"yes", "partial", "no", "unknown", "not_applicable"}:
        return value
    if value in {"supported", "true"}:
        return "yes"
    if value in {"maybe", "likely"}:
        return "partial"
    if value == "probable":
        return "partial"
    if value in {"unsupported", "false", "not_supported"}:
        return "no"
    if value in {"deferred", "unresolved", "not_known"}:
        return "unknown"
    if value in {"n/a", "not applicable"}:
        return "not_applicable"
    return value
