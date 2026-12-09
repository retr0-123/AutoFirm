import json
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.emulation.models import EmulationPreflight, EmulationTarget
from auto_firm_agent.tools.firmware_emulation import QemuUserEmulationTool
from auto_firm_agent.tools.registry import ToolRegistry


class EmulationInventoryTool(ExecutableTool):
    name = "list_emulation_targets"
    description = "List the bounded, deterministic ELF targets selected for this emulation run."
    parameters = {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }

    def __init__(
        self,
        targets: list[EmulationTarget],
        preflight: list[EmulationPreflight] | None = None,
        context: Any | None = None,
    ) -> None:
        super().__init__(context=context)
        self.targets = list(targets)
        self.preflight = list(preflight or [])
        self.used = False

    def execute(self, **kwargs: Any) -> str:
        self.used = True
        if kwargs:
            return json.dumps({"error": "list_emulation_targets accepts no parameters"})
        return json.dumps(
            {
                "targets": [target.model_dump(mode="json") for target in self.targets],
                "preflight": [result.model_dump(mode="json") for result in self.preflight],
            },
            ensure_ascii=False,
        )


class EmulationEvidenceTool(ExecutableTool):
    name = "read_emulation_evidence"
    description = (
        "Read bounded summaries of every emulation target and retained attempt. "
        "Full append-only records remain in the run evidence directory."
    )
    parameters = {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }

    def __init__(
        self,
        evidence_dir: Path,
        preflight: list[EmulationPreflight] | None = None,
        context: Any | None = None,
    ) -> None:
        super().__init__(context=context)
        self.evidence_dir = evidence_dir
        self.preflight = list(preflight or [])
        self.used = False

    def execute(self, **kwargs: Any) -> str:
        self.used = True
        if kwargs:
            return json.dumps({"error": "read_emulation_evidence accepts no parameters"})
        records: list[object] = []
        if self.evidence_dir.is_dir():
            for path in sorted(self.evidence_dir.glob("*.json"))[:64]:
                try:
                    records.append(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError) as exc:
                    records.append({"path": path.as_posix(), "error": str(exc)})
        payload = {
            "preflight": [_compact_preflight(result) for result in self.preflight],
            "records": [_compact_evidence_record(record) for record in records],
            "record_count": len(records),
            "full_records_dir": self.evidence_dir.as_posix(),
        }
        return _bounded_json(payload, _evidence_history_budget(self.context))


class EmulationProbeTool(ExecutableTool):
    name = "emulate_target"
    description = (
        "Execute one bounded QEMU probe against the single target authorized for this agent. "
        "argv contains only arguments after the executable; omit the target path and argv[0]."
    )
    parameters = {
        "type": "object",
        "properties": {
            "argv": {
                "type": "array",
                "items": {"type": "string"},
                "maxItems": 32,
                "description": "Arguments passed after the target executable. Do not include the executable path or argv[0].",
            },
        },
        "additionalProperties": False,
    }

    def __init__(
        self,
        rootfs: Path,
        target: EmulationTarget,
        command: list[str],
        timeout_seconds: int,
        evidence_dir: Path,
        attempts_dir: Path,
        sandbox_command: list[str] | None = None,
        context: Any | None = None,
    ) -> None:
        super().__init__(context=context)
        self.rootfs = rootfs.resolve()
        self.target = target
        self.evidence_dir = evidence_dir
        qemu = QemuUserEmulationTool(
            command=command,
            timeout_seconds=timeout_seconds,
            output_dir=attempts_dir,
            sandbox_command=sandbox_command,
        )
        self.registry = ToolRegistry()
        self.registry.register(qemu.name, qemu)
        self.finding = Finding(
            id=f"EMULATION-{target.sha256[:12]}",
            type="emulation_target",
            severity="low",
            confidence="medium",
            status="triage",
            affected_files=[self.rootfs],
            entry_points=[],
            sinks=[],
            route=[self.rootfs.as_posix(), target.path.as_posix()],
            root_cause="bounded emulation target",
            external_trigger_evidence="standalone emulation workflow",
            impact="runtime evidence collection",
            limitations=[],
            raw_evidence_refs=[target.path.as_posix()],
        )

    def execute(self, **kwargs: Any) -> str:
        requested_argv = kwargs.get("argv", [])
        unexpected = set(kwargs) - {"argv"}
        if unexpected:
            return json.dumps({"error": f"unsupported parameters: {sorted(unexpected)}"})
        argv, normalizations = _normalize_probe_argv(requested_argv, self.target)
        requested_argv = _json_safe(requested_argv)
        argv = _json_safe(argv)
        result = self.registry.execute_agent_action(
            self.finding,
            {
                "action": "qemu_run_binary",
                "rootfs": self.rootfs.as_posix(),
                "binary": self.target.path.as_posix(),
                "argv": argv,
            },
            allowed_actions={"qemu_run_binary"},
        )
        probe_metadata = {
            "requested_argv": requested_argv,
            "effective_argv": argv,
            "argv_normalizations": normalizations,
        }
        payload = result.get("payload")
        if isinstance(payload, dict):
            payload.update(probe_metadata)
        else:
            result["probe"] = probe_metadata
        record = {
            "target": self.target.model_dump(mode="json"),
            "result": result,
        }
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        record_path = self.evidence_dir / f"{self.target.sha256}.json"
        existing = _read_evidence_record(record_path)
        previous_attempts = existing.get("attempts", []) if isinstance(existing, dict) else []
        if not isinstance(previous_attempts, list):
            previous_attempts = []
        if not previous_attempts and isinstance(existing, dict) and isinstance(existing.get("result"), dict):
            previous_attempts = [{"attempt": 1, "result": existing["result"]}]
        attempt = {
            "attempt": len(previous_attempts) + 1,
            **probe_metadata,
            "result": result,
        }
        record["attempts"] = [*previous_attempts, attempt]
        temporary_path = record_path.with_suffix(".json.tmp")
        temporary_path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary_path.replace(record_path)
        return json.dumps(result, ensure_ascii=False)


def _normalize_probe_argv(value: Any, target: EmulationTarget) -> tuple[Any, list[str]]:
    if not isinstance(value, list) or not value:
        return value, []
    if not isinstance(value[0], str):
        return list(value), []
    duplicate_tokens = {
        target.path.as_posix(),
        target.relative_path,
        f"/firmware/{target.relative_path}",
    }
    if value[0] not in duplicate_tokens:
        return list(value), []
    return list(value[1:]), [
        "Removed a duplicate target path from argv; argv is defined as arguments after the executable."
    ]


def _read_evidence_record(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _json_safe(value: Any) -> Any:
    try:
        json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(value)
    return value


def _evidence_history_budget(context: Any | None) -> int:
    try:
        configured = int(context.get("history_tool_keep_chars", 3000) or 3000) if context else 3000
    except (TypeError, ValueError):
        configured = 3000
    return max(2, configured - 180)


def _compact_preflight(result: EmulationPreflight) -> dict[str, Any]:
    return {
        "target": result.target.as_posix(),
        "status": result.status,
        "interpreter": result.interpreter,
        "needed_libraries": result.needed_libraries,
        "missing_libraries": result.missing_libraries,
        "limitations": result.limitations[:4],
    }


def _compact_evidence_record(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        return {"error": "invalid evidence record"}
    target = record.get("target")
    if not isinstance(target, dict):
        target = {}
    attempts = record.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        attempts = [{"attempt": 1, "result": record.get("result", {})}]
    selected_attempts = attempts
    omitted_attempts = 0
    if len(attempts) > 8:
        selected_attempts = [*attempts[:4], *attempts[-4:]]
        omitted_attempts = len(attempts) - len(selected_attempts)
    compact = {
        "target": str(target.get("relative_path") or target.get("path") or "")[:160],
        "sha256": str(target.get("sha256") or ""),
        "attempts": [_compact_attempt(attempt, index) for index, attempt in enumerate(selected_attempts, 1)],
    }
    if omitted_attempts:
        compact["omitted_attempts"] = omitted_attempts
    return compact


def _compact_attempt(attempt: Any, fallback_number: int) -> dict[str, Any]:
    if not isinstance(attempt, dict):
        return {"attempt": fallback_number, "status": "invalid"}
    result = attempt.get("result")
    if not isinstance(result, dict):
        result = {}
    payload = result.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    probe_metadata = result.get("probe")
    if not isinstance(probe_metadata, dict):
        probe_metadata = {}
    return {
        "attempt": attempt.get("attempt", fallback_number),
        "requested_argv": attempt.get("requested_argv", payload.get("requested_argv", probe_metadata.get("requested_argv", []))),
        "effective_argv": attempt.get("effective_argv", payload.get("effective_argv", probe_metadata.get("effective_argv", []))),
        "status": payload.get("status") or ("completed" if result.get("ok") is True else "error"),
        "exit_code": payload.get("exit_code"),
        "timed_out": payload.get("timed_out"),
        "filesystem_isolation": payload.get("filesystem_isolation"),
        "network_isolation": payload.get("network_isolation"),
        "stdout_excerpt": _clip(payload.get("stdout_excerpt")),
        "stderr_excerpt": _clip(payload.get("stderr_excerpt")),
        "error": result.get("error"),
    }


def _clip(value: Any, limit: int = 180) -> str:
    if not isinstance(value, str):
        return ""
    return value if len(value) <= limit else f"{value[:limit]}..."


def _bounded_json(payload: dict[str, Any], budget: int) -> str:
    if budget < 2:
        return ""
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= budget:
        return text
    for record in payload.get("records", []):
        if not isinstance(record, dict):
            continue
        for attempt in record.get("attempts", []):
            if isinstance(attempt, dict):
                attempt.pop("stdout_excerpt", None)
                attempt.pop("stderr_excerpt", None)
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= budget:
        return text
    minimal = {
        "preflight": [
            {"target": item.get("target", ""), "status": item.get("status", "")}
            for item in payload.get("preflight", [])
            if isinstance(item, dict)
        ],
        "records": [
            {
                "target": item.get("target", ""),
                "attempts": [
                    {
                        "attempt": attempt.get("attempt"),
                        "status": attempt.get("status"),
                        "exit_code": attempt.get("exit_code"),
                    }
                    for attempt in item.get("attempts", [])
                    if isinstance(attempt, dict)
                ],
                "omitted_attempts": item.get("omitted_attempts", 0),
            }
            for item in payload.get("records", [])
            if isinstance(item, dict)
        ],
        "record_count": payload.get("record_count", 0),
        "details_available": payload.get("full_records_dir", ""),
    }
    text = json.dumps(minimal, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= budget:
        return text
    fallback = {
        "record_count": payload.get("record_count", 0),
        "targets": [
            {
                "target": item.get("target", ""),
                "omitted_attempts": item.get("omitted_attempts", 0),
            }
            for item in minimal["records"]
        ],
        "details_available": payload.get("full_records_dir", ""),
    }
    text = json.dumps(fallback, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= budget:
        return text
    compact_fallback = {
        "record_count": payload.get("record_count", 0),
        "targets": [
            {
                "target": _clip(str(item.get("target", "")), 80),
                "omitted_attempts": item.get("omitted_attempts", 0),
            }
            for item in minimal["records"]
        ],
    }
    text = json.dumps(compact_fallback, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= budget:
        return text
    return "{}"
