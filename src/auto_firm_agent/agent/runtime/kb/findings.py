import re
from pathlib import Path
from typing import Any

from auto_firm_agent.agent.runtime.verification import (
    finding_limitations,
    finding_status,
    verification_result_for_record,
    verification_status,
)
from auto_firm_agent.analysis.models import EntryPoint, Finding, Sink
from auto_firm_agent.agent_core.firmware.tools.kb_records import source_finding_record


def is_vulnerability_report(record: dict[str, Any]) -> bool:
    source_record = source_finding_record(record)
    try:
        risk_score = float(source_record.get("risk_score", 0) or 0)
    except (TypeError, ValueError):
        return False
    if risk_score <= 0.5:
        return False
    return bool(source_record.get("description") or source_record.get("name"))


def finding_from_firmhive_record(
    index: int,
    record: dict[str, Any],
    firmware_path: Path,
    verification_records: list[dict[str, Any]],
) -> Finding:
    source_record = source_finding_record(record)
    finding_id = f"FIRMHIVE-{index:03d}"
    location = str(source_record.get("location") or "")
    description = str(source_record.get("description") or source_record.get("name") or "FirmHive finding")
    notes = str(source_record.get("notes") or "")
    snippet = str(source_record.get("code_snippet") or "")
    verification_result = verification_result_for_record(source_record, verification_records)
    verification_status_value = verification_status(verification_result)
    affected_files, has_explicit_paths = _affected_files(source_record, firmware_path)
    path_evidence_complete = has_explicit_paths and all(path.exists() for path in affected_files)
    if verification_status_value == "confirmed" and not path_evidence_complete:
        verification_status_value = "triage"
    verified = verification_status_value == "confirmed"
    full_chain = verified and _full_chain_verification(verification_result)
    entry = EntryPoint(
        id=f"{finding_id}-ENTRY",
        kind="firmhive_observation",
        file=affected_files[0],
        evidence=description,
        external_input=_external_inputs(source_record),
    )
    sink = Sink(
        id=f"{finding_id}-SINK",
        kind=_finding_type(source_record),
        file=affected_files[0],
        line=_line_from_location(location),
        evidence=snippet or description,
    )
    return Finding(
        id=finding_id,
        type=_finding_type(source_record),
        severity=_severity(source_record.get("risk_score")),
        confidence="high" if verified else _confidence(source_record.get("confidence")),
        status=finding_status(verification_status_value),
        chain_status="complete" if full_chain else "incomplete",
        full_chain=full_chain,
        affected_files=affected_files,
        entry_points=[entry],
        sinks=[sink],
        route=[path.as_posix() for path in affected_files],
        root_cause=description,
        external_trigger_evidence=", ".join(_external_inputs(source_record)) or "FirmHive analysis",
        impact=notes or description,
        poc=None,
        limitations=[
            *finding_limitations(verification_status_value, verification_result, verified),
            *(
                ["Confirmed verification cited missing firmware path(s)."]
                if verified is False and not path_evidence_complete
                else []
            ),
        ],
        raw_evidence_refs=[item for item in [location, description, snippet, notes] if item],
    )


def _full_chain_verification(verification_result: object) -> bool:
    if not isinstance(verification_result, dict):
        return False
    return all(
        verification_result.get(field) == "yes"
        for field in ("artifact_correct", "source_controlled", "chain_complete", "security_impact")
    )


def _affected_files(record: dict[str, Any], firmware_path: Path) -> tuple[list[Path], bool]:
    candidates: list[Path] = []
    context_dir = str(record.get("dir_path") or "").strip()
    for value in [
        record.get("file_path"),
        record.get("location"),
        *list(record.get("link_identifiers") or []),
    ]:
        path = _path_from_text(str(value or ""), firmware_path, context_dir)
        if path is not None and path not in candidates:
            candidates.append(path)
    has_explicit_paths = bool(candidates)
    if not candidates:
        candidates = [firmware_path]
    return candidates, has_explicit_paths


def _path_from_text(text: str, firmware_path: Path, context_dir: str = "") -> Path | None:
    if not text:
        return None
    token = text.split(":", 1)[0].split(" (", 1)[0].strip()
    if " " in token:
        token = token.split(None, 1)[0]
    if not token or token in {"QUERY_STRING", "system"}:
        return None
    path = Path(token)
    if path.is_absolute():
        try:
            path.relative_to(firmware_path)
            return path
        except ValueError:
            rootfs_path = firmware_path / "squashfs-root" / token.lstrip("/")
            if rootfs_path.exists():
                return rootfs_path
            if context_dir:
                context_path = firmware_path / context_dir / Path(token).name
                if context_path.exists():
                    return context_path
            return None
    if "/" in token or token.startswith("."):
        return firmware_path / token.lstrip("/")
    return None


def _finding_type(record: dict[str, Any]) -> str:
    text = " ".join(str(record.get(key) or "") for key in ("name", "description", "notes", "code_snippet")).lower()
    if any(token in text for token in ("command", "system(", "exec", "os.execute")):
        return "command_injection"
    if any(token in text for token in ("strcpy", "overflow", "memory")):
        return "memory_misuse"
    if any(token in text for token in ("auth", "unauthorized")):
        return "unauthorized_access"
    if any(token in text for token in ("version", "disclosure", "leak", "exposed", "sensitive")):
        return "info_disclosure"
    if any(token in text for token in ("dns rebinding", "rebind_protection", "rebind_localhost")):
        return "dns_rebinding"
    if any(token in text for token in ("world-writable", "group-writable", "chmod 0777", "permission", "permissions")):
        return "insecure_permission"
    if any(token in text for token in ("path traversal", "traversal", "symlink", "../")):
        return "path_traversal"
    if any(token in text for token in ("default", "weak", "disabled", "config", "configuration", "uci")):
        return "configuration_weakness"
    return "configuration_weakness"


def _severity(value: object) -> str:
    score = _score(value)
    if score >= 8:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def _confidence(value: object) -> str:
    score = _score(value)
    if score >= 7:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def _score(value: object) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _line_from_location(location: str) -> int:
    match = re.search(r":(\d+)(?:\D|$)", location)
    return int(match.group(1)) if match else 0


def _external_inputs(record: dict[str, Any]) -> list[str]:
    values = [str(value) for value in record.get("link_identifiers") or []]
    return [value for value in values if any(token in value.lower() for token in ("query", "param", "input", "nvram", "http"))]
