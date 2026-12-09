import json
import re
from pathlib import Path
from typing import Any


def collect_finish_finding_records(output_dir: str | Path) -> list[dict[str, Any]]:
    """Collect structured findings from agent finish messages.

    This is used by no-shared-memory runs, where KB tools are disabled and
    `knowledge_base.jsonl` is intentionally absent.
    """
    root = Path(output_dir)
    if not root.exists():
        return []
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for message_path in sorted(root.rglob("message.jsonl")):
        for message in _read_jsonl(message_path):
            for record in _records_from_message(message, message_path):
                key = (str(record.get("location") or ""), str(record.get("description") or record.get("name") or ""))
                if key in seen:
                    continue
                seen.add(key)
                records.append(record)
    return records


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="ignore").splitlines()
    except OSError:
        return records
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _records_from_message(message: dict[str, Any], message_path: Path) -> list[dict[str, Any]]:
    if message.get("role") != "assistant":
        return []
    content = _parse_jsonish(message.get("content"))
    if not isinstance(content, dict):
        return []
    if content.get("action") not in {"finish", "finalize"} and content.get("status") != "complete":
        return []
    action_input = content.get("action_input")
    if not isinstance(action_input, dict):
        return []
    final_response = action_input.get("final_response", action_input.get("result"))
    return _records_from_final_response(final_response, message_path)


def _records_from_final_response(value: Any, message_path: Path) -> list[dict[str, Any]]:
    value = _parse_jsonish(value)
    if isinstance(value, list):
        return [
            record
            for item in value
            for record in _records_from_final_response(item, message_path)
        ]
    if not isinstance(value, dict):
        if isinstance(value, str):
            return _records_from_supported_prose(value, message_path)
        return []

    candidates: list[Any] = []
    findings = value.get("findings")
    if isinstance(findings, list):
        candidates.extend(findings)
    finding = value.get("finding")
    if isinstance(finding, dict):
        candidates.append(finding)
    if _looks_like_finding(value):
        candidates.append(value)

    records: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        record = _normalize_finding_record(candidate, message_path)
        if record is not None:
            records.append(record)
    return records


def _records_from_supported_prose(text: str, message_path: Path) -> list[dict[str, Any]]:
    match = re.search(
        r"Supported findings?[^:\n]*:\s*(.*?)(?=\n\s*\n|$)",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if match is None:
        return []
    section = match.group(1)
    bullets = re.findall(r"^\s*[-*]\s+(.+?)\s*$", section, flags=re.MULTILINE)
    if not bullets:
        bullets = [section.strip()] if section.strip() else []
    paths = _prose_paths(text)
    records: list[dict[str, Any]] = []
    for bullet in bullets:
        description = bullet.strip()
        if not description or re.search(r"\bnone\b|\bno supported\b", description, flags=re.IGNORECASE):
            continue
        affected_paths = _prose_paths(description) or [
            path for path in paths
            if Path(path).name.lower() in description.lower()
        ]
        candidate = {
            "description": description,
            "affected_files": affected_paths,
            "location": affected_paths[0] if affected_paths else "",
            "evidence": description,
            "risk_score": _prose_risk_score(description),
            "confidence": 5.0,
            "verification_result": {
                "status": "potential",
                "artifact_correct": "partial",
                "source_controlled": "partial",
                "chain_complete": "partial",
                "security_impact": "partial",
                "reason": "The agent explicitly reported this item as a supported finding in its final summary.",
            },
            "notes": (
                "Explicitly reported as a supported finding in the final prose summary; "
                "the structured finding store was not called."
            ),
        }
        record = _normalize_finding_record(candidate, message_path)
        if record is not None:
            records.append(record)
    return records


def _prose_paths(text: str) -> list[str]:
    matches = [
        *re.findall(r"(?<![\w./-])/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", text),
        *re.findall(r"(?<![\w./-])[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", text),
    ]
    paths: list[str] = []
    for match in matches:
        path = match.rstrip('.,;:)]"').strip()
        if path.startswith("/"):
            path = path.lstrip("/")
        parts = [part for part in path.split("/") if part]
        if parts and parts[0] == "squashfs-root":
            parts = parts[1:]
        if len(parts) < 2 or len(set(parts)) == 1:
            continue
        normalized = "/".join(parts)
        if normalized not in paths:
            paths.append(normalized)
    return paths


def _prose_risk_score(description: str) -> float:
    text = description.lower()
    if any(marker in text for marker in ("command injection", "code execution", "rce")):
        return 8.0
    if any(marker in text for marker in ("private key", "credential", "password")):
        return 7.5
    return 6.0


def _normalize_finding_record(value: dict[str, Any], message_path: Path) -> dict[str, Any] | None:
    description = str(value.get("description") or value.get("root_cause") or value.get("summary") or "").strip()
    name = str(value.get("name") or value.get("title") or value.get("type") or "").strip()
    if not description and not name:
        return None
    risk_score = _score(value.get("risk_score", value.get("risk", value.get("score"))))
    if risk_score <= 0.5:
        return None
    confidence = _score(value.get("confidence", risk_score))
    location = _location(value)
    link_identifiers = _string_list(value.get("link_identifiers"))
    if not link_identifiers:
        link_identifiers = _string_list(value.get("affected_files"))
    record = {
        "name": name or _name_from_description(description),
        "location": location,
        "description": description or name,
        "link_identifiers": link_identifiers,
        "code_snippet": str(value.get("code_snippet") or value.get("evidence") or ""),
        "risk_score": risk_score,
        "confidence": confidence,
        "notes": str(value.get("notes") or value.get("limitations") or ""),
        "file_path": _file_path(value, location),
        "verification_result": value.get("verification_result"),
        "source": "no_memory_finish",
        "message_log": message_path.as_posix(),
    }
    return {key: item for key, item in record.items() if item not in ("", [], None)}


def _parse_jsonish(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
            if text.startswith("json"):
                text = text[4:].strip()
    if not text or text[0] not in "[{":
        return value
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return value


def _looks_like_finding(value: dict[str, Any]) -> bool:
    return any(key in value for key in ("description", "root_cause", "location", "risk_score", "code_snippet"))


def _score(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _string_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if isinstance(value, str) and value:
        return [value]
    return []


def _location(value: dict[str, Any]) -> str:
    location = value.get("location")
    if isinstance(location, str) and location:
        return location
    file_path = value.get("file_path")
    if isinstance(file_path, str) and file_path:
        return file_path
    affected_files = _string_list(value.get("affected_files"))
    return affected_files[0] if affected_files else ""


def _file_path(value: dict[str, Any], location: str) -> str:
    file_path = value.get("file_path")
    if isinstance(file_path, str) and file_path:
        return file_path
    if location:
        return location.split(":", 1)[0]
    affected_files = _string_list(value.get("affected_files"))
    return affected_files[0] if affected_files else ""


def _name_from_description(description: str) -> str:
    words = [word.strip(" ,.;:()[]{}").lower() for word in description.split()]
    slug = "-".join(word for word in words[:6] if word)
    return slug or "no-memory-finding"
