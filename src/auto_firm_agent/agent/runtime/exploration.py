from __future__ import annotations

from pathlib import Path
from typing import Any

from auto_firm_agent.inventory.models import Inventory


STRONG_KINDS = {"web", "script", "startup", "elf", "archive", "binary"}
MEDIUM_KINDS = {"config"}
WEB_HINTS = {"www", "htdocs", "cgi-bin", "web", "html", "hnap", "HNAP1", "luci"}
STARTUP_HINTS = {"init.d", "rc.d"}
UNKNOWN_FILE_THRESHOLD = 20
INITIAL_DELEGATION_BUDGETS = {"full_delegate", "llm_triage"}
INITIAL_DIRECTORY_PRIORITY = {
    "www": 0,
    "htdocs": 0,
    "web": 0,
    "cgi-bin": 0,
    "hnap": 0,
    "hnap1": 0,
    "etc": 1,
    "sbin": 2,
    "bin": 3,
    "usr": 4,
    "opt": 5,
    "lib": 6,
}


def build_exploration_index(inventory: Inventory) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    direct_child_directories: set[tuple[str, str]] = set()

    for asset in inventory.assets:
        parts = Path(asset.relative_path).parts
        directories = _ancestor_dirs(parts)
        for directory in directories:
            record = records.setdefault(directory, _empty_record(directory))
            record["recursive_file_count"] += 1
            record["kind_counts"][asset.kind] = record["kind_counts"].get(asset.kind, 0) + 1
            if asset.kind in STRONG_KINDS or asset.kind in MEDIUM_KINDS or asset.is_symlink:
                record["interesting_assets"].append(asset.relative_path)
            if _is_direct_child(parts, directory):
                record["direct_file_count"] += 1
        for directory in directories[1:]:
            parent = _parent_dir(directory)
            if parent:
                direct_child_directories.add((parent, directory))

    for parent, _child in direct_child_directories:
        if parent in records:
            records[parent]["direct_dir_count"] += 1

    for record in records.values():
        _finalize_record(record)
    return dict(sorted(records.items()))


def summarize_exploration_index(index: dict[str, dict[str, Any]], max_records: int = 16) -> str:
    if not index:
        return ""
    rows = sorted(
        index.values(),
        key=lambda item: (-int(item.get("risk_score", 0) or 0), str(item.get("path", ""))),
    )[:max_records]
    lines = ["Runtime exploration budget is available for directory triage."]
    for record in rows:
        reasons = "; ".join(record.get("reasons", [])[:3])
        lines.append(
            f"- {record.get('path')}: {record.get('budget_class')} "
            f"score={record.get('risk_score')} files={record.get('recursive_file_count')}"
            f"{' reasons=' + reasons if reasons else ''}"
        )
    omitted = len(index) - len(rows)
    if omitted > 0:
        lines.append(f"- ... {omitted} more directories omitted")
    return "\n".join(lines)


def select_initial_delegation_targets(
    index: dict[str, dict[str, Any]],
    max_targets: int = 4,
) -> tuple[str, ...]:
    """Select one deterministic wave of high-value top-level directories."""
    if max_targets < 1:
        return ()
    candidates = [
        record
        for path, record in index.items()
        if path not in {"", "."}
        and "/" not in path
        and record.get("budget_class") in INITIAL_DELEGATION_BUDGETS
    ]
    candidates.sort(
        key=lambda record: (
            INITIAL_DIRECTORY_PRIORITY.get(str(record.get("path", "")).lower(), 100),
            -int(record.get("risk_score", 0) or 0),
            str(record.get("path", "")),
        )
    )
    return tuple(str(record["path"]) for record in candidates[:max_targets])


def _ancestor_dirs(parts: tuple[str, ...]) -> list[str]:
    if len(parts) <= 1:
        return ["."]
    return ["/".join(parts[:index]) for index in range(1, len(parts))]


def _empty_record(directory: str) -> dict[str, Any]:
    return {
        "path": directory,
        "asset_count": 0,
        "direct_file_count": 0,
        "direct_dir_count": 0,
        "recursive_file_count": 0,
        "kind_counts": {},
        "interesting_assets": [],
        "risk_score": 0,
        "budget_class": "inventory_only",
        "reasons": [],
        "probe_commands": [],
        "remaining_unknowns": [],
    }


def _finalize_record(record: dict[str, Any]) -> None:
    kind_counts = record["kind_counts"]
    record["asset_count"] = record["recursive_file_count"]
    score = 0
    reasons: list[str] = []
    path_parts = set(str(record["path"]).split("/"))

    if path_parts & WEB_HINTS:
        score += 35
        reasons.append("web surface")
    if path_parts & STARTUP_HINTS:
        score += 25
        reasons.append("startup path")

    strong_families = 0
    for kind in sorted(STRONG_KINDS):
        count = int(kind_counts.get(kind, 0) or 0)
        if not count:
            continue
        strong_families += 1
        score += _strong_kind_score(kind, count)
        reasons.append(f"{kind} asset")

    config_count = int(kind_counts.get("config", 0) or 0)
    if config_count:
        score += min(30, 20 + max(0, config_count - 1) * 3)
        reasons.append("config asset")

    if int(kind_counts.get("file", 0) or 0) >= UNKNOWN_FILE_THRESHOLD:
        score += 20
        reasons.append("many plain files")
        record["remaining_unknowns"].append("many plain files need representative sampling")

    if not reasons:
        reasons.append("plain files only")

    score = min(score, 100)
    record["risk_score"] = score
    record["reasons"] = reasons
    record["interesting_assets"] = _dedupe(record["interesting_assets"])[:12]
    record["probe_commands"] = _probe_commands(record)
    record["budget_class"] = _budget_class(score, strong_families, bool(config_count), record["remaining_unknowns"])


def _strong_kind_score(kind: str, count: int) -> int:
    base = {
        "web": 35,
        "script": 35,
        "startup": 35,
        "elf": 35,
        "binary": 35,
        "archive": 30,
    }.get(kind, 25)
    return min(45, base + max(0, count - 1) * 5)


def _budget_class(score: int, strong_families: int, has_config: bool, unknowns: list[str]) -> str:
    if score >= 80 or strong_families >= 2:
        return "full_delegate"
    if score >= 55:
        return "llm_triage"
    if score >= 20 or has_config or unknowns:
        return "cheap_probe"
    return "inventory_only"


def _probe_commands(record: dict[str, Any]) -> list[str]:
    assets = record.get("interesting_assets", [])
    commands: list[str] = []
    for asset in assets[:3]:
        name = Path(asset).name
        rel = _relative_to_record(record["path"], asset)
        if name:
            commands.append(f"file {rel}")
        kind_counts = record.get("kind_counts", {})
        if kind_counts.get("script") or kind_counts.get("config") or kind_counts.get("web"):
            commands.append(f"head -80 {rel}")
    return _dedupe(commands)[:4]


def _relative_to_record(directory: str, asset: str) -> str:
    if directory == ".":
        return asset
    prefix = f"{directory}/"
    if asset.startswith(prefix):
        return asset[len(prefix):]
    return asset


def _is_direct_child(parts: tuple[str, ...], directory: str) -> bool:
    if directory == ".":
        return len(parts) == 1
    return len(parts) == len(Path(directory).parts) + 1


def _parent_dir(directory: str) -> str:
    parent = Path(directory).parent.as_posix()
    return "." if parent == "." else parent


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
