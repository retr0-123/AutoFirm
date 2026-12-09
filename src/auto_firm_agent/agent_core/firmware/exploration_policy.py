from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from auto_firm_agent.agent_core.context import FlexibleContext

if TYPE_CHECKING:
    from auto_firm_agent.agent_core.firmware.delegator.scope import ScopedTarget


LOW_DELEGATION_BUDGETS = {"inventory_only", "cheap_probe"}


def exploration_record_for_relative_path(
    context: FlexibleContext,
    relative_path: str,
) -> tuple[str, dict[str, Any]] | tuple[None, None]:
    index = context.get("runtime_exploration_index")
    if not isinstance(index, dict):
        return None, None

    normalized = _normalize_relative_path(relative_path)
    for candidate in _path_candidates(normalized):
        record = index.get(candidate)
        if isinstance(record, dict):
            return candidate, record
    return None, None


def format_current_directory_policy(context: FlexibleContext) -> str:
    current_dir = context.get("current_dir")
    base_path = context.get("base_path")
    if not isinstance(current_dir, str) or not isinstance(base_path, str):
        return ""
    try:
        rel_dir = os.path.relpath(current_dir, base_path)
    except ValueError:
        return ""

    policy_path, record = exploration_record_for_relative_path(context, rel_dir)
    if not record:
        return ""
    return format_exploration_policy(record, fallback_path=rel_dir, policy_path=policy_path)


def format_exploration_policy(
    record: dict[str, Any],
    *,
    fallback_path: str,
    policy_path: str | None = None,
) -> str:
    lines = [
        "Exploration policy for current directory:",
        f"- path: {record.get('path') or fallback_path}",
        f"- budget_class: {record.get('budget_class', 'unknown')}",
        f"- risk_score: {record.get('risk_score', 0)}",
    ]
    if policy_path and policy_path != fallback_path:
        lines.append(f"- inherited_from: {policy_path}")
    reasons = record.get("reasons")
    if isinstance(reasons, list) and reasons:
        lines.append(f"- reasons: {'; '.join(str(reason) for reason in reasons[:4])}")
    probes = record.get("probe_commands")
    if isinstance(probes, list) and probes:
        lines.append("- recommended probes:")
        lines.extend(f"  - {probe}" for probe in probes[:4])
    unknowns = record.get("remaining_unknowns")
    if isinstance(unknowns, list) and unknowns:
        lines.append(f"- remaining_unknowns: {'; '.join(str(item) for item in unknowns[:3])}")
    return "\n".join(lines)


def exploration_budget_delegation_skip(
    context: FlexibleContext,
    dir_name: Any,
    target: ScopedTarget,
) -> dict[str, Any] | None:
    relative_target = os.path.relpath(target.resolved_path, target.firmware_root)
    policy_path, record = exploration_record_for_relative_path(context, relative_target)
    if not record:
        return None

    budget_class = record.get("budget_class")
    if budget_class not in LOW_DELEGATION_BUDGETS:
        return None

    probes = record.get("probe_commands")
    unknowns = record.get("remaining_unknowns")
    return {
        "not_delegated": True,
        "reason": "exploration_budget",
        "target": dir_name,
        "scope": relative_target,
        "guidance": (
            "Delegation was downgraded by the deterministic exploration budget. "
            "Run the recommended local probe in the current agent before creating a child agent."
        ),
        "budget_class": budget_class,
        "risk_score": record.get("risk_score", 0),
        "reasons": record.get("reasons", []),
        "recommended_probe": probes if isinstance(probes, list) else [],
        "remaining_unknowns": unknowns if isinstance(unknowns, list) else [],
        "policy_path": policy_path,
    }


def _normalize_relative_path(path: str) -> str:
    normalized = os.path.normpath(path or ".").replace(os.sep, "/")
    return "." if normalized in {"", "."} else normalized.lstrip("/")


def _path_candidates(path: str) -> list[str]:
    candidates = [path]
    while "/" in path:
        path = path.rsplit("/", 1)[0]
        candidates.append(path)
    if "." not in candidates:
        candidates.append(".")
    return candidates
