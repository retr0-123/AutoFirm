import os
from dataclasses import dataclass
from typing import Any

from auto_firm_agent.agent_core.context import FlexibleContext


@dataclass(frozen=True)
class ScopedTarget:
    resolved_path: str
    firmware_root: str
    scope_dir: str


def resolve_scoped_target(context: FlexibleContext, raw_path: str, *, target_kind: str) -> ScopedTarget:
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError(f"Error: A valid {target_kind} path is required for analysis.")

    relative_path = raw_path.lstrip("/")
    firmware_root = context.get("base_path")
    if not firmware_root or not os.path.isdir(firmware_root):
        raise ValueError("Missing valid firmware root directory 'base_path' in context, cannot resolve path.")

    scope_dir = context.get("current_dir")
    if not scope_dir or not os.path.isdir(scope_dir):
        raise ValueError("Missing valid working directory 'current_dir' in context, cannot perform scope check.")

    predicate = os.path.isfile if target_kind == "file" else os.path.isdir
    resolved_path_from_current = os.path.normpath(os.path.join(scope_dir, relative_path))
    resolved_path_from_root = os.path.normpath(os.path.join(firmware_root, relative_path))

    if os.path.exists(resolved_path_from_current) and predicate(resolved_path_from_current):
        resolved_path = resolved_path_from_current
    elif os.path.exists(resolved_path_from_root) and predicate(resolved_path_from_root):
        resolved_path = resolved_path_from_root
    else:
        resolved_path = resolved_path_from_current

    real_firmware_root = os.path.realpath(firmware_root)
    real_scope_dir = os.path.realpath(scope_dir)
    real_resolved_path = os.path.realpath(resolved_path)

    if os.path.commonpath([real_resolved_path, real_firmware_root]) != real_firmware_root:
        raise ValueError(f"The provided path '{raw_path}' is invalid, may contain '..' or point outside the firmware root directory.")

    if os.path.commonpath([real_resolved_path, real_scope_dir]) != real_scope_dir:
        current_dir_name = os.path.relpath(scope_dir, firmware_root)
        label = target_kind.capitalize()
        raise ValueError(
            f"Access denied: {label} '{raw_path}' is not within your current working directory '{current_dir_name}'. "
            f"You are strictly restricted to analyzing paths within '{current_dir_name}' only."
        )

    if not predicate(resolved_path):
        raise ValueError(f"The specified path '{raw_path}' is not a valid {target_kind}.")

    return ScopedTarget(resolved_path=resolved_path, firmware_root=firmware_root, scope_dir=scope_dir)


def apply_file_scope(sub_agent_context: FlexibleContext, target: ScopedTarget) -> FlexibleContext:
    sub_agent_context.set("file_path", target.resolved_path)
    sub_agent_context.set("file_name", os.path.basename(target.resolved_path))
    sub_agent_context.set("current_dir", os.path.dirname(target.resolved_path))
    return sub_agent_context


def apply_directory_scope(sub_agent_context: FlexibleContext, target: ScopedTarget) -> FlexibleContext:
    sub_agent_context.set("current_dir", target.resolved_path)
    sub_agent_context.set("file_path", None)
    return sub_agent_context


def _same_real_path(left: str, right: str) -> bool:
    return os.path.realpath(left) == os.path.realpath(right)


def _skip_payload(*, reason: str, target: str, scope: str, guidance: str) -> dict[str, Any]:
    return {
        "not_delegated": True,
        "reason": reason,
        "target": target,
        "scope": scope,
        "guidance": guidance,
    }


def current_directory_delegation_skip(context: FlexibleContext, dir_name: Any) -> dict[str, Any] | None:
    if not isinstance(dir_name, str) or not dir_name:
        return None
    try:
        target = resolve_scoped_target(context, dir_name, target_kind="directory")
    except ValueError:
        return None
    if not _same_real_path(target.resolved_path, target.scope_dir):
        return None
    return _skip_payload(
        reason="current_scope",
        target=dir_name,
        scope=os.path.relpath(target.resolved_path, target.firmware_root),
        guidance=(
            "Delegation was skipped because the requested directory is the current agent scope. "
            "Inspect it locally and finish with a compact summary when no concrete child target remains."
        ),
    )


def current_file_delegation_skip(context: FlexibleContext, file_name: Any) -> dict[str, Any] | None:
    if not isinstance(file_name, str) or not file_name:
        return None
    current_file = context.get("file_path")
    if not isinstance(current_file, str) or not current_file:
        return None
    try:
        target = resolve_scoped_target(context, file_name, target_kind="file")
    except ValueError:
        return None
    if not _same_real_path(target.resolved_path, current_file):
        return None
    return _skip_payload(
        reason="current_file",
        target=file_name,
        scope=os.path.relpath(target.resolved_path, target.firmware_root),
        guidance=(
            "Delegation was skipped because the requested file is already the current agent focus. "
            "Inspect it locally and finish with supported findings or an empty findings list."
        ),
    )
