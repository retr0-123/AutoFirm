"""
Directory-related delegators for analyzing subdirectories within firmware.
"""
import os
from typing import Any, Dict, Optional, List

from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.core.assistants import BaseAssistant, ParallelBaseAssistant
from auto_firm_agent.agent_core.firmware.exploration_policy import exploration_budget_delegation_skip
from auto_firm_agent.agent_core.firmware.delegator.scope import (
    apply_directory_scope,
    current_directory_delegation_skip,
    resolve_scoped_target,
)


def directory_inventory_hint(path: str, firmware_root: str, max_entries: int = 40) -> str:
    try:
        entries = sorted(os.scandir(path), key=lambda entry: (not entry.is_dir(follow_symlinks=False), entry.name))
    except OSError as error:
        return f"Directory inventory hint unavailable: {error}"

    rel_path = os.path.relpath(path, firmware_root)
    lines = [
        f"Known immediate entries for '{rel_path}' from deterministic runtime inspection.",
        "Use this to avoid spending initial turns on simple directory enumeration.",
    ]
    for entry in entries[:max_entries]:
        label = "dir" if entry.is_dir(follow_symlinks=False) else "file"
        suffix = ""
        if entry.is_symlink():
            try:
                suffix = f" -> {os.readlink(entry.path)}"
            except OSError:
                suffix = " -> <unreadable>"
            label = "symlink"
        elif entry.is_file(follow_symlinks=False):
            try:
                suffix = f" ({entry.stat(follow_symlinks=False).st_size} bytes)"
            except OSError:
                suffix = ""
        lines.append(f"- [{label}] {entry.name}{suffix}")
    omitted = len(entries) - max_entries
    if omitted > 0:
        lines.append(f"- ... {omitted} more entries omitted")
    return "\n".join(lines)


def _directory_inventory_hint_for_task(context: FlexibleContext, dir_name: Any) -> str:
    if not isinstance(dir_name, str) or not dir_name:
        return ""
    try:
        target = resolve_scoped_target(context, dir_name, target_kind="directory")
    except ValueError:
        return ""
    return directory_inventory_hint(target.resolved_path, target.firmware_root)


def _deep_directory_task(dir_name: str) -> str:
    return (
        f"Focus on directory '{dir_name}'. Triage likely attacker entries, privileged sinks, "
        "config/service handoffs, and binary handoffs. Do not recursively delegate broad directory "
        "waves; delegate only a small number of concrete high-value files if needed, then finish."
    )


class _DirectoryDelegatorMixin:
    def _delegation_skip_payload(self, **task_details: Any) -> Optional[Dict[str, Any]]:
        dir_name = task_details.get("dir_name")
        current_scope_skip = current_directory_delegation_skip(self.context, dir_name)
        if current_scope_skip:
            return current_scope_skip
        if not isinstance(dir_name, str) or not dir_name:
            return None
        try:
            target = resolve_scoped_target(self.context, dir_name, target_kind="directory")
        except ValueError:
            return None
        return exploration_budget_delegation_skip(self.context, dir_name, target)

    def _prepare_sub_agent_context(self, sub_agent_context: FlexibleContext, **task_details: Any) -> FlexibleContext:
        target = resolve_scoped_target(self.context, task_details.get("dir_name"), target_kind="directory")
        return apply_directory_scope(sub_agent_context, target)

    def _build_sub_agent_prompt(self, usr_init_msg: Optional[str], **task_details: Any) -> str:
        task = task_details.get("task")
        if task is None:
            task_index = task_details.get("task_index")
            task = (
                f"No directory analysis task provided #{task_index + 1}."
                if isinstance(task_index, int)
                else "No directory analysis task provided."
            )
        inventory_hint = _directory_inventory_hint_for_task(self.context, task_details.get("dir_name"))
        root_request = usr_init_msg or self._root_goal_summary()
        prompt = f"User initial request:\n{root_request}\n\nCurrent task:\n{task}"
        return f"{prompt}\n\n{inventory_hint}" if inventory_hint else prompt


class DeepDirectoryAnalysisAssistant(_DirectoryDelegatorMixin, BaseAssistant):
    name = "DeepDirectoryAnalysisAssistant"
    description = """
    Agent for deep analysis of a specified subdirectory within your current directory scope.
    Can only analyze subdirectories in the current directory (direct children or deeper nested directories).
    Use simple relative paths like 'hnap' or 'subdir/nested' for directories in your scope.
    Suitable for targeted analysis of one high-value subdirectory. The sub-agent should triage locally, inspect concrete entry/sink candidates, and finish with a compact summary. Do not use this for recursive filesystem crawling.
    """
    parameters = {
        "type": "object",
        "properties": {
            "dir_name": {
                "type": "string",
                "description": "The directory path relative to your current directory (e.g., 'hnap', 'init.d'). You can only access subdirectories within your current directory scope."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["dir_name"],
        "description": "Object containing the directory analysis target. Use paths relative to your current working directory."
    }
    timeout = 9600

    def _get_sub_agent_task_details(self, **kwargs: Any) -> Dict[str, Any]:
        dir_name = kwargs.get("dir_name")
        if not dir_name or not isinstance(dir_name, str):
            return {"task": "Error: A valid directory name is required for analysis."}
        
        return {
            "task": _deep_directory_task(dir_name),
            "dir_name": dir_name
        }



class ParallelDeepDirectoryAnalysisDelegator(_DirectoryDelegatorMixin, ParallelBaseAssistant):
    name = "ParallelDeepDirectoryAnalysisDelegator"
    description = """
    Deep directory analysis delegator - distributes analysis tasks for multiple subdirectories within your current directory scope to sub-agents for parallel processing.
    Can only analyze subdirectories in the current directory (direct children or deeper nested directories).
    Use simple relative paths for directories in your scope.
    Suitable for one bounded parallel wave over a small set of high-value subdirectories. Use only when the targets are independent and concrete. Do not call this from a delegated directory agent for recursive broad crawling.
    """
    parameters = {
        "type": "object",
        "properties": {
            "dir_names": {
                "type": "array",
                "items": {
                    "type": "string",
                    "description": "The directory path relative to your current directory (e.g., 'hnap', 'init.d'). You can only access subdirectories within your current directory scope."
                },
                "description": "List of directory paths to be analyzed in parallel. Use paths relative to your current working directory."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["dir_names"],
        "description": "Object containing the list of directory analysis targets within your current directory scope."
    }
    timeout = 9600

    def _extract_task_list(self, **kwargs: Any) -> List[Dict[str, Any]]:
        dir_names = kwargs.get("dir_names", [])
        return [{"dir_name": dir_name} for dir_name in dir_names]

    def _get_sub_agent_task_details(self, **task_item: Any) -> Dict[str, Any]:
        dir_name = task_item.get("dir_name")
        if not dir_name or not isinstance(dir_name, str):
            return {"task": "Error: A valid directory name is required for parallel analysis."}
        
        return {
            "task": _deep_directory_task(dir_name),
            "dir_name": dir_name
        }



class DescriptiveDirectoryAnalysisAssistant(_DirectoryDelegatorMixin, BaseAssistant):
    name = "DescriptiveDirectoryAnalysisAssistant"
    description = """
    Agent for deep analysis of a specified subdirectory within your current directory scope with a custom task description.
    Can only analyze subdirectories in the current directory (direct children or deeper nested directories).
    Use simple relative paths for directories in your scope.
    Suitable for deep analysis tasks of a single subdirectory with specific instructions. You can decide the next analysis task after observing the result of a single step. For targeted analysis such as verification tasks, it is highly recommended to use this agent.
    """
    parameters = {
        "type": "object",
        "properties": {
            "dir_name": {
                "type": "string",
                "description": "The directory path relative to your current directory (e.g., 'hnap', 'init.d'). You can only access subdirectories within your current directory scope."
            },
            "task": {
                "type": "string",
                "description": "Specific task description on how to analyze the directory."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["dir_name", "task"],
        "description": "Object containing the directory analysis target and detailed task description. Use paths relative to your current working directory."
    }

    def _get_sub_agent_task_details(self, **kwargs: Any) -> Dict[str, Any]:
        dir_name = kwargs.get("dir_name")
        task = kwargs.get("task")

        if not dir_name or not isinstance(dir_name, str):
            return {"task": "Error: A valid directory name is required for analysis."}
        
        if not task:
            task = f"Focus on analyzing the content of directory '{dir_name}' and look for exploitable information and clues."
        
        return {
            "task": task,
            "dir_name": dir_name
        }
