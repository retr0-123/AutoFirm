"""
File-related delegators for analyzing files within firmware directories.
"""
from typing import Any, Dict, Optional, List

from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.core.assistants import BaseAssistant, ParallelBaseAssistant
from auto_firm_agent.agent_core.firmware.delegator.scope import (
    apply_file_scope,
    current_file_delegation_skip,
    resolve_scoped_target,
)


def _deep_file_task(file_name: str) -> str:
    return (
        f"Focus on file '{file_name}'. Identify concrete attacker-controlled sources, privileged "
        "sinks, sensitive assets, or script/binary/service handoffs. Do not broaden into unrelated "
        "files; delegate only a specific unresolved edge if needed, then finish."
    )


class _FileDelegatorMixin:
    def _delegation_skip_payload(self, **task_details: Any) -> Optional[Dict[str, Any]]:
        return current_file_delegation_skip(self.context, task_details.get("file_name"))

    def _prepare_sub_agent_context(self, sub_agent_context: FlexibleContext, **task_details: Any) -> FlexibleContext:
        target = resolve_scoped_target(self.context, task_details.get("file_name"), target_kind="file")
        return apply_file_scope(sub_agent_context, target)

    def _build_sub_agent_prompt(self, usr_init_msg: Optional[str], **task_details: Any) -> str:
        task = task_details.get("task", "No file analysis task provided.")
        root_request = usr_init_msg or self._root_goal_summary()
        return f"User initial request:\n{root_request}\n\nCurrent task:\n{task}"


class DeepFileAnalysisAssistant(_FileDelegatorMixin, BaseAssistant):
    name = "DeepFileAnalysisAssistant"
    description = """
    Agent for deep analysis of a specified file within your current directory scope.
    Can only analyze files in the current directory or its subdirectories (any depth).
    Use simple relative paths like 'config.php' or 'subdir/file.txt' for files in your scope.
    Suitable for targeted analysis of one high-value file. The sub-agent should inspect the file, follow only concrete source/sink or handoff evidence, and finish. Do not use this for broad follow-up crawling.
    """
    parameters = {
        "type": "object",
        "properties": {
            "file_name": {
                "type": "string",
                "description": "The file path relative to your current directory (e.g., 'config.php', 'hnap/Login.xml'). You can only access files in your current directory or its subdirectories."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["file_name"],
        "description": "Object containing the file analysis target. Use paths relative to your current working directory."
    }
    timeout = 7200  

    def _get_sub_agent_task_details(self, **kwargs: Any) -> Dict[str, Any]:
        file_name = kwargs.get("file_name")
        if not file_name or not isinstance(file_name, str):
            return {"task": "Error: A valid file name is required for analysis."}
        
        return {
            "task": _deep_file_task(file_name),
            "file_name": file_name
        }


class ParallelDeepFileAnalysisDelegator(_FileDelegatorMixin, ParallelBaseAssistant):
    name = "ParallelDeepFileAnalysisDelegator"
    description = """
    Deep file analysis delegator - distributes analysis tasks for multiple files within your current directory scope to sub-agents for parallel processing.
    Can only analyze files in the current directory or its subdirectories (any depth).
    Use simple relative paths for files in your scope.
    Suitable for one bounded parallel wave over a small set of high-value files. Use only for independent concrete targets. Do not use it for generic review of every file in a directory.
    """
    parameters = {
        "type": "object",
        "properties": {
            "file_names": {
                "type": "array",
                "items": {
                    "type": "string",
                    "description": "The file path relative to your current directory (e.g., 'config.php', 'hnap/Login.xml'). You can only access files in your current directory or its subdirectories."
                },
                "description": "List of file paths to be analyzed in parallel. Use paths relative to your current working directory."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["file_names"],
        "description": "Object containing the list of file analysis targets within your current directory scope."
    }
    timeout = 9600

    def _extract_task_list(self, **kwargs: Any) -> List[Dict[str, Any]]:
        file_names = kwargs.get("file_names", [])
        return [{"file_name": file_name} for file_name in file_names]

    def _get_sub_agent_task_details(self, **task_item: Any) -> Dict[str, Any]:
        file_name = task_item.get("file_name")
        if not file_name or not isinstance(file_name, str):
            return {"task": "Error: A valid file name is required for parallel analysis."}

        return {
            "task": _deep_file_task(file_name),
            "file_name": file_name
        }


class DescriptiveFileAnalysisAssistant(_FileDelegatorMixin, BaseAssistant):
    name = "DescriptiveFileAnalysisAssistant"
    description = """
    Agent for deep analysis of a specified file within your current directory scope with a custom task description.
    Can only analyze files in the current directory or its subdirectories (any depth).
    Use simple relative paths for files in your scope.
    Suitable for deep analysis tasks of a single file with specific instructions. You can decide the next analysis task after observing the result of a single step. For targeted analysis such as verification tasks, it is highly recommended to use this agent.
    """
    parameters = {
        "type": "object",
        "properties": {
            "file_name": {
                "type": "string",
                "description": "The file path relative to your current directory (e.g., 'config.php', 'hnap/Login.xml'). You can only access files in your current directory or its subdirectories."
            },
            "task": {
                "type": "string",
                "description": "Specific task description on how to analyze the file."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["file_name", "task"],
        "description": "Object containing the file analysis target and detailed task description. Use paths relative to your current working directory."
    }

    def _get_sub_agent_task_details(self, **kwargs: Any) -> Dict[str, Any]:
        file_name = kwargs.get("file_name")
        task = kwargs.get("task")

        if not file_name or not isinstance(file_name, str):
            return {"task": "Error: A valid file name is required for analysis."}
        if not task:
            task = f"Focus on analyzing the content of file '{file_name}' and look for exploitable information."
        
        return {
            "task": task,
            "file_name": file_name
        }
