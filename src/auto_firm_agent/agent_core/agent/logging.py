import fcntl
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from auto_firm_agent.agent_core.context import FlexibleContext


def sanitize_agent_id(log_identifier: str) -> str:
    sanitized_agent_id = re.sub(r'[<>:"/\\|?*\s.]', '_', log_identifier)
    if not sanitized_agent_id:
        return "agent"
    return sanitized_agent_id


def configure_agent_logging(context: FlexibleContext, log_identifier: str) -> Optional[str]:
    sanitized_agent_id = sanitize_agent_id(log_identifier)
    parent_log_dir = context.get("agent_log_dir")

    if parent_log_dir and isinstance(parent_log_dir, str):
        subagents_dir = os.path.join(parent_log_dir, "subagents")
        current_agent_log_dir = os.path.join(subagents_dir, f"{sanitized_agent_id}_logs")
    else:
        output_base_dir = context.get("output", ".")
        if not isinstance(output_base_dir, str) or not output_base_dir.strip():
            output_base_dir = "."
        current_agent_log_dir = os.path.join(output_base_dir, f"{sanitized_agent_id}_logs")

    context.set("agent_log_dir", current_agent_log_dir)

    agent_id = context.get("agent_id")
    if agent_id:
        context.set("parent_agent_id", agent_id)
    context.set("agent_id", f"{sanitized_agent_id}-{uuid.uuid4().hex[:8]}")
    context.set("agent_name", log_identifier)

    try:
        os.makedirs(current_agent_log_dir, exist_ok=True)
        return os.path.join(current_agent_log_dir, 'message.jsonl')
    except OSError as e:
        print(
            f"[BaseAgent Setup] Warning: Could not create/access agent log directory "
            f"'{current_agent_log_dir}'. Error: {e}. Message logging will be disabled."
        )
        return None


def initialize_agent_identity(agent: object, log_identifier: str, agent_class: str) -> str:
    agent.messages_log_path = configure_agent_logging(agent.context, log_identifier)
    if agent.messages_log_path:
        print(f"BaseAgent '{log_identifier}' initialized. Messages will be saved to: {agent.messages_log_path}")
    agent.name = log_identifier
    register_agent_tree_node(agent.context, agent_class)
    return log_identifier


def register_agent_tree_node(context: FlexibleContext, agent_class: str) -> None:
    if not context.get("agent_tree_enabled"):
        return
    agent_tree_path = context.get("agent_tree_path")
    if not agent_tree_path:
        return

    node = {
        "agent_id": context.get("agent_id"),
        "agent_name": context.get("agent_name", agent_class),
        "agent_class": agent_class,
        "parent_agent_id": context.get("parent_agent_id"),
        "agent_log_dir": context.get("agent_log_dir"),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "task": {
            "summary": context.get("task_summary"),
            "index": context.get("task_index"),
        },
        "focus": {
            "base_path": context.get("base_path"),
            "current_dir": context.get("current_dir"),
            "file_path": context.get("file_path"),
            "file_name": context.get("file_name"),
            "stage": context.get("stage"),
        },
    }
    try:
        os.makedirs(os.path.dirname(str(agent_tree_path)), exist_ok=True)
        with open(str(agent_tree_path), "ab") as tree_file:
            fcntl.flock(tree_file, fcntl.LOCK_EX)
            try:
                tree_file.write(json.dumps(node, ensure_ascii=False).encode("utf-8"))
                tree_file.write(b"\n")
            finally:
                fcntl.flock(tree_file, fcntl.LOCK_UN)
    except OSError as e:
        print(f"[BaseAgent Setup] Warning: Could not update agent tree '{agent_tree_path}'. Error: {e}.")
