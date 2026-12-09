"""
GetContextInfoTool - Get current analysis context information.
"""
import os
from typing import Dict, Any
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.firmware.exploration_policy import format_current_directory_policy


class GetContextInfoTool(ExecutableTool):
    name = "get_context_info"
    description = "Get a compact scoped context snapshot for the current analysis task, including current focus, bounded directory entries, file metadata, and prescan inventory hints."
    parameters: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "max_entries": {
                "type": "integer",
                "description": "Maximum immediate directory entries to include. Defaults to 20.",
                "default": 20,
            }
        },
        "required": []
    }

    def execute(self, max_entries: int = 20) -> str:
        file_path = self.context.get("file_path")
        current_dir = self.context.get("current_dir")
        base_path = self.context.get("base_path")
        task_summary = self.context.get("task_summary") or "Not specified"
        file_name_str = os.path.basename(file_path) if file_path else "Not specified"
        dir_name_str = os.path.basename(current_dir) if current_dir else "Not specified"
        rel_dir_path = os.path.relpath(current_dir, base_path) if current_dir and base_path else "Not specified"
        lines = [
            f"Current analysis focus:\n"
            f"- Task: {task_summary}\n"
            f"- File: {file_name_str}\n"
            f"- Directory: {dir_name_str}\n"
            f"- Directory path relative to firmware root: {rel_dir_path}"
        ]

        file_metadata = self._file_metadata(file_path, base_path)
        if file_metadata:
            lines.append(file_metadata)

        directory_entries = self._directory_entries(current_dir, base_path, max_entries=max_entries)
        if directory_entries:
            lines.append(directory_entries)

        prescan_summary = self._prescan_summary()
        if prescan_summary:
            lines.append(prescan_summary)

        exploration_policy = format_current_directory_policy(self.context)
        if exploration_policy:
            lines.append(exploration_policy)

        return "\n\n".join(lines)

    def _file_metadata(self, file_path: str | None, base_path: str | None) -> str:
        if not file_path:
            return ""
        try:
            stat = os.stat(file_path, follow_symlinks=False)
        except OSError as error:
            return f"Current file metadata unavailable: {error}"
        rel_path = os.path.relpath(file_path, base_path) if base_path else file_path
        kind = "symlink" if os.path.islink(file_path) else "file"
        return (
            "Current file metadata:\n"
            f"- Relative path: {rel_path}\n"
            f"- Kind: {kind}\n"
            f"- Size: {stat.st_size} bytes"
        )

    def _directory_entries(self, current_dir: str | None, base_path: str | None, max_entries: int) -> str:
        if not current_dir or not os.path.isdir(current_dir):
            return ""
        try:
            limit = int(max_entries or 20)
        except (TypeError, ValueError):
            limit = 20
        limit = max(0, min(limit, 80))

        try:
            entries = sorted(
                os.scandir(current_dir),
                key=lambda entry: (not entry.is_dir(follow_symlinks=False), entry.name),
            )
        except OSError as error:
            return f"Immediate directory entries unavailable: {error}"

        rel_dir = os.path.relpath(current_dir, base_path) if base_path else current_dir
        lines = [
            f"Immediate entries for current directory '{rel_dir}' from deterministic runtime inspection:"
        ]
        for entry in entries[:limit]:
            label = "dir" if entry.is_dir(follow_symlinks=False) else "file"
            suffix = ""
            if entry.is_symlink():
                label = "symlink"
                try:
                    suffix = f" -> {os.readlink(entry.path)}"
                except OSError:
                    suffix = " -> <unreadable>"
            elif entry.is_file(follow_symlinks=False):
                try:
                    suffix = f" ({entry.stat(follow_symlinks=False).st_size} bytes)"
                except OSError:
                    suffix = ""
            lines.append(f"- [{label}] {entry.name}{suffix}")
        omitted = len(entries) - limit
        if omitted > 0:
            lines.append(f"- ... {omitted} more entries omitted; use a bounded command for more.")
        return "\n".join(lines)

    def _prescan_summary(self) -> str:
        summary = self.context.get("runtime_inventory_summary")
        if not isinstance(summary, str) or not summary.strip():
            return ""
        max_chars = 2000
        compact = summary.strip()
        if len(compact) > max_chars:
            compact = f"{compact[:max_chars]}\n[Prescan inventory truncated]"
        return f"Runtime prescan inventory summary:\n{compact}"
