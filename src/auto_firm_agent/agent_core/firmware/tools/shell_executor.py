"""
ShellExecutorTool - Safe, read-only shell command executor with directory scope restrictions.
"""
import os
import glob
import re
import shlex
import subprocess
from typing import Optional
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext


class ShellExecutorTool(ExecutableTool):
    name = "execute_shell"
    ALLOWED_COMMANDS = ['file', 'find', 'strings', 'grep', 'head', 'tail', 'readelf', 'cat', 'sort', 'ls', 'wc']
    ALLOWED_PIPELINES = {
        ('cat', 'head'),
        ('cat', 'tail'),
        ('find', 'head'),
        ('find', 'sort'),
        ('grep', 'head'),
        ('grep', 'tail'),
        ('grep', 'sort'),
        ('ls', 'head'),
        ('ls', 'grep'),
        ('ls', 'sort'),
        ('ls', 'wc'),
        ('strings', 'grep'),
        ('tail', 'head'),
    }
    DANGEROUS_PATTERNS = ['>', '>>', 'cd', 'pushd', 'popd', ';', '&&', '||', '`', '$(']
    DANGEROUS_OPTIONS = {
        'find': {
            '-delete',
            '-exec',
            '-execdir',
            '-ok',
            '-okdir',
            '-fprint',
            '-fprint0',
            '-fprintf',
            '-fls',
        },
        'sort': {'-o'},
    }
    timeout = 180
    MAX_GLOB_MATCHES = 200

    def __init__(self, context: Optional[FlexibleContext] = None):
        super().__init__(context)
        file_path = self.context.get("file_path", "Not specified")
        file_name = os.path.basename(file_path) if file_path else "Not specified"
        current_dir = self.context.get("current_dir", "Not specified")

        self.description = f"""Execute read-only shell commands in the current directory ({os.path.basename(current_dir)}). 
    **Warning:** This tool is strictly confined to the current working directory. All file operations must not reference parent or any other directories. It is recommended to use the `file` tool for exploration and identification within the current directory.
    **Note:** All commands are executed in the current directory. All path arguments should be relative to the current directory. Paths containing '/' or '..' are forbidden.
    Supported commands: {', '.join(self.ALLOWED_COMMANDS)}.
    Output redirection ('>', '>>'), command chaining, and directory changes are prohibited."""

        self.parameters = {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": f"The shell command to execute. The command will be executed in the '{os.path.basename(current_dir)}' directory. All paths in the command should be relative to this directory."
                },
                "output_offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Zero-based character offset into stdout. Use next_offset from a truncated result to inspect a later window."
                }
            },
            "required": ["command"]
        }
        self._tool_request_counts: dict[tuple[str, object], int] = {}
        self._tool_request_results: dict[tuple[str, object], str] = {}


    def execute(self, command: str, output_offset: int = 0) -> str:
        return self.execute_shell(command=command, output_offset=output_offset)

    def cache_key(self, tool_input: dict[str, object]) -> dict[str, object] | None:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        return {
            "tool": self.name,
            "version": 1,
            "command": self._normalize_command(command),
            "working_dir": str(self.context.get("current_dir") or ""),
            "max_output_chars": int(self.context.get("max_shell_output_chars", 12000) or 12000),
            "output_offset": self._safe_cache_output_offset(tool_input.get("output_offset", 0)),
        }
    
    def _normalize_command(self, command: str) -> str:
        return re.sub(r"\s+2>\s*/dev/null(?=\s*(?:\||$))", "", command.strip())

    def duplicate_request_control(self, tool_input: dict[str, object], cached_result: object = None) -> str | None:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        identity = (self._normalize_command(command), tool_input.get("output_offset", 0))
        count = self._tool_request_counts.get(identity, 0) + 1
        self._tool_request_counts[identity] = count
        if count == 1:
            return None

        previous_result = str(cached_result or self._tool_request_results.get(identity) or "")
        next_offset = re.search(r"next_offset=(\d+)", previous_result)
        if count >= 4:
            return (
                "[Tool Usage Error: repeated_duplicate_command] The same command was requested four times. "
                "Stop repeating it and finish with the evidence already collected."
            )
        offset_instruction = (
            f" If the prior output was truncated, call the same command with output_offset={next_offset.group(1)}."
            if next_offset
            else " If the prior output was truncated, increment output_offset; otherwise use a narrower grep pattern or finish."
        )
        return (
            f"[Tool Request Control: duplicate_command] occurrence={count}. "
            "This agent already submitted the exact command and offset; do not submit it again."
            f"{offset_instruction}"
        )

    def record_tool_result(self, tool_input: dict[str, object], result: object) -> None:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return
        identity = (self._normalize_command(command), tool_input.get("output_offset", 0))
        self._tool_request_results[identity] = str(result)

    def _output_offset(self, value: object) -> int:
        try:
            offset = int(value)
        except (TypeError, ValueError) as error:
            raise ValueError("output_offset must be a non-negative integer") from error
        if offset < 0:
            raise ValueError("output_offset must be a non-negative integer")
        return offset

    def _safe_cache_output_offset(self, value: object) -> int | None:
        try:
            return self._output_offset(value)
        except ValueError:
            return None

    def _split_pipeline(self, command: str) -> list[list[str]]:
        lexer = shlex.shlex(command, posix=True, punctuation_chars='|')
        lexer.whitespace_split = True
        lexer.commenters = ''

        pipeline: list[list[str]] = [[]]
        for token in lexer:
            if token == '|':
                pipeline.append([])
            else:
                pipeline[-1].append(token)
        return pipeline

    def _resolve_path(self, path: str, working_dir: str) -> Optional[str]:
        if os.path.isabs(path):
            return None

        real_working_dir = os.path.realpath(working_dir)
        
        prospective_path = os.path.join(real_working_dir, path)
        real_prospective_path = os.path.realpath(prospective_path)

        if real_prospective_path.startswith(real_working_dir + os.sep) or real_prospective_path == real_working_dir:
            return real_prospective_path
        
        return None

    def _expand_path_glob(self, token: str, working_dir: str) -> tuple[list[str], str]:
        if not glob.has_magic(token):
            return [token], ""

        pattern_dir = os.path.dirname(token) or "."
        if self._resolve_path(pattern_dir, working_dir) is None:
            return [], (
                f"[Tool Usage Error: path_outside_scope] Glob pattern '{token}' resolves "
                "outside the current working directory."
            )

        matches = sorted(glob.glob(token, root_dir=working_dir))
        if len(matches) > self.MAX_GLOB_MATCHES:
            return [], (
                f"[Tool Usage Error: glob_too_many_matches] Glob pattern '{token}' matched "
                f"{len(matches)} paths; use a bounded command such as find with head."
            )

        for match in matches:
            if self._resolve_path(match, working_dir) is None:
                return [], (
                    f"[Tool Usage Error: path_outside_scope] Glob pattern '{token}' matched "
                    "a path outside the current working directory."
                )
        return matches or [token], ""

    def _expand_path_args(self, tokens: list[str], working_dir: str) -> tuple[list[str], str]:
        base_cmd = tokens[0]
        path_like_cmds = {'file', 'cat', 'head', 'tail', 'readelf', 'strings', 'ls', 'wc', 'sort'}
        expanded = [base_cmd]

        if base_cmd in path_like_cmds:
            for token in tokens[1:]:
                if token.startswith('-'):
                    expanded.append(token)
                    continue
                matches, error = self._expand_path_glob(token, working_dir)
                if error:
                    return [], error
                expanded.extend(matches)
            return expanded, ""

        if base_cmd == 'find':
            path_arg_found = False
            for token in tokens[1:]:
                if not token.startswith('-') and not path_arg_found:
                    matches, error = self._expand_path_glob(token, working_dir)
                    if error:
                        return [], error
                    expanded.extend(matches)
                    path_arg_found = True
                else:
                    expanded.append(token)
            return expanded, ""

        if base_cmd == 'grep':
            for index, token in enumerate(tokens[1:], start=1):
                is_path_arg = index == len(tokens) - 1 and not token.startswith('-')
                if not is_path_arg:
                    expanded.append(token)
                    continue
                matches, error = self._expand_path_glob(token, working_dir)
                if error:
                    return [], error
                expanded.extend(matches)
            return expanded, ""

        return tokens, ""

    def _expand_pipeline_path_args(self, pipeline: list[list[str]], working_dir: str) -> tuple[list[list[str]], str]:
        expanded_pipeline: list[list[str]] = []
        for tokens in pipeline:
            expanded, error = self._expand_path_args(tokens, working_dir)
            if error:
                return [], error
            expanded_pipeline.append(expanded)
        return expanded_pipeline, ""

    def _is_safe_command(self, command: str) -> tuple[bool, str]:
        if not command or not command.strip():
            return False, "[Tool Usage Error: parse_error] Command cannot be empty."

        base_path = self.context.get("base_path")
        current_dir = self.context.get("current_dir")

        if not base_path or not os.path.isdir(os.path.normpath(base_path)):
            return False, "[Tool Usage Error: path_outside_scope] No valid firmware root directory (base_path) provided in the context."
        if not current_dir or not os.path.isdir(os.path.normpath(current_dir)):
            return False, "[Tool Usage Error: path_outside_scope] No valid working directory (current_dir) provided in the context."

        real_current_dir = os.path.realpath(current_dir)
        real_base_path = os.path.realpath(base_path)
        if os.path.commonpath([real_current_dir, real_base_path]) != real_base_path:
            return False, f"[Tool Usage Error: path_outside_scope] The current working directory '{current_dir}' is not within the firmware root directory '{base_path}'."

        for pattern in self.DANGEROUS_PATTERNS:
            if pattern in command:
                return False, f"[Tool Usage Error: forbidden_shell_syntax] Command contains a forbidden pattern: '{pattern}'"

        try:
            pipeline = self._split_pipeline(command)
        except ValueError as e:
            return False, f"[Tool Usage Error: parse_error] Failed to parse command: {e}."

        if not pipeline or any(not tokens for tokens in pipeline):
            return False, "[Tool Usage Error: parse_error] Invalid command."

        if len(pipeline) > 2:
            return False, "[Tool Usage Error: forbidden_pipeline] Only one pipeline stage is allowed."
        if len(pipeline) == 2 and (pipeline[0][0], pipeline[1][0]) not in self.ALLOWED_PIPELINES:
            return False, f"[Tool Usage Error: forbidden_pipeline] Pipeline '{pipeline[0][0]} | {pipeline[1][0]}' is not allowed."

        for tokens in pipeline:
            base_cmd = tokens[0]
            if base_cmd not in self.ALLOWED_COMMANDS:
                return False, f"[Tool Usage Error: command_not_allowed] Command '{base_cmd}' is not in the list of allowed commands ({', '.join(sorted(self.ALLOWED_COMMANDS))})."
            option_error = self._validate_read_only_options(base_cmd, tokens)
            if option_error:
                return False, option_error
            path_error = self._validate_path_args(base_cmd, tokens, current_dir)
            if path_error:
                return False, path_error

        return True, ""

    def _validate_read_only_options(self, base_cmd: str, tokens: list[str]) -> str:
        dangerous_options = self.DANGEROUS_OPTIONS.get(base_cmd, set())
        for token in tokens[1:]:
            if token in dangerous_options:
                return f"[Tool Usage Error: forbidden_read_write_option] Command '{base_cmd}' option '{token}' is not allowed in read-only runtime."
            if base_cmd == 'sort' and token.startswith('--output'):
                return f"[Tool Usage Error: forbidden_read_write_option] Command '{base_cmd}' option '{token}' is not allowed in read-only runtime."
            if base_cmd == 'sort' and token.startswith('-o') and token != '-':
                return f"[Tool Usage Error: forbidden_read_write_option] Command '{base_cmd}' option '{token}' is not allowed in read-only runtime."
        return ""

    def _validate_path_args(self, base_cmd: str, tokens: list[str], current_dir: str) -> str:
        path_like_cmds = {'file', 'cat', 'head', 'tail', 'readelf', 'strings', 'ls', 'wc', 'sort'}

        if base_cmd in path_like_cmds:
            for token in tokens[1:]:
                if not token.startswith('-') and self._resolve_path(token, current_dir) is None:
                    return f"[Tool Usage Error: path_outside_scope] Argument '{token}' resolves to a path outside the current working directory or contains illegal characters."
        elif base_cmd == 'find':
            path_arg_found = False
            for token in tokens[1:]:
                if not token.startswith('-'):
                    if not path_arg_found:
                        if self._resolve_path(token, current_dir) is None:
                            return f"[Tool Usage Error: path_outside_scope] The search path '{token}' for the find command resolves to a path outside the current working directory."
                        path_arg_found = True
        elif base_cmd == 'grep':
            if len(tokens) > 2 and not tokens[-1].startswith('-') and self._resolve_path(tokens[-1], current_dir) is None:
                return f"[Tool Usage Error: path_outside_scope] The file path '{tokens[-1]}' for the grep command resolves to a path outside the current working directory."
        return ""

    def _truncate_output(self, text: str, output_offset: int = 0) -> str:
        max_chars = int(self.context.get("max_shell_output_chars", 12000) or 12000)
        if max_chars <= 0 or len(text) <= max_chars:
            return text
        start = min(output_offset, len(text))
        end = min(start + max_chars, len(text))
        suffix = f"; next_offset={end}" if end < len(text) else ""
        return (
            f"{text[start:end]}\n[Output window: characters {start}-{end} "
            f"of {len(text)}{suffix}]"
        )

    def _run_pipeline(self, pipeline: list[list[str]], working_dir: str) -> subprocess.CompletedProcess[str]:
        input_text: str | None = None
        returncode = 0
        stderr_parts: list[str] = []
        stdout = ""
        for args in pipeline:
            result = subprocess.run(
                args,
                shell=False,
                cwd=working_dir,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                encoding='utf-8',
                errors='ignore'
            )
            returncode = result.returncode
            stdout = result.stdout
            if result.stderr:
                stderr_parts.append(result.stderr)
            input_text = result.stdout
        return subprocess.CompletedProcess(
            args=" | ".join(" ".join(args) for args in pipeline),
            returncode=returncode,
            stdout=stdout,
            stderr="".join(stderr_parts),
        )

    def execute_shell(self, command: str, output_offset: int = 0) -> str:
        try:
            try:
                offset = self._output_offset(output_offset)
            except ValueError as error:
                return f"[Tool Usage Error: invalid_output_offset] {error}"
            command = self._normalize_command(command)
            is_safe, error_msg = self._is_safe_command(command)
            if not is_safe:
                return error_msg

            working_dir = os.path.normpath(str(self.context.get("current_dir")))
            pipeline = self._split_pipeline(command)
            pipeline, glob_error = self._expand_pipeline_path_args(pipeline, working_dir)
            if glob_error:
                return glob_error

            if len(pipeline) == 1:
                result = subprocess.run(
                    pipeline[0],
                    shell=False,
                    cwd=working_dir,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                    encoding='utf-8',
                    errors='ignore'
                )
            else:
                result = self._run_pipeline(pipeline, working_dir)
            
            output = f"Exit Code: {result.returncode}\n"
            if result.stdout:
                output += f"Stdout:\n{self._truncate_output(result.stdout, offset)}\n"
            if result.stderr:
                output += f"Stderr:\n{self._truncate_output(result.stderr)}\n"
            
            return output
            
        except subprocess.TimeoutExpired: 
            return f"[Error] Command '{command[:100]}...' timed out after {self.timeout}s."
        except Exception as e: 
            return f"[Error] Command '{command[:100]}...' failed to execute: {e}"
