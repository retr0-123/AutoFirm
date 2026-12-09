import json
from pathlib import Path

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.tools.base import AgentToolCard, observation
from auto_firm_agent.tools.ida import IdaTool


class DemandDrivenIdaTool:
    name = "ida-demand"
    capabilities = {"binary_demand_analysis"}

    def __init__(self, install_dir: Path, timeout_seconds: int = 600, output_dir: Path | None = None) -> None:
        self.install_dir = install_dir
        self.timeout_seconds = timeout_seconds
        self.output_dir = output_dir
        self._ida = IdaTool(install_dir, timeout_seconds)
        self.agent_tool_cards = [
            AgentToolCard(
                name="ida_list_imports",
                when_to_use="Use after proving a concrete parameter handoff into a binary and needing imported APIs.",
                input_schema={"action": "ida_list_imports", "binary": "/path/to/binary"},
                guidance="Do not use before cross-component parameter handoff is proven.",
            ),
            AgentToolCard(
                name="ida_find_xrefs",
                when_to_use="Use for one symbol only after proving the parameter enters this binary.",
                input_schema={"action": "ida_find_xrefs", "binary": "/path/to/binary", "symbol": "system"},
                guidance="Request only the symbol needed for the current source-to-sink question.",
            ),
            AgentToolCard(
                name="ida_decompile_function",
                when_to_use="Use when a specific function must be inspected for parameter starts or sink arguments.",
                input_schema={"action": "ida_decompile_function", "binary": "/path/to/binary", "function": "handle_request"},
                guidance="One function per delegated analysis task; do not request whole-binary decompilation.",
            ),
            AgentToolCard(
                name="ida_strings_near_function",
                when_to_use="Use to inspect strings associated with a specific function under analysis.",
                input_schema={"action": "ida_strings_near_function", "binary": "/path/to/binary", "function": "handle_request"},
                guidance="Use to locate parameter names, config keys, argv/env usage, and IPC fields near a function.",
            ),
            AgentToolCard(
                name="ida_callgraph_slice",
                when_to_use="Use to inspect a bounded caller/callee slice for one specific function.",
                input_schema={"action": "ida_callgraph_slice", "binary": "/path/to/binary", "function": "handle_request", "depth": 1},
                guidance="Keep depth small and tied to a concrete parameter flow question.",
            ),
        ]
        self.agent_action_handlers = {
            "ida_list_imports": self._handle_action,
            "ida_find_xrefs": self._handle_action,
            "ida_decompile_function": self._handle_action,
            "ida_strings_near_function": self._handle_action,
            "ida_callgraph_slice": self._handle_action,
        }

    def _handle_action(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        binary = _allowed_binary(finding, str(action.get("binary", "")))
        if binary is None:
            return observation(str(action.get("action", "ida")), error="requested binary is outside finding files")
        if not self.install_dir:
            return observation(str(action.get("action", "ida")), error="IDA install_dir is not configured")
        operation = str(action["action"])
        params = {
            "symbol": str(action.get("symbol", "")),
            "function": str(action.get("function", "")),
            "depth": _bounded_depth(action.get("depth", 1)),
        }
        output = self._output_path(binary, operation, params)
        script = Path(__file__).resolve().parent / "ida_scripts" / "demand.py"
        result = self._ida.run_demand(binary, script, output, operation, params)
        payload = result.model_dump(mode="json")
        payload["handoff_required"] = True
        payload["analysis_scope"] = "single_operation"
        return observation(operation, payload)

    def _output_path(self, binary: Path, operation: str, params: dict[str, object]) -> Path:
        root = self.output_dir or Path.cwd() / ".afa-ida-demand"
        key = json.dumps({"binary": binary.as_posix(), "operation": operation, "params": params}, sort_keys=True)
        import hashlib
        return root / f"{hashlib.sha256(key.encode()).hexdigest()[:16]}.json"


def _allowed_binary(finding: Finding, requested: str) -> Path | None:
    if not requested:
        return None
    allowed = {path.resolve() for path in finding.affected_files}
    allowed.update(Path(path).resolve() for path in finding.route if Path(path).exists())
    allowed.update(sink.file.resolve() for sink in finding.sinks)
    try:
        binary = Path(requested).resolve()
    except OSError:
        return None
    return binary if binary in allowed and binary.is_file() else None


def _bounded_depth(value: object) -> int:
    return max(1, min(value if isinstance(value, int) else 1, 3))
