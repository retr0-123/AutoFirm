import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import AgentToolCard, StaticAnalysisResult, StaticEvidence


class LuabyteAnalyzer:
    name = "luabyte"
    capabilities = {"lua_taint"}
    prescan_capabilities = {"lua_taint"}

    agent_tool_cards = [
        AgentToolCard(
            name="inspect_luabyte_taint",
            when_to_use="Use first for findings with luabyte metadata to inspect source, sink, sanitizer, chain summary, and report path.",
            input_schema={"action": "inspect_luabyte_taint"},
            guidance="Treat luabyte as candidate path evidence. Confirm only when source is externally controllable, sink is dangerous, sanitizer is absent, and a route or handler is reachable.",
        ),
        AgentToolCard(
            name="draft_poc",
            when_to_use="Use after enough evidence to draft a reproducible non-destructive PoC with harmless payloads only.",
            input_schema={"action": "draft_poc"},
            guidance="Use harmless markers such as echo AFA_TEST, id, or touch /tmp/afa_poc. Include trigger, parameters, expected observation, and cleanup. Do not include destructive payloads.",
        ),
    ]

    def __init__(self, luabyte_path: Path, timeout_seconds: int, output_dir: Path | None = None) -> None:
        self.luabyte_path = luabyte_path
        self.timeout_seconds = timeout_seconds
        self.output_dir = output_dir
        self.agent_action_handlers = {
            "inspect_luabyte_taint": self.inspect_taint_action,
            "draft_poc": self.draft_poc_action,
        }

    def inspect_taint_action(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        return _observation("inspect_luabyte_taint", {"paths": luabyte_taint_paths(finding)})

    def draft_poc_action(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        return _observation("draft_poc", {"poc": draft_luabyte_poc(finding)})

    def supports(self, asset: Asset) -> bool:
        return asset.path.suffix.lower() in {".lua", ".luac"} or asset.kind == "script"

    def analyze(self, asset: Asset) -> StaticAnalysisResult:
        output_dir = self.output_dir or Path(tempfile.mkdtemp(prefix="auto-firm-agent-luabyte-"))
        result = self._run(asset, output_dir)
        if result is not None:
            return result
        return self._parse_report(asset, output_dir)

    def _run(self, asset: Asset, output_dir: Path) -> StaticAnalysisResult | None:
        if self.output_dir is not None and (output_dir / "vul_report_lua").exists():
            return None
        entrypoint = self.luabyte_path / "analysis" / "luabyte_taint_analysis.py"
        if not entrypoint.exists():
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[f"luabyte entrypoint not found: {entrypoint}"])
        output_dir.mkdir(parents=True, exist_ok=True)
        runner = output_dir / "run_luabyte.py"
        runner.write_text(
            "import json\n"
            "import sys\n"
            f"sys.path.insert(0, {str(self.luabyte_path)!r})\n"
            "from analysis.luabyte_taint_analysis import luabyte_taint_analysis_for_existing_method\n"
            "result = luabyte_taint_analysis_for_existing_method(sys.argv[1], sys.argv[2], sys.argv[3])\n"
            "print(json.dumps(result))\n",
            encoding="utf-8",
        )
        try:
            completed = subprocess.run(
                [sys.executable, runner.as_posix(), asset.path.stem, asset.path.parent.as_posix(), output_dir.as_posix()],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                cwd=self.luabyte_path.as_posix(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[f"luabyte failed: {exc}"])
        if completed.returncode != 0:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[completed.stderr.strip()[:500] or f"luabyte exited with {completed.returncode}"])
        status = _parse_status(completed.stdout)
        if status.get("status") == "error":
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[str(status.get("error_message", "luabyte returned error"))[:500]])
        return None

    def _parse_report(self, asset: Asset, output_dir: Path) -> StaticAnalysisResult:
        report_dir = output_dir / "vul_report_lua"
        if not report_dir.exists():
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=["luabyte produced no Lua vulnerability report"])
        evidence: list[StaticEvidence] = []
        for report in sorted(path for path in report_dir.iterdir() if path.is_file() and path.name != "summary"):
            parsed = _parse_report_name(report.name)
            if parsed is None:
                continue
            text = report.read_text(encoding="utf-8", errors="ignore")
            luabyte = _luabyte_metadata(parsed, text, report)
            evidence.append(StaticEvidence(
                kind=_kind_for_sink(parsed["sink_trigger"]),
                file=asset.path,
                line=0,
                symbol=parsed["sink_trigger"],
                evidence=text[:2000],
                metadata={"luabyte": luabyte},
            ))
        limitations = [] if evidence else ["luabyte report contained no vulnerability details"]
        return StaticAnalysisResult(tool=self.name, target=asset.path, evidence=evidence, limitations=limitations, artifact=report_dir)


def luabyte_taint_paths(finding: Finding) -> list[dict[str, object]]:
    paths: list[dict[str, object]] = []
    for ref in finding.raw_evidence_refs:
        try:
            data = json.loads(ref)
        except json.JSONDecodeError:
            continue
        metadata = data.get("metadata", {}) if isinstance(data, dict) else {}
        luabyte = metadata.get("luabyte") if isinstance(metadata, dict) else None
        if isinstance(luabyte, dict):
            paths.append(luabyte)
    return paths


def draft_luabyte_poc(finding: Finding) -> dict[str, object]:
    paths = luabyte_taint_paths(finding)
    if not paths:
        return {
            "status": "insufficient_evidence",
            "reason": "No luabyte taint path metadata is available for reproducible PoC drafting.",
        }
    path = next((item for item in paths if item.get("sanitized") is False), None)
    if path is None:
        return {
            "status": "not_reproducible",
            "reason": "All luabyte paths are marked sanitized or unresolved.",
        }
    sink = path.get("sink", {})
    source = path.get("source", {})
    trigger = source.get("trigger", "external parameter") if isinstance(source, dict) else "external parameter"
    sink_trigger = sink.get("trigger", "command execution sink") if isinstance(sink, dict) else "command execution sink"
    return {
        "status": "draft",
        "payload": "echo AFA_TEST",
        "trigger": trigger,
        "sink": sink_trigger,
        "expected_observation": "AFA_TEST appears in response, logs, or command output context.",
        "cleanup": "No cleanup required for echo payload.",
    }


def _observation(tool: str, payload: dict[str, object]) -> dict[str, object]:
    return {
        "tool": tool,
        "ok": True,
        "summary": f"{tool} returned structured data",
        "payload": payload,
        "error": None,
    }


def _parse_status(stdout: str) -> dict[str, object]:
    for line in reversed(stdout.splitlines()):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    return {}


def _parse_report_name(name: str) -> dict[str, object] | None:
    parts = name.split(":")
    if len(parts) < 7:
        return None
    return {
        "index": parts[0],
        "status": parts[1],
        "source_module": parts[2],
        "source_function": parts[3],
        "sink_module": parts[4],
        "sink_function": parts[5],
        "sink_trigger": ":".join(parts[6:]),
    }


def _kind_for_sink(sink_trigger: object) -> str:
    sink = str(sink_trigger).lower()
    if any(token in sink for token in ("execute", "exec", "popen", "call", "fork")):
        return "command_execution"
    return "lua_taint"


def _luabyte_metadata(parsed: dict[str, object], text: str, report: Path) -> dict[str, object]:
    source = _parse_endpoint(text, "Source") or {
        "file": parsed["source_module"],
        "function": parsed["source_function"],
        "pc": None,
        "trigger": None,
    }
    sink = _parse_endpoint(text, "Sink") or {
        "file": parsed["sink_module"],
        "function": parsed["sink_function"],
        "pc": None,
        "trigger": parsed["sink_trigger"],
    }
    status = str(parsed["status"])
    return {
        "status": status,
        "source": source,
        "sink": sink,
        "sanitized": _is_sanitized(status, text),
        "report": report.as_posix(),
        "chain_summary": _chain_summary(text),
    }


def _is_sanitized(status: str, text: str) -> bool:
    normalized = status.lower()
    if normalized == "true":
        return False
    if normalized in {"sanitized", "false"}:
        return True
    return "hit sanitizer" in text.lower()


def _parse_endpoint(text: str, label: str) -> dict[str, object] | None:
    pattern = rf"{label}\s+\t File: (?P<file>.*?), Function: (?P<function>[^\n]+)\s+\t pc: (?P<pc>\d+), trigger: \"(?P<trigger>[^\"]+)\""
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        return None
    return {
        "file": match.group("file"),
        "function": match.group("function"),
        "pc": int(match.group("pc")),
        "trigger": match.group("trigger"),
    }


def _chain_summary(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " | ".join(lines[:8])[:1000]
