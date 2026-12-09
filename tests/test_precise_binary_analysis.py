import json
from pathlib import Path

from auto_firm_agent.analysis.models import Finding, Sink
from auto_firm_agent.config.schema import AppConfig, IdaConfig
from auto_firm_agent.tools.ida_demand import DemandDrivenIdaTool
from auto_firm_agent.tools.registry import ToolRegistry


def test_ida_demand_tool_rejects_binary_outside_finding(tmp_path):
    tool = DemandDrivenIdaTool(tmp_path / "ida")
    finding = _binary_finding(tmp_path)
    outside = tmp_path / "other"
    outside.write_bytes(b"\x7fELF")

    result = tool.agent_action_handlers["ida_list_imports"](finding, {"action": "ida_list_imports", "binary": outside.as_posix()})

    assert result["ok"] is False
    assert "outside finding files" in result["error"]


def test_registry_configures_ida_demand_output_under_tool_artifacts(tmp_path):
    ida_dir = tmp_path / "ida"
    ida_dir.mkdir()
    config = AppConfig(ida=IdaConfig(enabled=True, install_dir=ida_dir), tools={"artifacts": {"output_dir": tmp_path / "artifacts"}})

    registry = ToolRegistry.from_config(config)
    tool = registry.get("ida-demand")

    assert tool._output_path(tmp_path / "firmware" / "bin" / "httpd", "ida_list_imports", {}).parent == tmp_path / "artifacts" / "ida-demand"


def _binary_finding(tmp_path: Path) -> Finding:
    binary = tmp_path / "usr" / "bin" / "php-cgi"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"\x7fELF")
    sink = Sink(id="SINK-001", kind="command_execution", file=binary, line=0, evidence="system")
    return Finding(
        id="FIND-001",
        type="command_injection",
        severity="high",
        confidence="medium",
        status="triage",
        affected_files=[binary],
        entry_points=[],
        sinks=[sink],
        route=[binary.as_posix()],
        root_cause="parameter may enter runtime engine",
        external_trigger_evidence="cmd parameter handed to php-cgi argv",
        impact="impact",
        limitations=[],
        raw_evidence_refs=[json.dumps({"handoff": "cmd -> php-cgi argv[1]"})],
    )
