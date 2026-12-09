import json

from typer.testing import CliRunner

from auto_firm_agent.agent.orchestration.scan import ScanResult, run_scan
from auto_firm_agent.agent.runtime.master_factory import FirmHiveRuntimeComponents
from auto_firm_agent.cli import app
from auto_firm_agent.config.schema import AppConfig, LlmConfig, ScanConfig
from auto_firm_agent.agent_core.firmware.tools.kb_normalize import layered_records_from_finding
from auto_firm_agent.reporting.writer import ReportPaths
from auto_firm_agent.workspace.manager import WorkspaceManager

CONFIRMATION_CHECKLIST = {
    "artifact_exists": True,
    "location_matches": True,
    "attacker_controlled": True,
    "handoff_supported": True,
    "guard_accounted_for": True,
    "sink_reachable": True,
    "effect_supported": True,
    "exploitability_supported": True,
}


class FakeFirmHiveMasterAgent:
    def __init__(self, firmware_root_path, output_dir, user_input, max_levels_for_blueprint, max_iterations_per_agent):
        self.output_dir = output_dir
        self.analysis_duration = 0.0

    def run(self):
        from pathlib import Path
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        finding = {
            "name": "command-injection-apply",
            "location": "www/cgi-bin/apply.cgi:2",
            "description": "QUERY_STRING reaches system command execution",
            "link_identifiers": ["www/cgi-bin/apply.cgi", "QUERY_STRING", "system"],
            "code_snippet": "system($QUERY_STRING)",
            "risk_score": 8.0,
            "confidence": 8.0,
            "notes": "web input controls command argument",
        }
        records = layered_records_from_finding(finding)
        (output / "knowledge_base.jsonl").write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
        return "analysis complete"


class FakeFirmHiveVerificationRunner:
    duration = 0.0

    def __init__(self, output_dir):
        self.output_dir = output_dir

    def verify_concurrently(self, max_workers=5):
        from pathlib import Path
        output = Path(self.output_dir)
        record = {
            "verification_task": {"description": "QUERY_STRING reaches system command execution"},
            "verification_result": {
                "results": [{
                    "index": 0,
                    "status": "confirmed",
                    "vulnerability": True,
                    "decision_checklist": CONFIRMATION_CHECKLIST,
                    "reason": "QUERY_STRING reaches the command sink.",
                }]
            },
        }
        (output / "verification_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    def verify(self):
        self.verify_concurrently(max_workers=1)


class FakeFirmHiveReporter:
    def __init__(self, output_dir):
        self.output_dir = output_dir

    def generate_report(self):
        return None, None

    def generate_verification_report(self):
        return None, None

    def calculate_token_usage(self):
        return 0

    def write_summary(self, **_kwargs):
        from pathlib import Path
        (Path(self.output_dir) / "summary.txt").write_text("fake firmhive summary\n", encoding="utf-8")


def _patch_fake_firmhive(monkeypatch):
    def build_components(config, firmware_path, output_dir, tool_registry, firm_kb):
        analysis = FakeFirmHiveMasterAgent(firmware_path.as_posix(), output_dir.as_posix(), "", 4, 50)
        return FirmHiveRuntimeComponents(
            analysis=analysis,
            verification=FakeFirmHiveVerificationRunner(output_dir.as_posix()),
            reporter=FakeFirmHiveReporter(output_dir.as_posix()),
        )

    monkeypatch.setattr(
        "auto_firm_agent.agent.runtime.runtime.build_runtime_components",
        build_components,
    )


def test_scan_no_llm_generates_reports(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "www" / "cgi-bin").mkdir(parents=True)
    (firmware / "www" / "cgi-bin" / "apply.cgi").write_text(
        "#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\nuci set network.lan.ipaddr=$QUERY_STRING\nuci commit\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text(
        """
llm:
  base_url: ""
  api_key: ""
  model: ""
ida:
  enabled: false
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "test"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--no-llm"])

    assert result.exit_code == 0, result.stdout
    report_json = output / "reports" / "report.json"
    assert report_json.exists()
    data = json.loads(report_json.read_text(encoding="utf-8"))
    assert data["summary"]["triage"] == 0
    assert data["findings"] == []
    assert "artifacts/workflow_tasks.json" not in data["artifacts"]
    assert "artifacts/workflow_results.json" not in data["artifacts"]
    assert "artifacts/static_results.json" not in data["artifacts"]
    assert "artifacts/lua_results.json" not in data["artifacts"]
    assert "artifacts/ida_targets.json" not in data["artifacts"]
    assert not (output / "artifacts" / "workflow_tasks.json").exists()
    assert not (output / "artifacts" / "workflow_results.json").exists()
    assert not (output / "artifacts" / "static_results.json").exists()
    assert not (output / "artifacts" / "lua_results.json").exists()
    assert not (output / "artifacts" / "ida_targets.json").exists()
    assert not (output / "artifacts" / "entries.json").exists()
    assert not (output / "artifacts" / "sinks.json").exists()
    assert not (output / "artifacts" / "candidates.json").exists()


def test_scan_with_ida_does_not_run_upfront_binary_analysis(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "bin").mkdir(parents=True)
    (firmware / "bin" / "httpd").write_bytes(b"\x7fELF httpd cgi system strcpy")
    config = tmp_path / "config.yaml"
    config.write_text(
        """
ida:
  enabled: true
  install_dir: "/missing/ida"
  max_binaries: 2
  min_score: 1
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "ida-test"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--with-ida", "--no-llm"])

    assert result.exit_code == 0, result.stdout
    report = json.loads((output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["ida_targets"] == []
    assert report["findings"] == []
    assert "artifacts/ida_targets.json" not in report["artifacts"]
    assert "artifacts/ida_results.json" not in report["artifacts"]
    assert not (output / "artifacts" / "ida_targets.json").exists()
    assert not (output / "artifacts" / "ida_results.json").exists()


def test_scan_with_ida_does_not_promote_upfront_binary_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "bin").mkdir(parents=True)
    (firmware / "bin" / "httpd").write_bytes(b"\x7fELF httpd cgi system strcpy")
    ida_dir = tmp_path / "ida"
    ida_dir.mkdir()
    fake_ida = ida_dir / "idat"
    fake_ida.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['AFA_IDA_OUTPUT']).write_text(json.dumps({\n"
        "  'binary': 'bin/httpd',\n"
        "  'functions': [{'name': 'handle', 'address': '0x1000'}],\n"
        "  'imports': ['system'],\n"
        "  'strings': ['QUERY_STRING'],\n"
        "  'dangerous_xrefs': [{'sink': 'system', 'caller': 'handle', 'address': '0x1010'}],\n"
        "  'pseudocode': [{'function': 'handle', 'text': 'system(cmd);'}],\n"
        "  'limitations': []\n"
        "}))\n",
        encoding="utf-8",
    )
    fake_ida.chmod(0o755)
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
ida:
  enabled: true
  install_dir: "{ida_dir}"
  max_binaries: 1
  min_score: 1
tools: {{}}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "ida-findings"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--with-ida", "--no-llm"])

    assert result.exit_code == 0, result.stdout
    report = json.loads((output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["findings"] == []
    assert "artifacts/ida_results.json" not in report["artifacts"]



def test_scan_does_not_promote_upfront_luabyte_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "usr" / "lib" / "lua").mkdir(parents=True)
    (firmware / "usr" / "lib" / "lua" / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")
    luabyte = tmp_path / "luabyte"
    luabyte.mkdir()
    output = tmp_path / "luabyte-output"
    report_dir = output / "vul_report_lua"
    report_dir.mkdir(parents=True)
    (report_dir / "summary").write_text("1 vulnerability found:\n", encoding="utf-8")
    (report_dir / "1:True:handler.lua:handle:sys.lua:run:*.execute").write_text("tainted formvalue reaches os.execute", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
tools:
  luabyte:
    enabled: true
    path: "{luabyte}"
    timeout_seconds: 30
    output_dir: "{output}"
ida:
  enabled: false
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    scan_output = tmp_path / "project" / ".afa-runs" / "luabyte-findings"
    scan_output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(scan_output), "--no-llm"])

    assert result.exit_code == 0, result.stdout
    report = json.loads((scan_output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["findings"] == []
    assert "artifacts/lua_results.json" not in report["artifacts"]
    assert not (scan_output / "artifacts" / "lua_results.json").exists()

def test_scan_with_llm_records_agent_plan_and_review(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "www" / "cgi-bin").mkdir(parents=True)
    (firmware / "www" / "cgi-bin" / "apply.cgi").write_text(
        "#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text(
        """
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "firmware-agent"
ida:
  enabled: false
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "llm-findings"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output)])

    assert result.exit_code == 0, result.stdout
    agent_trace = json.loads((output / "artifacts" / "agent_trace.json").read_text(encoding="utf-8"))
    report = json.loads((output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert agent_trace["mode"] == "llm"
    assert agent_trace["runtime_model"] == "firmhive_source"
    assert agent_trace["firmhive"]["normalized_findings"] == len(report["findings"])
    assert agent_trace["firmhive"]["knowledge_base_records"] >= agent_trace["firmhive"]["normalized_findings"]
    assert report["agent"]["mode"] == "llm"
    assert report["agent"]["verification_results"]
    assert "artifacts/firmhive/knowledge_base.jsonl" in report["artifacts"]
    assert set(agent_trace) >= {"mode", "runtime_model", "firmhive", "findings", "verification_results", "artifacts"}


def test_scan_with_llm_writes_firm_kb_and_firmhive_trace(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        """
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "firmware-agent"
ida:
  enabled: false
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "agent-first"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output)])

    assert result.exit_code == 0, result.stdout
    firm_kb = json.loads((output / "artifacts" / "firm_kb.json").read_text(encoding="utf-8"))
    firmhive_trace = json.loads((output / "artifacts" / "firmhive_trace.json").read_text(encoding="utf-8"))
    report = json.loads((output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert firm_kb["layer_4_vulnerability"]["vulnerability_effects"]
    assert firm_kb["layer_4_vulnerability"]["confirmed_findings"]
    assert firm_kb["layer_5_agent_memory"]["observations"]
    agent_trace = json.loads((output / "artifacts" / "agent_trace.json").read_text(encoding="utf-8"))
    knowledge_records = [json.loads(line) for line in (output / "artifacts" / "firmhive" / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()]
    source_ids = {record.get("source_finding_id") for record in knowledge_records if record.get("source_finding_id")}
    assert "command-injection-apply" in source_ids
    assert any(obs["record"].get("description") == report["findings"][0]["root_cause"] for obs in firm_kb["layer_5_agent_memory"]["observations"] if isinstance(obs.get("record"), dict))
    assert agent_trace["firmhive"]["knowledge_base_records"] == len(knowledge_records)
    assert firmhive_trace["firmhive_output"].endswith("artifacts/firmhive")
    assert "external_entries" not in firm_kb
    assert firmhive_trace["runtime_model"] == "firmhive_source"
    assert "artifacts/firm_kb.json" in report["artifacts"]
    assert report["agent"]["runtime_model"] == "firmhive_source"


def test_scan_with_llm_uses_taint_tool_cards(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "usr" / "lib" / "lua").mkdir(parents=True)
    (firmware / "usr" / "lib" / "lua" / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")
    luabyte = tmp_path / "luabyte"
    luabyte.mkdir()
    output = tmp_path / "luabyte-output"
    report_dir = output / "vul_report_lua"
    report_dir.mkdir(parents=True)
    (report_dir / "summary").write_text("1 vulnerability found:\n", encoding="utf-8")
    (report_dir / "1:True:handler.lua:handle:sys.lua:run:*.execute").write_text("tainted formvalue reaches os.execute", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "taint-tool-agent"
tools:
  luabyte:
    enabled: true
    path: "{luabyte}"
    timeout_seconds: 30
    output_dir: "{output}"
ida:
  enabled: false
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    scan_output = tmp_path / "project" / ".afa-runs" / "taint-tool"
    scan_output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(scan_output)])

    assert result.exit_code == 0, result.stdout
    agent_trace = json.loads((scan_output / "artifacts" / "agent_trace.json").read_text(encoding="utf-8"))
    assert agent_trace["runtime_model"] == "firmhive_source"
    assert agent_trace["firmhive"]["knowledge_base_records"] >= 1


def test_llm_action_plan_controls_optional_static_tools(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "usr" / "lib" / "lua").mkdir(parents=True)
    (firmware / "usr" / "lib" / "lua" / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")
    luabyte = tmp_path / "luabyte"
    luabyte.mkdir()
    output = tmp_path / "luabyte-output"
    report_dir = output / "vul_report_lua"
    report_dir.mkdir(parents=True)
    (report_dir / "summary").write_text("1 vulnerability found:\n", encoding="utf-8")
    (report_dir / "1:True:handler.lua:handle:sys.lua:run:*.execute").write_text("tainted formvalue reaches os.execute", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "entry-only-agent"
tools:
  luabyte:
    enabled: true
    path: "{luabyte}"
    output_dir: "{output}"
ida:
  enabled: true
  install_dir: "/missing/ida"
  min_score: 1
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    scan_output = tmp_path / "project" / ".afa-runs" / "llm-no-static-tools"
    scan_output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(scan_output)])

    assert result.exit_code == 0, result.stdout
    report = json.loads((scan_output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert "artifacts/lua_results.json" not in report["artifacts"]
    assert "artifacts/static_results.json" not in report["artifacts"]
    assert "artifacts/ida_results.json" not in report["artifacts"]
    assert not (scan_output / "artifacts" / "lua_results.json").exists()
    assert not (scan_output / "artifacts" / "static_results.json").exists()
    assert not (scan_output / "artifacts" / "ida_results.json").exists()
    assert not any("IDA disabled" in item for item in report["limitations"])


def test_llm_action_plan_can_select_lua_taint_tool(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    (firmware / "usr" / "lib" / "lua").mkdir(parents=True)
    (firmware / "usr" / "lib" / "lua" / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")
    luabyte = tmp_path / "luabyte"
    luabyte.mkdir()
    output = tmp_path / "luabyte-output"
    report_dir = output / "vul_report_lua"
    report_dir.mkdir(parents=True)
    (report_dir / "summary").write_text("1 vulnerability found:\n", encoding="utf-8")
    (report_dir / "1:True:handler.lua:handle:sys.lua:run:*.execute").write_text("tainted formvalue reaches os.execute", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "taint-tool-agent"
tools:
  luabyte:
    enabled: true
    path: "{luabyte}"
    output_dir: "{output}"
ida:
  enabled: false
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )
    scan_output = tmp_path / "project" / ".afa-runs" / "llm-lua-tool"
    scan_output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(scan_output)])

    assert result.exit_code == 0, result.stdout
    agent_trace = json.loads((scan_output / "artifacts" / "agent_trace.json").read_text(encoding="utf-8"))
    report = json.loads((scan_output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert "artifacts/lua_results.json" not in report["artifacts"]
    assert not (scan_output / "artifacts" / "lua_results.json").exists()
    assert agent_trace["runtime_model"] == "firmhive_source"
    assert "artifacts/lua_results.json" not in report["artifacts"]


def test_scan_writes_llm_flow_relations_artifact(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        """
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "flow-agent"
ida:
  enabled: false
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )

    scan_output = tmp_path / "project" / ".afa-runs" / "flow-relations"
    scan_output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(scan_output)])

    assert result.exit_code == 0, result.stdout
    report = json.loads((scan_output / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["agent"]["runtime_model"] == "firmhive_source"
    assert report["agent"]["verification_results"]
    assert "artifacts/firmhive/knowledge_base.jsonl" in report["artifacts"]


def test_scan_with_llm_executes_delegated_child_agent(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        """
llm:
  base_url: "mock://llm"
  api_key: "key"
  model: "delegate-agent"
ida:
  enabled: false
tools: {}
scan:
  max_file_size_mb: 1
""".strip(),
        encoding="utf-8",
    )

    output = tmp_path / "project" / ".afa-runs" / "delegate-agent"
    output.parent.mkdir(parents=True)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output)])

    assert result.exit_code == 0, result.stdout
    agent_trace = json.loads((output / "artifacts" / "agent_trace.json").read_text(encoding="utf-8"))
    firm_kb = json.loads((output / "artifacts" / "firm_kb.json").read_text(encoding="utf-8"))
    events_path = output / "artifacts" / "agent_events.jsonl"
    assert agent_trace["runtime_model"] == "firmhive_source"
    assert firm_kb["layer_4_vulnerability"]["vulnerability_effects"]
    assert firm_kb["layer_5_agent_memory"]["observations"]
    assert not events_path.exists()
    assert set(agent_trace) >= {"mode", "runtime_model", "firmhive", "findings", "verification_results", "artifacts"}


def test_cli_progress_tui_ignores_removed_plan_and_agent_tree_phases(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  model: planner\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        progress.update("llm_plan", "selected", actions="kb_query,lua_taint")
        progress.update("llm_agent", "action", worker="firmhive-worker-1", action="inspect_sink", finding="FIND-001")
        progress.update("llm_paths", "running", current="FIND-001", progress="1/3")
        progress.update("agent_tree", "updated", tree="firmhive_root\n  directory_selector\n  firmhive-worker-1")
        progress.update("llm_review", "complete", batches=2)
        progress.update("firmhive_analysis", "running")
        progress.update("firmhive_verification", "complete")
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output)])

    assert result.exit_code == 0, result.stdout
    assert "LLM plan" not in result.stdout
    assert "LLM agent" not in result.stdout
    assert "firmhive-worker-1" not in result.stdout
    assert "inspect_sink" not in result.stdout
    assert "Agent tree" not in result.stdout
    assert "asset-mapper" not in result.stdout
    assert "Path analysis" not in result.stdout
    assert "FIND-001" not in result.stdout
    assert "FirmHive analysis" in result.stdout
    assert "FirmHive verification" in result.stdout


def test_run_scan_emits_path_progress_without_plan_or_tree_progress(tmp_path, monkeypatch):
    _patch_fake_firmhive(monkeypatch)
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("#!/bin/sh\ncmd=$QUERY_STRING\nsystem($cmd)\n", encoding="utf-8")
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / ".afa-runs" / "tree-progress")
    config = AppConfig(
        llm=LlmConfig(base_url="mock://llm", api_key="key", model="firmware-agent"),
        scan=ScanConfig(max_file_size_mb=1),
    )

    updates = []

    class ProgressRecorder:
        def update(self, phase, status, **counts):
            updates.append((phase, status, counts))

    result = run_scan(firmware, config, workspace, no_llm=False, progress=ProgressRecorder())

    phases = [phase for phase, _status, _counts in updates]
    agent_updates = [counts for phase, _status, counts in updates if phase == "llm_agent"]
    assert result.triage + result.confirmed + result.probable > 0
    assert "llm_plan" not in phases
    assert "agent_tree" not in phases
    assert "firmhive_analysis" in phases
    assert "firmhive_verification" in phases
    assert not agent_updates
