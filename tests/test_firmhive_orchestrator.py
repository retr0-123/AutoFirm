import json
from pathlib import Path

from auto_firm_agent.agent.orchestration.scan import build_scan_result, run_llm_scan, run_scan, run_static_scan
from auto_firm_agent.agent.orchestration.llm_result import build_llm_scan_result
from auto_firm_agent.agent.orchestration.result import build_scan_result as build_scan_result_from_result_module
from auto_firm_agent.agent.orchestration.routing import run_configured_scan
from auto_firm_agent.agent.orchestration.scan_modes import run_llm_scan as run_llm_scan_from_modes
from auto_firm_agent.agent.orchestration.scan_modes import run_static_scan as run_static_scan_from_modes
from auto_firm_agent.agent.orchestration.setup import prepare_scan_tools
from auto_firm_agent.agent.orchestration.static_artifacts import write_static_scan_artifacts
from auto_firm_agent.agent.orchestration.static_scan import build_static_scan_context
from auto_firm_agent.agent.runtime.master_factory import FirmHiveRuntimeComponents
from auto_firm_agent.agent.state.schema import FirmwareGraphState
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.config.schema import AppConfig, FirmHiveConfig
from auto_firm_agent.inventory.models import Asset, Inventory
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace


def test_orchestration_import_paths_are_available_after_package_restructure():
    from auto_firm_agent.agent.orchestration.result import build_scan_result as packaged_build_scan_result
    from auto_firm_agent.agent.orchestration.scan_modes import run_llm_scan as packaged_run_llm_scan
    from auto_firm_agent.agent.orchestration.scan_modes import run_static_scan as packaged_run_static_scan
    from auto_firm_agent.agent.orchestration.routing import run_configured_scan as packaged_run_configured_scan

    assert build_scan_result is packaged_build_scan_result
    assert run_llm_scan_from_modes is packaged_run_llm_scan
    assert run_static_scan_from_modes is packaged_run_static_scan
    assert run_configured_scan is packaged_run_configured_scan


class FakeFirmHiveMasterAgent:
    def __init__(self, firmware_root_path, output_dir, user_input, max_levels_for_blueprint, max_iterations_per_agent):
        self.output_dir = output_dir
        self.analysis_duration = 0.0

    def run(self):
        from pathlib import Path
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        finding = {
            "location": "www/cgi-bin/apply.cgi:1",
            "description": "QUERY_STRING reaches system command execution",
            "risk_score": 8.0,
            "confidence": 8.0,
        }
        (output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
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
                    "decision_checklist": {
                        "artifact_exists": True,
                        "location_matches": True,
                        "attacker_controlled": True,
                        "handoff_supported": True,
                        "guard_accounted_for": True,
                        "sink_reachable": True,
                        "effect_supported": True,
                        "exploitability_supported": True,
                    },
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
        (Path(self.output_dir) / "summary.txt").write_text("fake firmhive summary\n", encoding="utf-8")


def _patch_fake_firmhive(monkeypatch):
    def build_components(config, firmware_path, output_dir, tool_registry, firm_kb):
        return FirmHiveRuntimeComponents(
            analysis=FakeFirmHiveMasterAgent(firmware_path.as_posix(), output_dir.as_posix(), "", 4, 50),
            verification=FakeFirmHiveVerificationRunner(output_dir.as_posix()),
            reporter=FakeFirmHiveReporter(output_dir.as_posix()),
        )

    monkeypatch.setattr(
        "auto_firm_agent.agent.runtime.runtime.build_runtime_components",
        build_components,
    )


def test_run_scan_uses_firmhive_runtime_and_writes_afa_reports(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    workspace = Workspace(
        project_root=tmp_path,
        run_dir=tmp_path / "run",
        logs_dir=tmp_path / "run" / "logs",
        artifacts_dir=tmp_path / "run" / "artifacts",
        reports_dir=tmp_path / "run" / "reports",
    )
    _patch_fake_firmhive(monkeypatch)

    result = run_scan(firmware, AppConfig(firmhive=FirmHiveConfig(mode="all")), workspace, no_llm=False)

    report = json.loads(result.reports.json.read_text(encoding="utf-8"))
    assert result.confirmed == 1
    assert report["agent"]["runtime_model"] == "firmhive_source"
    assert report["findings"][0]["status"] == "confirmed"
    assert "artifacts/firmhive/knowledge_base.jsonl" in report["artifacts"]
    assert (workspace.artifacts_dir / "firm_kb.json").exists()


def test_prepare_scan_tools_sets_artifact_dir_and_preserves_registry(tmp_path):
    config = AppConfig()
    workspace = Workspace(
        project_root=tmp_path,
        run_dir=tmp_path / "run",
        logs_dir=tmp_path / "run" / "logs",
        artifacts_dir=tmp_path / "run" / "artifacts",
        reports_dir=tmp_path / "run" / "reports",
    )
    registry = ToolRegistry()

    prepared = prepare_scan_tools(config, workspace, registry)

    assert prepared is registry
    assert config.tools["artifacts"]["output_dir"] == workspace.artifacts_dir


def test_run_configured_scan_routes_to_selected_scan_mode(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    config = AppConfig()
    workspace = object()
    progress = object()
    registry = ToolRegistry()
    llm_result = object()
    static_result = object()
    calls = []

    def fake_llm_scan(firmware_path, app_config, scan_workspace, progress=None, registry=None):
        calls.append(("llm", firmware_path, app_config, scan_workspace, progress, registry))
        return llm_result

    def fake_static_scan(firmware_path, app_config, scan_workspace, progress=None):
        calls.append(("static", firmware_path, app_config, scan_workspace, progress))
        return static_result

    monkeypatch.setattr("auto_firm_agent.agent.orchestration.routing.run_llm_scan", fake_llm_scan)
    monkeypatch.setattr("auto_firm_agent.agent.orchestration.routing.run_static_scan", fake_static_scan)

    llm_scan_result = run_configured_scan(
        firmware,
        config,
        workspace,
        no_llm=False,
        progress=progress,
        registry=registry,
    )
    static_scan_result = run_configured_scan(
        firmware,
        config,
        workspace,
        no_llm=True,
        progress=progress,
        registry=registry,
    )

    assert llm_scan_result is llm_result
    assert static_scan_result is static_result
    assert calls == [
        ("llm", firmware, config, workspace, progress, registry),
        ("static", firmware, config, workspace, progress),
    ]


def test_build_scan_result_writes_reports_with_counts_and_deduped_artifacts(tmp_path):
    inventory = Inventory(
        root=tmp_path / "firmware",
        assets=[
            Asset(path=Path("bin/httpd"), relative_path="bin/httpd", kind="elf", size=10, sha256="a", mode="0644"),
            Asset(path=Path("etc/config"), relative_path="etc/config", kind="config", size=5, sha256="b", mode="0644"),
            Asset(path=Path("bin/busybox"), relative_path="bin/busybox", kind="elf", size=12, sha256="c", mode="0755"),
        ],
    )
    findings = [
        Finding(
            id="confirmed-1",
            type="command-injection",
            severity="high",
            confidence="high",
            status="confirmed",
            affected_files=[Path("bin/httpd")],
            entry_points=[],
            sinks=[],
            route=[],
            root_cause="tainted input reaches command execution",
            external_trigger_evidence="HTTP query string",
            impact="remote command execution",
        ),
        Finding(
            id="triage-1",
            type="command-injection",
            severity="medium",
            confidence="medium",
            status="triage",
            affected_files=[Path("bin/busybox")],
            entry_points=[],
            sinks=[],
            route=[],
            root_cause="needs manual verification",
            external_trigger_evidence="network parameter",
            impact="possible command execution",
        ),
    ]

    result = build_scan_result(
        findings,
        tmp_path / "reports",
        inventory=inventory,
        artifacts=["artifacts/inventory.json", "artifacts/evidence.json", "artifacts/inventory.json"],
        limitations=["static scan only"],
        agent={"runtime_model": "test"},
    )

    report = json.loads(result.reports.json.read_text(encoding="utf-8"))
    assert result.confirmed == 1
    assert result.probable == 0
    assert result.triage == 1
    assert report["inventory_summary"] == {"elf": 2, "config": 1}
    assert report["artifacts"] == ["artifacts/inventory.json", "artifacts/evidence.json"]
    assert report["limitations"] == ["static scan only"]
    assert report["agent"] == {"runtime_model": "test"}


def test_orchestrator_reexports_result_builder():
    assert build_scan_result is build_scan_result_from_result_module


def test_orchestrator_reexports_scan_mode_runners():
    assert run_llm_scan is run_llm_scan_from_modes
    assert run_static_scan is run_static_scan_from_modes


def test_build_llm_scan_result_writes_reports_from_graph_state(tmp_path):
    firmware = tmp_path / "firmware"
    state = FirmwareGraphState(firmware_path=firmware)
    state.inventory = Inventory(root=firmware, assets=[])
    state.findings = [
        Finding(
            id="confirmed-1",
            type="command-injection",
            severity="high",
            confidence="high",
            status="confirmed",
            affected_files=[Path("bin/httpd")],
            entry_points=[],
            sinks=[],
            route=[],
            root_cause="tainted input reaches command execution",
            external_trigger_evidence="HTTP query string",
            impact="remote command execution",
        )
    ]
    state.artifacts = ["artifacts/firmhive/knowledge_base.jsonl"]
    state.limitations = ["needs manual review"]
    state.agent_trace = {"runtime_model": "firmhive_source"}

    result = build_llm_scan_result(state, tmp_path / "reports")

    report = json.loads(result.reports.json.read_text(encoding="utf-8"))
    assert result.confirmed == 1
    assert report["artifacts"] == [
        "artifacts/inventory.json",
        "artifacts/evidence.json",
        "artifacts/firmhive/knowledge_base.jsonl",
    ]
    assert report["limitations"] == ["needs manual review"]
    assert report["agent"] == {"runtime_model": "firmhive_source"}


def test_run_static_scan_writes_artifacts_reports_and_progress(tmp_path):
    firmware = tmp_path / "firmware"
    (firmware / "etc").mkdir(parents=True)
    (firmware / "etc" / "config").write_text("option enabled 1\n", encoding="utf-8")
    workspace = Workspace(
        project_root=tmp_path,
        run_dir=tmp_path / "run",
        logs_dir=tmp_path / "run" / "logs",
        artifacts_dir=tmp_path / "run" / "artifacts",
        reports_dir=tmp_path / "run" / "reports",
    )

    class ProgressRecorder:
        def __init__(self):
            self.events = []

        def update(self, stage, status, **details):
            self.events.append((stage, status, details))

    progress = ProgressRecorder()

    result = run_static_scan(firmware, AppConfig(), workspace, progress=progress)

    assert result.confirmed == 0
    assert result.triage == 0
    assert (workspace.artifacts_dir / "inventory.json").exists()
    assert json.loads((workspace.artifacts_dir / "evidence.json").read_text(encoding="utf-8")) == []
    report = json.loads(result.reports.json.read_text(encoding="utf-8"))
    assert report["findings"] == []
    assert report["artifacts"] == ["artifacts/inventory.json", "artifacts/evidence.json"]
    assert ("llm", "disabled", {}) in progress.events


def test_write_static_scan_artifacts_writes_inventory_and_evidence(tmp_path):
    inventory = Inventory(root=tmp_path / "firmware", assets=[])
    finding = Finding(
        id="triage-1",
        type="command-injection",
        severity="medium",
        confidence="medium",
        status="triage",
        affected_files=[Path("bin/httpd")],
        entry_points=[],
        sinks=[],
        route=[],
        root_cause="needs manual verification",
        external_trigger_evidence="network parameter",
        impact="possible command execution",
    )

    artifacts = write_static_scan_artifacts(tmp_path / "artifacts", inventory, [finding])

    assert artifacts == ["artifacts/inventory.json", "artifacts/evidence.json"]
    assert json.loads((tmp_path / "artifacts" / "inventory.json").read_text(encoding="utf-8"))["root"] == (tmp_path / "firmware").as_posix()
    evidence = json.loads((tmp_path / "artifacts" / "evidence.json").read_text(encoding="utf-8"))
    assert evidence[0]["id"] == "triage-1"


def test_build_static_scan_context_scans_inventory_and_reports_progress(tmp_path):
    firmware = tmp_path / "firmware"
    (firmware / "etc").mkdir(parents=True)
    (firmware / "etc" / "config").write_text("option enabled 1\n", encoding="utf-8")

    class ProgressRecorder:
        def __init__(self):
            self.events = []

        def update(self, stage, status, **details):
            self.events.append((stage, status, details))

    progress = ProgressRecorder()

    context = build_static_scan_context(firmware, AppConfig(), progress=progress)

    assert context.inventory.root == firmware
    assert len(context.inventory.assets) == 1
    assert context.findings == []
    assert context.limitations == []
    assert ("inventory", "complete", {"assets": 1}) in progress.events
    assert ("validation", "complete", {"findings": 0}) in progress.events


def test_run_llm_scan_uses_firmhive_runtime_and_completes_llm_progress(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    workspace = Workspace(
        project_root=tmp_path,
        run_dir=tmp_path / "run",
        logs_dir=tmp_path / "run" / "logs",
        artifacts_dir=tmp_path / "run" / "artifacts",
        reports_dir=tmp_path / "run" / "reports",
    )
    _patch_fake_firmhive(monkeypatch)

    class ProgressRecorder:
        def __init__(self):
            self.events = []

        def update(self, stage, status, **details):
            self.events.append((stage, status, details))

    progress = ProgressRecorder()

    result = run_llm_scan(firmware, AppConfig(firmhive=FirmHiveConfig(mode="all")), workspace, progress=progress)

    report = json.loads(result.reports.json.read_text(encoding="utf-8"))
    assert result.confirmed == 1
    assert report["agent"]["runtime_model"] == "firmhive_source"
    assert "artifacts/firmhive/knowledge_base.jsonl" in report["artifacts"]
    assert ("llm", "complete", {}) in progress.events
