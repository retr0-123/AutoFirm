import json
from pathlib import Path

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers
from auto_firm_agent.agent.knowledge.schema import DataflowFact, FirmKnowledgeBase, FirmwareStructureKnowledge, KnowledgePatch
from auto_firm_agent.agent.runtime.artifacts import write_normalized_artifacts
from auto_firm_agent.agent.runtime.finalize import merge_and_write_firmhive_state
from auto_firm_agent.agent.runtime.kb.merge import merge_runtime_kb
from auto_firm_agent.agent.runtime.kb.builder import firm_kb_from_records
from auto_firm_agent.agent.runtime.kb.records import read_jsonl_records
from auto_firm_agent.agent.runtime.kb.patch import knowledge_patch_has_updates
from auto_firm_agent.agent.runtime.kb.pretool import build_pretool_knowledge_patch
from auto_firm_agent.agent.runtime.kb.prescan import build_prescan_knowledge_patch
from auto_firm_agent.agent.runtime.master_factory import FirmHiveRuntimeComponents, build_runtime_master_agent
from auto_firm_agent.agent.runtime.phases import run_firmhive_agent_phases
from auto_firm_agent.agent.runtime.master_config import build_master_agent_kwargs, llm_overrides
from auto_firm_agent.agent.runtime.kb.findings import finding_from_firmhive_record, is_vulnerability_report
from auto_firm_agent.agent.runtime.context import build_firmhive_run_context
from auto_firm_agent.agent.runtime.state import attach_runtime_inventory, build_firmhive_state
from auto_firm_agent.agent.runtime.run_context import finalize_firmhive_state, prepare_firmhive_run
from auto_firm_agent.agent.runtime.runtime import FirmHiveRuntime, prepare_firmhive_output_dir, run_firmhive_runtime, write_firmhive_legacy_outputs
from auto_firm_agent.agent.runtime.trace import build_agent_trace
from auto_firm_agent.agent.orchestration.progress import firmhive_progress_callback, progress_update, report_firmhive_completion
from auto_firm_agent.analysis.models import Finding, Sink
from auto_firm_agent.config.schema import AppConfig, FirmHiveConfig
from auto_firm_agent.agent_core.firmware.tools.registry_action import RegistryActionTool
from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.inventory.models import Asset, Inventory
from auto_firm_agent.tools.base import AgentToolCard, PreToolResult, StaticAnalysisResult, StaticEvidence
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.workspace.manager import Workspace
from auto_firm_agent.agent.runtime.worker_tools import build_registry_action_tools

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


def test_firmhive_runtime_import_paths_are_available_after_package_restructure():
    from auto_firm_agent.agent.runtime.runtime import FirmHiveRuntime as PackagedFirmHiveRuntime
    from auto_firm_agent.agent.runtime.state import build_firmhive_state as packaged_build_firmhive_state
    from auto_firm_agent.agent.runtime.kb.runtime_snapshot import load_runtime_kb_snapshot

    assert FirmHiveRuntime is PackagedFirmHiveRuntime
    assert build_firmhive_state is packaged_build_firmhive_state
    assert callable(load_runtime_kb_snapshot)


class FakePrescanTool:
    name = "fake-prescan"
    capabilities = {"lua_taint"}
    prescan_capabilities = {"lua_taint"}

    def __init__(self):
        self.analyzed: list[Path] = []

    def supports(self, asset: Asset) -> bool:
        return asset.path.suffix == ".lua"

    def analyze(self, asset: Asset) -> StaticAnalysisResult:
        self.analyzed.append(asset.path)
        return StaticAnalysisResult(
            tool=self.name,
            target=asset.path,
            evidence=[StaticEvidence(
                kind="lua_taint",
                file=asset.path,
                evidence="QUERY_STRING reaches os.execute",
                metadata={
                    "luabyte": {
                        "source": {"file": asset.path.as_posix(), "function": "handler", "trigger": "QUERY_STRING"},
                        "sink": {"file": asset.path.as_posix(), "function": "handler", "trigger": "os.execute"},
                        "sanitized": False,
                    }
                },
            )],
        )


class FakePreTool:
    name = "fake-pretool"
    capabilities = {"firmware_manifest"}
    pretool_capabilities = {"firmware_manifest"}

    def __init__(self):
        self.calls = []

    def run(self, firmware_path: Path, assets: list[Asset]) -> PreToolResult:
        self.calls.append((firmware_path, [asset.path for asset in assets]))
        return PreToolResult(
            tool=self.name,
            summary="indexed firmware surface",
            raw_knowledge=[{"path": "www/cgi-bin/luci", "reason": "Lua CGI entry"}],
            firmware_structure={
                "runtime_stack": ["uhttpd", "luci"],
                "interesting_assets": ["www/cgi-bin/luci"],
            },
            external_entries=[{
                "id": "entry-luci",
                "kind": "luci_cgi",
                "asset": "www/cgi-bin/luci",
                "handler": "luci.sgi.cgi.run",
            }],
            protocol_facts=[{
                "id": "proto-http",
                "protocol": "http",
                "endpoint": "/cgi-bin/luci",
            }],
            connectivity_facts=[{
                "id": "connect-uhttpd-luci",
                "source": "uhttpd",
                "target": "www/cgi-bin/luci",
                "relation": "routes_to",
            }],
            handoff_facts=[{
                "id": "handoff-luci",
                "source": "www/cgi-bin/luci",
                "target": "luci.dispatcher",
            }],
            dataflow_facts=[{
                "id": "flow-luci",
                "source": {"file": "www/cgi-bin/luci"},
                "sink": {"function": "luci.dispatcher"},
            }],
            artifact=firmware_path / "pretool.json",
        )


def _write_finish_message(path: Path, final_response: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({
            "role": "assistant",
            "content": json.dumps({
                "action": "finish",
                "action_input": {"final_response": final_response},
                "status": "complete",
            }),
        }) + "\n",
        encoding="utf-8",
    )


class FakeActionTool:
    name = "fake-action"
    capabilities = {"fake_action"}

    def __init__(self):
        self.calls = []
        self.agent_tool_cards = [
            AgentToolCard(
                name="fake_registry_action",
                when_to_use="Use in tests to prove FirmHive can call registry actions.",
                input_schema={"action": "fake_registry_action", "value": "example"},
                guidance="Return the provided value.",
            )
        ]
        self.agent_action_handlers = {"fake_registry_action": self.handle}

    def handle(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        self.calls.append((finding.id, dict(action)))
        return {"tool": "fake_registry_action", "ok": True, "summary": "called", "payload": {"value": action.get("value")}, "error": None}


class CapturingToolInjectionMasterAgent:
    injected_tools = []

    def __init__(self, output_dir, injected_tools):
        self.output_dir = output_dir
        self.context = FlexibleContext(output=Path(output_dir).as_posix())
        self.analysis_duration = 0.0
        CapturingToolInjectionMasterAgent.injected_tools = injected_tools

    def run(self):
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        (output / "knowledge_base.jsonl").write_text("", encoding="utf-8")

    def verify(self):
        pass

    def verify_concurrently(self, max_workers=5):
        pass


class CapturingLlmConfigMasterAgent:
    llm_overrides = {}

    def __init__(self, output_dir, llm_overrides):
        self.output_dir = output_dir
        self.context = FlexibleContext(output=Path(output_dir).as_posix())
        self.analysis_duration = 0.0
        CapturingLlmConfigMasterAgent.llm_overrides = dict(llm_overrides)

    def run(self):
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        (output / "knowledge_base.jsonl").write_text("", encoding="utf-8")

    def verify(self):
        pass

    def verify_concurrently(self, max_workers=5):
        pass


class CapturingFirmHiveMasterAgent:
    registry_names: list[str] = []
    observation_count = 0
    dataflow_count = 0

    def __init__(self, output_dir, registry, firm_kb):
        self.output_dir = output_dir
        self.context = FlexibleContext(output=Path(output_dir).as_posix())
        self.analysis_duration = 0.0
        self.registry = registry
        self.firm_kb = firm_kb

    def run(self):
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        CapturingFirmHiveMasterAgent.registry_names = self.registry.names()
        CapturingFirmHiveMasterAgent.observation_count = len(self.firm_kb.layer_5_agent_memory.observations)
        CapturingFirmHiveMasterAgent.dataflow_count = len(self.firm_kb.layer_3_dataflow.dataflow_facts)
        finding = {
            "location": "www/handler.lua:1",
            "description": "QUERY_STRING reaches os.execute",
            "risk_score": 8.0,
            "confidence": 8.0,
        }
        (output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")

    def verify(self):
        pass

    def verify_concurrently(self, max_workers=5):
        pass


class CapturingAblationConfigMasterAgent:
    init_kwargs = {}
    verify_calls = 0
    verify_concurrently_calls = []

    def __init__(self, **kwargs):
        self.output_dir = kwargs["output_dir"]
        self.context = FlexibleContext(output=Path(self.output_dir).as_posix())
        self.analysis_duration = 0.0
        CapturingAblationConfigMasterAgent.init_kwargs = dict(kwargs)
        CapturingAblationConfigMasterAgent.verify_calls = 0
        CapturingAblationConfigMasterAgent.verify_concurrently_calls = []

    def run(self):
        output = Path(self.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        (output / "knowledge_base.jsonl").write_text("", encoding="utf-8")

    def verify(self):
        CapturingAblationConfigMasterAgent.verify_calls += 1

    def verify_concurrently(self, max_workers=5):
        CapturingAblationConfigMasterAgent.verify_concurrently_calls.append(max_workers)


class RecordingAnalysisPhase:
    def __init__(self, calls: list[tuple[str, int | None]]) -> None:
        self.calls = calls

    def run(self):
        self.calls.append(("run", None))


class RecordingVerificationPhase:
    def __init__(self, calls: list[tuple[str, int | None]]) -> None:
        self.calls = calls

    def verify(self):
        self.calls.append(("verify", None))

    def verify_concurrently(self, max_workers=5):
        self.calls.append(("verify_concurrently", max_workers))


class RecordingPhaseComponents:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int | None]] = []
        self.analysis = RecordingAnalysisPhase(self.calls)
        self.verification = RecordingVerificationPhase(self.calls)


class RecordingProgress:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []
        self.counts: list[dict[str, int | str]] = []

    def update(self, phase: str, status: str, **counts):
        self.events.append((phase, status))
        self.counts.append(dict(counts))


def _workspace(tmp_path):
    return Workspace(
        project_root=tmp_path,
        run_dir=tmp_path / "run",
        logs_dir=tmp_path / "run" / "logs",
        artifacts_dir=tmp_path / "run" / "artifacts",
        reports_dir=tmp_path / "run" / "reports",
    )


def _finding_for_registry_tool(tmp_path):
    target = tmp_path / "bin" / "httpd"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"\x7fELF")
    sink = Sink(id="SINK-001", kind="command_execution", file=target, line=1, evidence="system")
    return Finding(
        id="FIND-001",
        type="command_injection",
        severity="high",
        confidence="medium",
        status="triage",
        affected_files=[target],
        entry_points=[],
        sinks=[sink],
        route=[target.as_posix()],
        root_cause="test finding",
        external_trigger_evidence="test input",
        impact="test impact",
        limitations=[],
        raw_evidence_refs=[],
    )


def test_build_agent_trace_summarizes_firmhive_records(tmp_path):
    finding = _finding_for_registry_tool(tmp_path)
    firmhive_output = tmp_path / "firmhive"
    firmhive_output.mkdir()
    (firmhive_output / "knowledge_base.jsonl").write_text("{}\n", encoding="utf-8")
    verification_records = [{"verification_result": "Confirmed"}]
    agent_tree = [{"agent_id": "root"}]

    trace = build_agent_trace(
        firmhive_output,
        findings=[finding],
        kb_records=[{"description": "finding"}, {"record_type": "agent_observation"}],
        verification_records=verification_records,
        agent_tree=agent_tree,
        finding_record_count=1,
    )

    assert trace["mode"] == "llm"
    assert trace["runtime_model"] == "firmhive_source"
    assert trace["firmhive"] == {
        "output_dir": firmhive_output.as_posix(),
        "knowledge_base_records": 2,
        "finding_records": 1,
        "normalized_findings": 1,
        "verification_records": 1,
        "agent_tree_records": 1,
    }
    assert trace["agent_tree"] == agent_tree
    assert trace["findings"][0]["id"] == finding.id
    assert "artifacts/firmhive/knowledge_base.jsonl" in trace["artifacts"]


def test_finding_from_firmhive_record_maps_verification_and_evidence(tmp_path):
    firmware = tmp_path / "firmware"
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    record = ensure_finding_identifiers({
        "location": "www/apply.cgi:12",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": ["QUERY_STRING", "www/apply.cgi", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "notes": "HTTP input controls command argument",
        "risk_score": 8.0,
        "confidence": 7.0,
    })
    verification_records = [{
        "verification_task": {"findings": [{
            "candidate_id": record["candidate_id"],
            "chain_id": record["chain_id"],
            "description": record["description"],
        }]},
        "verification_result": {"results": [{
            "candidate_id": record["candidate_id"],
            "index": 0,
            "status": "confirmed",
            "vulnerability": True,
            "decision_checklist": CONFIRMATION_CHECKLIST,
        }]},
    }]

    finding = finding_from_firmhive_record(1, record, firmware, verification_records)

    assert finding.id == "FIRMHIVE-001"
    assert finding.type == "command_injection"
    assert finding.status == "confirmed"
    assert finding.confidence == "high"
    assert finding.severity == "high"
    assert finding.affected_files == [firmware / "www" / "apply.cgi"]
    assert finding.entry_points[0].external_input == ["QUERY_STRING"]
    assert finding.sinks[0].line == 12
    assert "system($QUERY_STRING)" in finding.raw_evidence_refs


def test_finding_from_firmhive_record_uses_specific_fallback_categories(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    cases = [
        ("Lighttpd version 1.4.53 disclosure via server.tag response header", "info_disclosure"),
        ("DNS rebinding protection disabled with rebind_protection 0", "dns_rebinding"),
        ("World-writable lighttpd log directory chmod 0777", "insecure_permission"),
        ("Group-writable DHCP configuration file permissions allow modification", "insecure_permission"),
        ("Potential symlink traversal through zonename timezone setup", "path_traversal"),
        ("Unclassified risky firmware behavior requiring triage", "configuration_weakness"),
    ]

    for index, (description, expected_type) in enumerate(cases, 1):
        finding = finding_from_firmhive_record(
            index,
            {"description": description, "risk_score": 6.0, "confidence": 7.0},
            firmware,
            [],
        )

        assert finding.type == expected_type
        assert finding.sinks[0].kind == expected_type
        assert finding.type != "firmhive_finding"


def test_is_vulnerability_report_requires_risk_and_description_or_name():
    assert is_vulnerability_report({"description": "command injection", "risk_score": 8.0}) is True
    assert is_vulnerability_report({"name": "command injection", "risk_score": "7"}) is True
    assert is_vulnerability_report({"description": "informational", "risk_score": 0.5}) is False
    assert is_vulnerability_report({"description": "invalid", "risk_score": "not-a-number"}) is False
    assert is_vulnerability_report({"risk_score": 8.0}) is False


def test_is_vulnerability_report_unwraps_flat_observation_source_record():
    assert is_vulnerability_report({
        "record_type": "flat_observation",
        "finding": {"description": "command injection", "risk_score": 8.0},
    }) is True


def test_firm_kb_from_records_adds_effects_confirmed_findings_and_verification_observations(tmp_path):
    confirmed = _finding_for_registry_tool(tmp_path)
    confirmed.status = "confirmed"
    confirmed.confidence = "high"
    confirmed.impact = "remote command execution"
    confirmed.raw_evidence_refs = ["www/apply.cgi:12", "system($QUERY_STRING)"]
    verification_records = [{"verification_result": "Confirmed exploitable path"}]

    kb = firm_kb_from_records(
        tmp_path,
        findings=[confirmed],
        kb_records=[{
            "record_type": "dataflow_fact",
            "id": "flow-apply",
            "source": {"file": "www/apply.cgi"},
            "sink": {"file": "bin/sh"},
        }],
        verification_records=verification_records,
    )

    assert kb.layer_3_dataflow.dataflow_facts[0].id == "flow-apply"
    assert kb.layer_4_vulnerability.vulnerability_effects[0].finding_id == confirmed.id
    assert kb.layer_4_vulnerability.vulnerability_effects[0].effect == "remote command execution"
    assert kb.layer_4_vulnerability.confirmed_findings[0].id == confirmed.id
    assert kb.layer_5_agent_memory.observations[-1] == {
        "kind": "firmhive_verification_record",
        "record": verification_records[0],
    }


def test_read_jsonl_records_skips_missing_invalid_and_non_object_records(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text(
        "\ufeff{\"id\": 1}\n"
        "\n"
        "not json\n"
        "[\"not\", \"object\"]\n"
        "{\"id\": 2}\n",
        encoding="utf-8",
    )

    assert read_jsonl_records(path) == [{"id": 1}, {"id": 2}]
    assert read_jsonl_records(tmp_path / "missing.jsonl") == []


def test_write_normalized_artifacts_writes_state_outputs_and_appends_unique_artifacts(tmp_path):
    from auto_firm_agent.agent.state.schema import FirmwareGraphState

    state = FirmwareGraphState(firmware_path=tmp_path)
    state.findings = [_finding_for_registry_tool(tmp_path)]
    state.agent_trace = {"runtime_model": "firmhive_source"}
    state.firmhive_trace = {"firmhive_output": "out"}
    state.artifacts = ["artifacts/firm_kb.json"]

    write_normalized_artifacts(state, tmp_path / "artifacts")

    firm_kb = json.loads((tmp_path / "artifacts" / "firm_kb.json").read_text(encoding="utf-8"))
    assert firm_kb["firmware_root"] == tmp_path.as_posix()
    assert json.loads((tmp_path / "artifacts" / "agent_trace.json").read_text(encoding="utf-8")) == {"runtime_model": "firmhive_source"}
    assert json.loads((tmp_path / "artifacts" / "firmhive_trace.json").read_text(encoding="utf-8")) == {"firmhive_output": "out"}
    assert json.loads((tmp_path / "artifacts" / "evidence.json").read_text(encoding="utf-8"))[0]["id"] == "FIND-001"
    summary = json.loads((tmp_path / "artifacts" / "evidence_pipeline_summary.json").read_text(encoding="utf-8"))
    assert summary == {"fragment_count": 0, "edge_count": 0, "hypothesis_count": 0, "gap_task_count": 0}
    assert state.artifacts == [
        "artifacts/firm_kb.json",
        "artifacts/agent_trace.json",
        "artifacts/firmhive_trace.json",
        "artifacts/evidence.json",
        "artifacts/evidence_fragments.jsonl",
        "artifacts/evidence_edges.jsonl",
        "artifacts/hypotheses.jsonl",
        "artifacts/gap_queue.jsonl",
        "artifacts/evidence_pipeline_summary.json",
    ]


def test_merge_and_write_firmhive_state_merges_runtime_kb_and_writes_artifacts(tmp_path):
    from auto_firm_agent.agent.state.schema import FirmwareGraphState

    runtime_kb = FirmKnowledgeBase(firmware_root=tmp_path)
    runtime_kb.apply_patch(KnowledgePatch(dataflow_facts=[
        DataflowFact(id="runtime-flow", source={"file": "www/apply.cgi"}, sink={"file": "bin/sh"})
    ]))
    state = FirmwareGraphState(firmware_path=tmp_path)

    result = merge_and_write_firmhive_state(state, runtime_kb, tmp_path / "artifacts")

    assert result is state
    assert result.firm_kb.layer_3_dataflow.dataflow_facts[0].id == "runtime-flow"
    assert (tmp_path / "artifacts" / "firm_kb.json").exists()
    assert "artifacts/firm_kb.json" in result.artifacts


def test_merge_runtime_kb_copies_runtime_layers_into_existing_output_kb(tmp_path):
    runtime_kb = FirmKnowledgeBase(firmware_root=tmp_path)
    runtime_kb.apply_patch(KnowledgePatch(
        dataflow_facts=[
            DataflowFact(id="runtime-flow", source={"file": "www/apply.cgi"}, sink={"file": "bin/sh"}),
        ],
        agent_observations=[{"kind": "runtime_observation"}],
    ))
    output_kb = FirmKnowledgeBase(firmware_root=tmp_path)

    merged = merge_runtime_kb(runtime_kb, output_kb)

    assert merged is output_kb
    assert merged.layer_3_dataflow.dataflow_facts[0].id == "runtime-flow"
    assert merged.layer_5_agent_memory.observations[0]["kind"] == "runtime_observation"


def test_registry_action_tool_executes_registered_agent_action(tmp_path):
    registry = ToolRegistry()
    fake_tool = FakeActionTool()
    registry.register("fake-action", fake_tool)
    finding = _finding_for_registry_tool(tmp_path)

    tool = RegistryActionTool(registry=registry, finding=finding)
    result = json.loads(tool.execute(action="fake_registry_action", value="from-firmhive"))

    assert result["ok"] is True
    assert result["payload"] == {"value": "from-firmhive"}
    assert fake_tool.calls == [("FIND-001", {"action": "fake_registry_action", "value": "from-firmhive"})]
    assert "fake_registry_action" in tool.format_for_prompt()


def test_tool_agent_actions_formats_unauthorized_result():
    from auto_firm_agent.tools.agent_actions import unauthorized_agent_action_result

    result = unauthorized_agent_action_result("ida_decompile")

    assert result == {
        "tool": "ida_decompile",
        "ok": False,
        "summary": "ida_decompile is not authorized for this worker",
        "payload": {},
        "error": "unauthorized_tool",
    }


def test_tool_registry_rejects_unknown_agent_action(tmp_path):
    registry = ToolRegistry()
    finding = _finding_for_registry_tool(tmp_path)

    result = registry.execute_agent_action(finding, {"action": "unknown_action"})

    assert result == {
        "tool": "unknown_action",
        "ok": False,
        "summary": "unknown_action is not authorized for this worker",
        "payload": {},
        "error": "unauthorized_tool",
    }


def test_tool_registry_rejects_malformed_agent_action(tmp_path):
    registry = ToolRegistry()
    finding = _finding_for_registry_tool(tmp_path)

    result = registry.execute_agent_action(finding, {"value": "missing action"})

    assert result == {
        "tool": "unknown",
        "ok": False,
        "summary": "unknown is not authorized for this worker",
        "payload": {},
        "error": "unauthorized_tool",
    }


def test_registry_action_tool_prompt_exposes_kb_query_as_pre_inspection_action(tmp_path):
    registry = ToolRegistry()
    firm_kb = FirmKnowledgeBase(firmware_root=tmp_path)
    registry.register_kb(firm_kb)
    finding = _finding_for_registry_tool(tmp_path)

    tool = RegistryActionTool(registry=registry, finding=finding)
    prompt = tool.format_for_prompt()

    assert "kb_query" in prompt
    assert "inspection" in prompt
    assert "FirmKB evidence" in prompt
    assert "paths" in prompt
    assert "finding_ids" in prompt


def test_build_registry_action_tools_returns_context_tool_only_when_actions_exist(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    empty_registry = ToolRegistry()
    action_registry = ToolRegistry()
    action_registry.register("fake-action", FakeActionTool())

    assert build_registry_action_tools(empty_registry, firmware) == []

    tools = build_registry_action_tools(action_registry, firmware)

    assert len(tools) == 1
    assert isinstance(tools[0], RegistryActionTool)
    assert tools[0].finding.id == "FIRMHIVE-CONTEXT"
    assert tools[0].finding.affected_files == [firmware]


def test_tool_registry_can_register_declarative_agent_worker_tool_spec(tmp_path):
    from auto_firm_agent.tools.specs import ToolPluginSpec

    registry = ToolRegistry()
    spec = ToolPluginSpec(
        name="fake-action",
        config_key="fake_action",
        factory=lambda config: FakeActionTool(),
        registry_kind="agent_action",
        worker_tool=True,
    )

    registry.register_spec(spec, config=None)
    tools = build_registry_action_tools(registry, tmp_path)

    assert registry.has("fake-action")
    assert "fake_registry_action" in registry.agent_action_names()
    assert len(tools) == 1
    assert tools[0].name == "registry_action"


def test_registry_action_tools_ignore_non_worker_declarative_specs(tmp_path):
    from auto_firm_agent.tools.specs import ToolPluginSpec

    registry = ToolRegistry()
    spec = ToolPluginSpec(
        name="fake-action",
        config_key="fake_action",
        factory=lambda config: FakeActionTool(),
        registry_kind="static",
        worker_tool=False,
    )

    registry.register_spec(spec, config=None)

    assert "fake_registry_action" in registry.agent_action_names()
    assert build_registry_action_tools(registry, tmp_path) == []


def test_registry_action_tool_limits_prompt_to_worker_spec_actions(tmp_path):
    from auto_firm_agent.tools.specs import ToolPluginSpec

    class OtherActionTool(FakeActionTool):
        def __init__(self):
            super().__init__()
            self.agent_tool_cards = [
                AgentToolCard(
                    name="other_registry_action",
                    when_to_use="Not exposed to workers.",
                    input_schema={"action": "other_registry_action"},
                )
            ]
            self.agent_action_handlers = {"other_registry_action": self.handle}

    registry = ToolRegistry()
    registry.register_spec(ToolPluginSpec(
        name="fake-action",
        config_key="fake_action",
        factory=lambda config: FakeActionTool(),
        registry_kind="agent_action",
        worker_tool=True,
    ), config=None)
    registry.register_spec(ToolPluginSpec(
        name="other-action",
        config_key="other_action",
        factory=lambda config: OtherActionTool(),
        registry_kind="agent_action",
        worker_tool=False,
    ), config=None)

    tools = build_registry_action_tools(registry, tmp_path)

    assert registry.agent_action_names() == {"fake_registry_action", "other_registry_action"}
    assert registry.worker_action_names() == {"fake_registry_action"}
    assert "fake_registry_action" in tools[0].format_for_prompt()
    assert "other_registry_action" not in tools[0].format_for_prompt()


def test_registry_action_tools_expose_kb_query_even_with_non_worker_specs(tmp_path):
    from auto_firm_agent.tools.specs import ToolPluginSpec

    registry = ToolRegistry()
    registry.register_kb(FirmKnowledgeBase(firmware_root=tmp_path))
    registry.register_spec(ToolPluginSpec(
        name="fake-action",
        config_key="fake_action",
        factory=lambda config: FakeActionTool(),
        registry_kind="agent_action",
        worker_tool=False,
    ), config=None)

    tools = build_registry_action_tools(registry, tmp_path)

    assert registry.worker_action_names() == {"kb_query"}
    assert len(tools) == 1
    prompt = tools[0].format_for_prompt()
    assert "kb_query" in prompt
    assert "fake_registry_action" not in prompt


def test_run_firmhive_agent_phases_runs_analysis_and_capped_concurrent_verification():
    components = RecordingPhaseComponents()
    progress = RecordingProgress()
    config = AppConfig(firmhive=FirmHiveConfig(mode="all", max_workers=5, verification_max_workers=2))

    run_firmhive_agent_phases(components, config, progress.update)

    assert components.calls == [("run", None), ("verify_concurrently", 2)]
    assert progress.events == [("firmhive_analysis", "running"), ("firmhive_verification", "running"), ("firmhive_verification", "complete")]


def test_run_firmhive_agent_phases_skips_disabled_verification():
    components = RecordingPhaseComponents()
    progress = RecordingProgress()
    config = AppConfig(firmhive=FirmHiveConfig(mode="verify"))
    config.ablation.disable_verification = True

    run_firmhive_agent_phases(components, config, progress.update)

    assert components.calls == []
    assert progress.events == []


def test_run_firmhive_agent_phases_uses_sequential_verification_for_single_worker():
    components = RecordingPhaseComponents()
    progress = RecordingProgress()
    config = AppConfig(firmhive=FirmHiveConfig(mode="verify", max_workers=4, verification_max_workers=1))

    run_firmhive_agent_phases(components, config, progress.update)

    assert components.calls == [("verify", None)]
    assert progress.events == [("firmhive_verification", "running"), ("firmhive_verification", "complete")]


def test_progress_update_ignores_missing_progress_and_forwards_counts():
    progress = RecordingProgress()

    progress_update(None, "firmhive_analysis", "complete", findings=1)
    progress_update(progress, "firmhive_analysis", "complete", findings=1)

    assert progress.events == [("firmhive_analysis", "complete")]
    assert progress.counts == [{"findings": 1}]


def test_report_firmhive_completion_reports_findings_and_llm_complete():
    progress = RecordingProgress()

    report_firmhive_completion(progress, findings=3)

    assert progress.events == [("firmhive_analysis", "complete"), ("llm", "complete")]
    assert progress.counts == [{"findings": 3}, {}]


def test_firmhive_progress_callback_forwards_phase_status_without_counts():
    progress = RecordingProgress()

    callback = firmhive_progress_callback(progress)
    callback("firmhive_analysis", "running")

    assert progress.events == [("firmhive_analysis", "running")]
    assert progress.counts == [{}]


def test_prepare_firmhive_output_dir_creates_firmhive_artifact_dir(tmp_path):
    workspace = _workspace(tmp_path)

    output_dir = prepare_firmhive_output_dir(workspace)

    assert output_dir == workspace.artifacts_dir / "firmhive"
    assert output_dir.is_dir()


def test_attach_runtime_inventory_copies_context_inventory_to_state(tmp_path):
    firmware = tmp_path / "firmware"
    script = firmware / "www" / "handler.lua"
    script.parent.mkdir(parents=True)
    script.write_text("print('hello')\n", encoding="utf-8")
    context = build_firmhive_run_context(firmware, ToolRegistry(), max_file_size_mb=50)
    from auto_firm_agent.agent.state.schema import FirmwareGraphState

    state = FirmwareGraphState(firmware_path=firmware)

    result = attach_runtime_inventory(state, context)

    assert result is state
    assert result.inventory is context.inventory


def test_build_pretool_knowledge_patch_normalizes_pretool_results(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    script = firmware / "www" / "cgi-bin" / "luci"
    script.parent.mkdir(parents=True)
    script.write_text("#!/usr/bin/lua\n", encoding="utf-8")
    asset = Asset(
        path=script,
        relative_path="www/cgi-bin/luci",
        kind="script",
        size=script.stat().st_size,
        sha256="sha256",
        mode="file",
    )
    pretool = FakePreTool()

    patch = build_pretool_knowledge_patch(firmware, [asset], [pretool])

    assert pretool.calls == [(firmware, [script])]
    assert patch.firmware_structure is not None
    assert patch.firmware_structure.runtime_stack == ["uhttpd", "luci"]
    assert patch.firmware_structure.interesting_assets == ["www/cgi-bin/luci"]
    assert patch.external_entries[0].id == "entry-luci"
    assert patch.protocol_facts[0].id == "proto-http"
    assert patch.connectivity_facts[0].id == "connect-uhttpd-luci"
    assert patch.handoff_facts[0].id == "handoff-luci"
    assert patch.dataflow_facts[0].id == "flow-luci"
    assert patch.agent_observations[0] == {
        "kind": "pretool_result",
        "tool": "fake-pretool",
        "summary": "indexed firmware surface",
        "raw_knowledge": [{"path": "www/cgi-bin/luci", "reason": "Lua CGI entry"}],
        "artifact": (firmware / "pretool.json").as_posix(),
    }


def test_knowledge_patch_has_updates_detects_layer_and_observation_updates():
    assert knowledge_patch_has_updates(KnowledgePatch()) is False
    assert knowledge_patch_has_updates(KnowledgePatch(agent_observations=[{"kind": "observation"}])) is True
    assert knowledge_patch_has_updates(KnowledgePatch(
        firmware_structure=FirmwareStructureKnowledge(runtime_stack=["uhttpd"]),
    )) is True
    assert knowledge_patch_has_updates(KnowledgePatch(
        dataflow_facts=[DataflowFact(id="flow", source={"file": "in"}, sink={"file": "out"})],
    )) is True


def test_build_prescan_knowledge_patch_extracts_luabyte_dataflow(tmp_path):
    script = tmp_path / "www" / "handler.lua"
    script.parent.mkdir(parents=True)
    script.write_text("os.execute(os.getenv('QUERY_STRING'))\n", encoding="utf-8")
    asset = Asset(
        path=script,
        relative_path="www/handler.lua",
        kind="script",
        size=script.stat().st_size,
        sha256="sha256",
        mode="file",
    )
    prescan = FakePrescanTool()

    patch = build_prescan_knowledge_patch([asset], [prescan])

    assert prescan.analyzed == [script]
    observation = patch.agent_observations[0]
    assert observation["kind"] == "prescan_result"
    assert observation["tool"] == "fake-prescan"
    assert observation["path"] == script.as_posix()
    assert observation["evidence_count"] == 1
    assert observation["artifact"] is None
    fact = patch.dataflow_facts[0]
    assert fact.id == "prescan-fake-prescan-1"
    assert fact.source["trigger"] == "QUERY_STRING"
    assert fact.sink["trigger"] == "os.execute"
    assert fact.confidence == "high"
    assert fact.evidence == ["QUERY_STRING reaches os.execute"]


def test_prepare_firmhive_run_scans_registers_and_bootstraps_kb(tmp_path):
    firmware = tmp_path / "firmware"
    script = firmware / "www" / "handler.lua"
    script.parent.mkdir(parents=True)
    script.write_text("os.execute(os.getenv('QUERY_STRING'))\n", encoding="utf-8")
    registry = ToolRegistry()
    prescan = FakePrescanTool()
    registry.register("fake-prescan", prescan)

    context = prepare_firmhive_run(firmware, registry, max_file_size_mb=50)

    assert context.inventory.root == firmware
    assert [asset.path for asset in context.inventory.assets] == [script]
    assert registry._kb is context.firm_kb
    assert prescan.analyzed == [script]
    assert context.firm_kb.layer_3_dataflow.dataflow_facts[0].source["trigger"] == "QUERY_STRING"


def test_build_firmhive_run_context_scans_inventory_and_registers_kb(tmp_path):
    firmware = tmp_path / "firmware"
    script = firmware / "www" / "handler.lua"
    script.parent.mkdir(parents=True)
    script.write_text("print('hello')\n", encoding="utf-8")
    config = firmware / "etc" / "uhttpd.conf"
    config.parent.mkdir(parents=True)
    config.write_text("listen_http 0.0.0.0:80\n", encoding="utf-8")
    registry = ToolRegistry()

    context = build_firmhive_run_context(firmware, registry, max_file_size_mb=50)

    assert context.inventory.root == firmware
    assert [asset.path for asset in context.inventory.assets] == [config, script]
    assert context.firm_kb.firmware_root == firmware
    assert registry._kb is context.firm_kb
    assert context.firm_kb.layer_0_inventory.filesystem_layout["asset_count"] == "2"
    assert "etc" in context.firm_kb.layer_0_inventory.filesystem_layout["top_level_dirs"]
    assert "www" in context.firm_kb.layer_0_inventory.filesystem_layout["top_level_dirs"]
    assert "www/handler.lua" in context.firm_kb.layer_0_inventory.interesting_assets
    assert "etc/uhttpd.conf" in context.firm_kb.layer_0_inventory.interesting_assets


def test_build_firmhive_run_context_includes_exploration_index(tmp_path):
    firmware = tmp_path / "firmware"
    target = firmware / "www" / "cgi-bin" / "status"
    target.parent.mkdir(parents=True)
    target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    context = build_firmhive_run_context(firmware, ToolRegistry(), max_file_size_mb=50)

    assert "www" in context.exploration_index
    assert context.exploration_index["www"]["budget_class"] in {"llm_triage", "full_delegate"}


def test_exploration_index_scores_web_script_directory(tmp_path):
    from auto_firm_agent.agent.runtime.exploration import build_exploration_index

    firmware = tmp_path / "fw"
    script = firmware / "www" / "cgi-bin" / "status"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    inventory = Inventory(root=firmware, assets=[
        Asset(
            path=script,
            relative_path="www/cgi-bin/status",
            kind="script",
            size=18,
            sha256="x",
            mode="0o755",
        )
    ])

    index = build_exploration_index(inventory)

    assert index["www"]["budget_class"] in {"llm_triage", "full_delegate"}
    assert index["www"]["risk_score"] >= 55
    assert "script asset" in index["www"]["reasons"]
    assert "www/cgi-bin/status" in index["www"]["interesting_assets"]


def test_exploration_index_counts_each_direct_child_directory(tmp_path):
    from auto_firm_agent.agent.runtime.exploration import build_exploration_index

    firmware = tmp_path / "fw"
    assets = []
    for relative_path in ("www/cgi-bin/status", "www/assets/app.js"):
        path = firmware / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("content\n", encoding="utf-8")
        assets.append(Asset(
            path=path,
            relative_path=relative_path,
            kind="file",
            size=8,
            sha256="x",
            mode="0o644",
        ))

    index = build_exploration_index(Inventory(root=firmware, assets=assets))

    assert index["www"]["direct_dir_count"] == 2


def test_exploration_index_keeps_config_directory_below_full_delegate(tmp_path):
    from auto_firm_agent.agent.runtime.exploration import build_exploration_index

    firmware = tmp_path / "fw"
    config = firmware / "etc" / "config" / "system"
    config.parent.mkdir(parents=True)
    config.write_text("config system\n", encoding="utf-8")
    inventory = Inventory(root=firmware, assets=[
        Asset(
            path=config,
            relative_path="etc/config/system",
            kind="config",
            size=14,
            sha256="x",
            mode="0o644",
        )
    ])

    index = build_exploration_index(inventory)

    assert index["etc"]["budget_class"] in {"cheap_probe", "llm_triage"}
    assert index["etc"]["budget_class"] != "full_delegate"
    assert "config asset" in index["etc"]["reasons"]
    assert index["etc"]["probe_commands"]


def test_exploration_index_marks_plain_directory_inventory_only(tmp_path):
    from auto_firm_agent.agent.runtime.exploration import build_exploration_index

    firmware = tmp_path / "fw"
    readme = firmware / "docs" / "readme.txt"
    readme.parent.mkdir(parents=True)
    readme.write_text("hello\n", encoding="utf-8")
    inventory = Inventory(root=firmware, assets=[
        Asset(
            path=readme,
            relative_path="docs/readme.txt",
            kind="file",
            size=6,
            sha256="x",
            mode="0o644",
        )
    ])

    index = build_exploration_index(inventory)

    assert index["docs"]["budget_class"] == "inventory_only"
    assert index["docs"]["risk_score"] < 20
    assert "plain files only" in index["docs"]["reasons"]


def test_initial_delegation_targets_are_high_value_top_level_directories():
    from auto_firm_agent.agent.runtime.exploration import select_initial_delegation_targets

    index = {
        "www": {"path": "www", "budget_class": "full_delegate", "risk_score": 95},
        "www/cgi-bin": {"path": "www/cgi-bin", "budget_class": "full_delegate", "risk_score": 100},
        "bin": {"path": "bin", "budget_class": "llm_triage", "risk_score": 70},
        "custom": {"path": "custom", "budget_class": "full_delegate", "risk_score": 100},
        "etc": {"path": "etc", "budget_class": "cheap_probe", "risk_score": 40},
        "docs": {"path": "docs", "budget_class": "inventory_only", "risk_score": 5},
    }

    assert select_initial_delegation_targets(index) == ("www", "bin", "custom")


def test_finalize_firmhive_state_merges_runtime_kb_and_writes_artifacts(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "artifacts" / "firmhive"
    output.mkdir(parents=True)
    runtime_kb = FirmKnowledgeBase(firmware_root=firmware)
    runtime_kb.apply_patch(KnowledgePatch(
        dataflow_facts=[DataflowFact(id="runtime-flow", source={"file": "www/handler.lua"}, sink={"file": "bin/sh"})],
    ))

    state = finalize_firmhive_state(firmware, output, runtime_kb, tmp_path / "artifacts")

    assert state.firm_kb.layer_3_dataflow.dataflow_facts[0].id == "runtime-flow"
    assert (tmp_path / "artifacts" / "firm_kb.json").exists()
    assert "artifacts/firm_kb.json" in state.artifacts


def test_firmhive_runtime_injects_registry_action_tool_into_master_agent(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()
    registry.register("fake-action", FakeActionTool())

    def build_master(config, firmware_path, output_dir, tool_registry, firm_kb, extra_worker_tools):
        return CapturingToolInjectionMasterAgent(output_dir, extra_worker_tools)

    monkeypatch.setattr("auto_firm_agent.agent.runtime.master_factory.build_master_agent", build_master)

    FirmHiveRuntime(AppConfig(firmhive=FirmHiveConfig(mode="analyze")), registry=registry).run(firmware, _workspace(tmp_path))

    assert len(CapturingToolInjectionMasterAgent.injected_tools) == 1
    injected = CapturingToolInjectionMasterAgent.injected_tools[0]
    assert injected.name == "registry_action"
    assert "fake_registry_action" in injected.format_for_prompt()


def test_build_runtime_master_agent_injects_registry_action_tools(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "artifacts" / "firmhive"
    registry = ToolRegistry()
    registry.register("fake-action", FakeActionTool())
    firm_kb = FirmKnowledgeBase(firmware_root=firmware)

    def build_master(config, firmware_path, output_dir, tool_registry, firm_kb, extra_worker_tools):
        return CapturingToolInjectionMasterAgent(output_dir, extra_worker_tools)

    monkeypatch.setattr("auto_firm_agent.agent.runtime.master_factory.build_master_agent", build_master)

    agent = build_runtime_master_agent(AppConfig(), firmware, output, registry, firm_kb)

    assert isinstance(agent, CapturingToolInjectionMasterAgent)
    assert len(CapturingToolInjectionMasterAgent.injected_tools) == 1
    assert CapturingToolInjectionMasterAgent.injected_tools[0].name == "registry_action"


def test_run_firmhive_runtime_function_executes_orchestration(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()
    progress = RecordingProgress()

    def build_master(config, firmware_path, output_dir, tool_registry, firm_kb, extra_worker_tools):
        return CapturingToolInjectionMasterAgent(output_dir, extra_worker_tools)

    monkeypatch.setattr("auto_firm_agent.agent.runtime.master_factory.build_master_agent", build_master)

    state = run_firmhive_runtime(
        AppConfig(firmhive=FirmHiveConfig(mode="analyze")),
        firmware,
        _workspace(tmp_path),
        registry,
        progress,
    )

    assert state.inventory is not None
    assert progress.events[-2:] == [("firmhive_analysis", "complete"), ("llm", "complete")]


def test_firmhive_runtime_lifecycle_order_and_single_call_counts(tmp_path, monkeypatch):
    from auto_firm_agent.agent.runtime.context import FirmHiveRunContext
    from auto_firm_agent.agent.state.schema import FirmwareGraphState

    firmware = tmp_path / "firmware"
    firmware.mkdir()
    workspace = _workspace(tmp_path)
    registry = ToolRegistry()
    inventory = Inventory(root=firmware, assets=[])
    firm_kb = FirmKnowledgeBase(firmware_root=firmware)
    context = FirmHiveRunContext(inventory=inventory, firm_kb=firm_kb, exploration_index={})
    state = FirmwareGraphState(firmware_path=firmware)
    calls: list[str] = []

    def prepare_output(current_workspace):
        calls.append("output")
        output_dir = current_workspace.artifacts_dir / "firmhive"
        output_dir.mkdir(parents=True)
        return output_dir

    def build_context(*args, **kwargs):
        calls.append("inventory_and_initial_knowledge")
        return context

    def run_pretools(*args, **kwargs):
        calls.append("pretools")

    def run_prescan_tools(*args, **kwargs):
        calls.append("prescan")

    def build_components(*args, **kwargs):
        calls.append("composition")
        return object()

    def run_phases(*args, **kwargs):
        calls.append("phases")

    def write_reports(*args, **kwargs):
        calls.append("reporting")

    def build_state(*args, **kwargs):
        calls.append("normalization")
        return state

    def merge_state(current_state, *args, **kwargs):
        calls.append("knowledge_merge_and_artifacts")
        return current_state

    def attach_inventory(current_state, current_context):
        calls.append("inventory_attachment")
        current_state.inventory = current_context.inventory
        return current_state

    def report_completion(*args, **kwargs):
        calls.append("completion")

    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.prepare_firmhive_output_dir", prepare_output)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.run_context.build_firmhive_run_context", build_context)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.run_context.run_pretools", run_pretools)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.run_context.run_prescan_tools", run_prescan_tools)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.build_runtime_components", build_components)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.run_firmhive_agent_phases", run_phases)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.write_firmhive_legacy_outputs", write_reports)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.run_context.build_firmhive_state", build_state)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.run_context.merge_and_write_firmhive_state", merge_state)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.attach_runtime_inventory", attach_inventory)
    monkeypatch.setattr("auto_firm_agent.agent.runtime.runtime.report_firmhive_completion", report_completion)

    result = run_firmhive_runtime(AppConfig(), firmware, workspace, registry)

    assert result is state
    assert calls == [
        "output",
        "inventory_and_initial_knowledge",
        "pretools",
        "prescan",
        "composition",
        "phases",
        "reporting",
        "normalization",
        "knowledge_merge_and_artifacts",
        "inventory_attachment",
        "completion",
    ]
    assert {name: calls.count(name) for name in calls} == {name: 1 for name in calls}


def test_firmhive_runtime_passes_app_llm_config_to_master_agent(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()

    def build_master(config, firmware_path, output_dir, tool_registry, firm_kb, extra_worker_tools):
        return CapturingLlmConfigMasterAgent(output_dir, llm_overrides(config))

    monkeypatch.setattr("auto_firm_agent.agent.runtime.master_factory.build_master_agent", build_master)

    config = AppConfig(firmhive=FirmHiveConfig(mode="analyze"))
    config.llm.base_url = "https://llm.example/v1"
    config.llm.api_key = "test-key"
    config.llm.model = "test-model"
    config.llm.temperature = 0.2
    FirmHiveRuntime(config, registry=registry).run(firmware, _workspace(tmp_path))

    assert CapturingLlmConfigMasterAgent.llm_overrides == {
        "base_url": "https://llm.example/v1",
        "api_key": "test-key",
        "model": "test-model",
        "temperature": 0.2,
        "seed": 42,
        "timeout_seconds": 120,
        "reasoning_enabled": None,
        "structured_output_enabled": False,
        "request_cache_enabled": True,
        "circuit_breaker_cooldown_seconds": 900,
        "budget_usd": None,
        "budget_max_output_tokens": 8192,
        "budget_reservation_ttl_seconds": 900,
        "token_usage_path": (tmp_path / "run" / "artifacts" / "firmhive" / "token_usage.jsonl").as_posix(),
    }
    metrics = [
        json.loads(line)
        for line in (tmp_path / "run" / "artifacts" / "firmhive" / "runtime_metrics.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    phase_metric = next(metric for metric in metrics if metric["event"] == "phase_summary")
    assert phase_metric["analysis_seconds"] == 0
    assert phase_metric["verification_seconds"] == 0
    process_metric = next(metric for metric in metrics if metric["event"] == "process_summary")
    assert process_metric["status"] == "success"
    assert process_metric["wall_seconds"] >= 0
    assert process_metric["cpu_seconds"] >= 0
    assert process_metric["peak_rss_bytes"] > 0


def test_legacy_reporter_token_usage_reads_configured_run_source(tmp_path):
    from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter

    token_usage_path = tmp_path / "shared" / "usage.jsonl"
    token_usage_path.parent.mkdir()
    token_usage_path.write_text(
        '{"run_id":"other","total_tokens":101}\n'
        '{"run_id":"target","total_tokens":7}\n',
        encoding="utf-8",
    )
    reporter = FirmHiveLegacyReporter(
        output_dir=tmp_path.as_posix(),
        knowledge_mode="layered",
        llm_overrides={
            "token_usage_path": token_usage_path.as_posix(),
            "token_run_id": "target",
        },
    )

    assert reporter.calculate_token_usage() == 7


def test_legacy_reporter_is_owned_by_runtime_layer():
    from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter

    assert FirmHiveLegacyReporter.__module__ == "auto_firm_agent.agent.runtime.legacy_reporter"


def test_build_master_agent_kwargs_maps_runtime_config(tmp_path):
    firmware = tmp_path / "firmware"
    output = tmp_path / "artifacts" / "firmhive"
    registry = ToolRegistry()
    firm_kb = FirmKnowledgeBase(firmware_root=firmware)
    extra_tools = [object()]
    config = AppConfig(firmhive=FirmHiveConfig(
        mode="analyze",
        user_input="custom task",
        max_levels=3,
        max_iterations=11,
        subagent_max_iterations=6,
        verification_max_findings=3,
        verification_batch_size=2,
        verification_max_levels=1,
        verification_max_iterations=4,
        max_parallel_tasks_per_delegation=2,
        max_shell_output_chars=4096,
        history_tool_keep_chars=1024,
        history_keep_last_n=12,
        max_format_errors=4,
        max_tool_usage_errors=6,
        kb_query_top_k=17,
        kb_query_token_budget=4096,
    ))
    config.llm.base_url = "https://llm.example/v1"
    config.llm.api_key = "test-key"
    config.llm.model = "test-model"
    config.llm.temperature = 0.2
    config.ablation.knowledge_mode = "flat"
    config.ablation.tree_aware_retrieval = True

    kwargs = build_master_agent_kwargs(config, firmware, output, registry, firm_kb, extra_tools)

    assert kwargs["firmware_root_path"] == firmware.as_posix()
    assert kwargs["output_dir"] == output.as_posix()
    assert kwargs["user_input"] == "custom task"
    assert kwargs["max_levels_for_blueprint"] == 3
    assert kwargs["max_iterations_per_agent"] == 11
    assert kwargs["subagent_max_iterations"] == 6
    assert {
        "verification_max_findings",
        "verification_batch_size",
        "verification_max_levels",
        "verification_max_iterations",
    }.isdisjoint(kwargs)
    assert kwargs["max_parallel_tasks_per_delegation"] == 2
    assert kwargs["max_shell_output_chars"] == 4096
    assert kwargs["history_tool_keep_chars"] == 1024
    assert kwargs["history_keep_last_n"] == 12
    assert kwargs["max_format_errors"] == 4
    assert kwargs["max_tool_usage_errors"] == 6
    assert kwargs["kb_query_top_k"] == 17
    assert kwargs["kb_query_token_budget"] == 4096
    assert kwargs["extra_worker_tools"] is extra_tools
    assert kwargs["llm_overrides"] == {
        "base_url": "https://llm.example/v1",
        "api_key": "test-key",
        "model": "test-model",
        "temperature": 0.2,
        "seed": 42,
        "timeout_seconds": 120,
        "reasoning_enabled": None,
        "structured_output_enabled": False,
        "request_cache_enabled": True,
        "circuit_breaker_cooldown_seconds": 900,
        "budget_usd": None,
        "budget_max_output_tokens": 8192,
        "budget_reservation_ttl_seconds": 900,
    }
    assert kwargs["agent_tree_query"] is False
    assert kwargs["knowledge_mode"] == "flat"
    assert kwargs["tree_aware_retrieval"] is True
    assert kwargs["runtime_inventory_summary"] == ""


def test_build_master_agent_kwargs_includes_runtime_inventory_summary(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "artifacts" / "firmhive"
    registry = ToolRegistry()
    firm_kb = FirmKnowledgeBase(firmware_root=firmware)
    firm_kb.layer_0_inventory.filesystem_layout.update({
        "asset_count": "3",
        "top_level_dirs": "bin, www",
        "asset_kinds": "elf:1, web:2",
    })
    firm_kb.layer_0_inventory.interesting_assets.extend([
        "www/cgi-bin/apply.cgi",
        "bin/httpd",
    ])

    kwargs = build_master_agent_kwargs(AppConfig(), firmware, output, registry, firm_kb, [])

    summary = kwargs["runtime_inventory_summary"]
    assert "Runtime prescan inventory is already available" in summary
    assert "asset_count: 3" in summary
    assert "top_level_dirs: bin, www" in summary
    assert "www/cgi-bin/apply.cgi" in summary
    assert "bin/httpd" in summary


def test_build_master_agent_kwargs_includes_runtime_exploration_context(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "artifacts" / "firmhive"
    registry = ToolRegistry()
    firm_kb = FirmKnowledgeBase(firmware_root=firmware)
    exploration_index = {
        "www": {
            "path": "www",
            "budget_class": "llm_triage",
            "risk_score": 65,
            "recursive_file_count": 2,
            "reasons": ["web surface"],
        }
    }

    firm_kb.layer_0_inventory.exploration_index = exploration_index

    kwargs = build_master_agent_kwargs(AppConfig(), firmware, output, registry, firm_kb, [])

    assert kwargs["runtime_exploration_index"] == exploration_index
    assert "Runtime exploration budget is available" in kwargs["runtime_exploration_summary"]
    assert "www: llm_triage score=65" in kwargs["runtime_exploration_summary"]
    assert kwargs["runtime_initial_targets"] == ("www",)


def test_firmware_master_agent_initial_task_includes_runtime_inventory_summary(tmp_path, monkeypatch):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent

    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "firmhive"
    seen = {}

    class FakeBuiltAgent:
        def run(self, user_input=None):
            seen["user_input"] = user_input
            return "analysis complete"

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.build_agent",
        lambda *args, **kwargs: FakeBuiltAgent(),
    )

    agent = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=output.as_posix(),
        user_input="find attack chains",
        runtime_inventory_summary="Runtime prescan inventory is already available.\n- top_level_dirs: bin, www",
        runtime_initial_targets=["www", "bin"],
    )

    assert agent.run() == "analysis complete"
    assert "Runtime prescan inventory is already available" in seen["user_input"]
    assert "top_level_dirs: bin, www" in seen["user_input"]
    assert "Do not repeat a broad top-level directory listing" in seen["user_input"]
    assert "ParallelDeepDirectoryAnalysisDelegator once in foreground" in seen["user_input"]
    assert "for exactly these targets: 'www', 'bin'" in seen["user_input"]
    assert "Do not run another root inventory command before this wave" in seen["user_input"]


def test_firmhive_runtime_passes_knowledge_ablation_config_to_master_agent(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.FirmwareMasterAgent",
        CapturingAblationConfigMasterAgent,
    )

    config = AppConfig(firmhive=FirmHiveConfig(mode="analyze"))
    config.ablation.knowledge_mode = "flat"
    config.ablation.tree_aware_retrieval = True
    FirmHiveRuntime(config, registry=registry).run(firmware, _workspace(tmp_path))

    assert CapturingAblationConfigMasterAgent.init_kwargs["knowledge_mode"] == "flat"
    assert CapturingAblationConfigMasterAgent.init_kwargs["tree_aware_retrieval"] is True
    assert CapturingAblationConfigMasterAgent.init_kwargs["agent_tree_query"] is False


    firmware = tmp_path / "firmware"
    script = firmware / "www" / "handler.lua"
    script.parent.mkdir(parents=True)
    script.write_text("os.execute(os.getenv('QUERY_STRING'))\n", encoding="utf-8")
    registry = ToolRegistry()
    prescan = FakePrescanTool()
    registry.register("fake-prescan", prescan)

    def build_master(config, firmware_path, output_dir, tool_registry, firm_kb, extra_worker_tools):
        return CapturingFirmHiveMasterAgent(output_dir, tool_registry, firm_kb)

    monkeypatch.setattr("auto_firm_agent.agent.runtime.master_factory.build_master_agent", build_master)

    state = FirmHiveRuntime(AppConfig(firmhive=FirmHiveConfig(mode="analyze")), registry=registry).run(firmware, _workspace(tmp_path))

    assert prescan.analyzed == [script]
    assert CapturingFirmHiveMasterAgent.registry_names == ["fake-prescan"]
    assert CapturingFirmHiveMasterAgent.observation_count == 1
    assert CapturingFirmHiveMasterAgent.dataflow_count == 1
    assert state.firm_kb.layer_3_dataflow.dataflow_facts[0].source["trigger"] == "QUERY_STRING"
    assert state.agent_trace["runtime_model"] == "firmhive_source"

def test_firmhive_runtime_passes_guardrail_config_to_master_agent(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.FirmwareMasterAgent",
        CapturingAblationConfigMasterAgent,
    )

    config = AppConfig(firmhive=FirmHiveConfig(
        mode="analyze",
        subagent_max_iterations=6,
        verification_max_findings=3,
        verification_max_levels=1,
        verification_max_iterations=4,
        max_parallel_tasks_per_delegation=2,
        max_shell_output_chars=4096,
        history_tool_keep_chars=1024,
        history_keep_last_n=12,
        max_format_errors=4,
        max_tool_usage_errors=6,
    ))
    FirmHiveRuntime(config, registry=registry).run(firmware, _workspace(tmp_path))

    assert CapturingAblationConfigMasterAgent.init_kwargs["subagent_max_iterations"] == 6
    assert "verification_max_findings" not in CapturingAblationConfigMasterAgent.init_kwargs
    assert "verification_max_levels" not in CapturingAblationConfigMasterAgent.init_kwargs
    assert "verification_max_iterations" not in CapturingAblationConfigMasterAgent.init_kwargs
    assert CapturingAblationConfigMasterAgent.init_kwargs["max_parallel_tasks_per_delegation"] == 2
    assert CapturingAblationConfigMasterAgent.init_kwargs["max_shell_output_chars"] == 4096
    assert CapturingAblationConfigMasterAgent.init_kwargs["history_tool_keep_chars"] == 1024
    assert CapturingAblationConfigMasterAgent.init_kwargs["history_keep_last_n"] == 12
    assert CapturingAblationConfigMasterAgent.init_kwargs["max_format_errors"] == 4
    assert CapturingAblationConfigMasterAgent.init_kwargs["max_tool_usage_errors"] == 6


def test_firmhive_runtime_caps_verification_concurrency(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.FirmwareMasterAgent",
        CapturingAblationConfigMasterAgent,
    )
    calls = []
    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.verification_runner.FirmwareVerificationRunner.verify_concurrently",
        lambda _runner, max_workers=5: calls.append(max_workers),
    )

    config = AppConfig(firmhive=FirmHiveConfig(mode="all", max_workers=5, verification_max_workers=2))
    FirmHiveRuntime(config, registry=registry).run(firmware, _workspace(tmp_path))

    assert calls == [2]


def test_firmhive_runtime_honors_disable_verification(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    registry = ToolRegistry()

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.FirmwareMasterAgent",
        CapturingAblationConfigMasterAgent,
    )
    calls = []
    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.verification_runner.FirmwareVerificationRunner.verify",
        lambda _runner: calls.append("verify"),
    )
    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.verification_runner.FirmwareVerificationRunner.verify_concurrently",
        lambda _runner, max_workers=5: calls.append(("verify_concurrently", max_workers)),
    )

    config = AppConfig(firmhive=FirmHiveConfig(mode="all"))
    config.ablation.disable_verification = True
    FirmHiveRuntime(config, registry=registry).run(firmware, _workspace(tmp_path))

    assert calls == []


def test_build_firmhive_state_maps_kb_and_verification_records(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
        "notes": "external web input controls command argument",
    }
    verification = {
        "verification_task": {"location": finding["location"], "description": finding["description"]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "vulnerability": True,
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "External input reaches the command sink.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].id == "FIRMHIVE-001"
    assert state.findings[0].type == "command_injection"
    assert state.findings[0].severity == "high"
    assert state.findings[0].confidence == "high"
    assert state.findings[0].status == "confirmed"
    assert state.findings[0].affected_files == [handler]
    assert any(effect.finding_id == "FIRMHIVE-001" for effect in state.firm_kb.layer_4_vulnerability.vulnerability_effects)
    assert state.firm_kb.layer_4_vulnerability.confirmed_findings[0].id == "FIRMHIVE-001"
    assert state.agent_trace["runtime_model"] == "firmhive_source"
    assert state.agent_trace["firmhive"]["knowledge_base_records"] == 1
    assert state.agent_trace["firmhive"]["finding_records"] == 1
    assert state.agent_trace["firmhive"]["normalized_findings"] == 1
    assert state.verification_results[0]["status"] == "confirmed"
    assert "artifacts/firmhive/knowledge_base.jsonl" in state.artifacts


def test_build_firmhive_state_uses_no_memory_finish_findings_without_kb_file(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    log_dir = firmhive_output / "FirmwareMasterAgent_logs" / "subagents" / "ExecutorAgent_logs"
    log_dir.mkdir(parents=True)
    _write_finish_message(
        log_dir / "message.jsonl",
        {
            "summary": "local analysis complete",
            "findings": [{
                "name": "command-injection-apply",
                "location": handler.as_posix() + ":1",
                "description": "QUERY_STRING reaches system command execution",
                "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
                "code_snippet": "system($QUERY_STRING)",
                "risk_score": 8.8,
                "confidence": 8.1,
                "notes": "external web input controls command argument",
            }],
        },
    )

    state = build_firmhive_state(firmware, firmhive_output)

    assert not (firmhive_output / "knowledge_base.jsonl").exists()
    assert state.findings[0].id == "FIRMHIVE-001"
    assert state.findings[0].type == "command_injection"
    assert state.findings[0].affected_files == [handler]
    assert state.agent_trace["firmhive"]["knowledge_base_records"] == 0
    assert state.agent_trace["firmhive"]["finding_records"] == 1
    assert state.agent_trace["firmhive"]["normalized_findings"] == 1
    assert "artifacts/firmhive/knowledge_base.jsonl" not in state.artifacts


def test_build_firmhive_state_maps_rootfs_absolute_paths_without_host_stat(tmp_path):
    firmware = tmp_path / "firmware"
    rootfs_handler = firmware / "squashfs-root" / "etc" / "init.d" / "blocksch"
    rootfs_handler.parent.mkdir(parents=True)
    rootfs_handler.write_text("echo $startBlockTime\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "blocksch-command-injection",
        "location": "/etc/init.d/blocksch:26-42",
        "description": "UCI values reach a root cron shell script",
        "link_identifiers": [
            "/etc/init.d/blocksch",
            "/var/spool/cron/crontabs/blocksch",
        ],
        "code_snippet": "echo $startBlockTime",
        "risk_score": 8.0,
        "confidence": 7.0,
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].affected_files[0] == rootfs_handler
    assert all(not path.is_absolute() or firmware in path.parents for path in state.findings[0].affected_files)


def test_build_firmhive_state_prefers_context_path_over_runtime_annotations(tmp_path):
    firmware = tmp_path / "firmware"
    source = firmware / "lua" / "init.lua"
    source.parent.mkdir(parents=True)
    source.write_text("loadstring(user_config)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "file_path": "lua/init.lua",
        "location": "/opt/app/lua/init.lua:38",
        "description": "User configuration is executed as Lua",
        "affected_files": [
            "lua/init.lua (loadUserConfig)",
            "/opt/sav/Config/user.lua",
        ],
        "risk_score": 6.0,
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].affected_files == [source]


def test_build_firmhive_state_maps_runtime_path_through_context_directory(tmp_path):
    firmware = tmp_path / "firmware"
    source = firmware / "lua" / "PTZCtrl.lua"
    source.parent.mkdir(parents=True)
    source.write_text("loadfile(plugin)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "dir_path": "lua",
        "location": "/opt/app/lua/PTZCtrl.lua:20",
        "description": "Plugin files are executed as Lua",
        "risk_score": 6.0,
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].affected_files == [source]


def test_firmware_master_agent_no_memory_verification_uses_finish_findings_without_kb_file(tmp_path):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
    from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter
    from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner

    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    output = tmp_path / "firmhive"
    log_dir = output / "FirmwareMasterAgent_logs" / "subagents" / "ExecutorAgent_logs"
    agent = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=output.as_posix(),
        user_input="Analyze firmware",
        knowledge_mode="none",
        max_iterations_per_agent=1,
        subagent_max_iterations=1,
    )
    _write_finish_message(
        log_dir / "message.jsonl",
        {
            "findings": [{
                "name": "command-injection-apply",
                "location": handler.as_posix() + ":1",
                "description": "QUERY_STRING reaches system command execution",
                "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
                "code_snippet": "system($QUERY_STRING)",
                "risk_score": 8.8,
                "confidence": 8.1,
                "notes": "external web input controls command argument",
            }],
        },
    )

    reporter = FirmHiveLegacyReporter(
        output_dir=output.as_posix(),
        knowledge_mode="none",
        llm_overrides={},
    )
    verification = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=agent.context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: None,
        token_usage=reporter.calculate_token_usage,
    )

    findings = verification.get_findings_to_process()
    report_path, report_error = reporter.generate_report()

    assert not (output / "knowledge_base.jsonl").exists()
    assert len(findings) == 1
    assert findings[0]["description"] == "QUERY_STRING reaches system command execution"
    assert findings[0]["location"] == handler.as_posix() + ":1"
    assert report_path is None
    assert report_error is None


def test_master_agent_characterization_finding_sources(tmp_path, monkeypatch):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
    from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner

    class FakeAgent:
        def run(self, *args, **kwargs):
            return "done"

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.build_agent",
        lambda *args, **kwargs: FakeAgent(),
    )
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    finding = {
        "name": "command-injection",
        "location": "www/apply.cgi:1",
        "description": "external input reaches system",
        "risk_score": 8.0,
    }

    layered_output = tmp_path / "layered"
    layered_output.mkdir()
    (layered_output / "knowledge_base.jsonl").write_text(
        json.dumps(finding) + "\n",
        encoding="utf-8",
    )
    layered = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=layered_output.as_posix(),
        user_input="Analyze",
        knowledge_mode="layered",
    )

    no_memory_output = tmp_path / "no-memory"
    log_path = no_memory_output / "FirmwareMasterAgent_logs" / "subagents" / "ExecutorAgent_logs" / "message.jsonl"
    _write_finish_message(log_path, {"findings": [finding]})
    no_memory = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=no_memory_output.as_posix(),
        user_input="Analyze",
        knowledge_mode="none",
    )

    layered_verification = FirmwareVerificationRunner(
        output_dir=layered_output.as_posix(),
        context=layered.context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: FakeAgent(),
        token_usage=lambda: 0,
    )
    no_memory_verification = FirmwareVerificationRunner(
        output_dir=no_memory_output.as_posix(),
        context=no_memory.context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: FakeAgent(),
        token_usage=lambda: 0,
    )

    expected_ids = ensure_finding_identifiers(finding)
    layered_findings = layered_verification.get_findings_to_process()
    assert len(layered_findings) == 1
    assert {key: layered_findings[0][key] for key in finding} == finding
    assert layered_findings[0]["candidate_id"] == expected_ids["candidate_id"]
    assert layered_findings[0]["chain_id"] == expected_ids["chain_id"]
    assert layered_findings[0]["source_finding_id"] == expected_ids["source_finding_id"]
    assert layered_findings[0]["runtime_finding_id"] == "FIRMHIVE-001"
    no_memory_findings = no_memory_verification.get_findings_to_process()
    assert len(no_memory_findings) == 1
    assert {key: no_memory_findings[0][key] for key in finding} == finding
    assert no_memory_findings[0]["source"] == "no_memory_finish"
    assert no_memory_findings[0]["message_log"] == log_path.as_posix()
    assert no_memory_findings[0]["candidate_id"] == expected_ids["candidate_id"]
    assert no_memory_findings[0]["chain_id"] == expected_ids["chain_id"]
    assert no_memory_findings[0]["runtime_finding_id"] == "FIRMHIVE-001"


def test_master_agent_characterization_sequential_batch_order_and_report_timing(tmp_path, monkeypatch):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
    from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter
    from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.build_agent",
        lambda *args, **kwargs: object(),
    )
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    agent = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=(tmp_path / "output").as_posix(),
        user_input="Analyze",
    )
    reporter = FirmHiveLegacyReporter(
        output_dir=agent.output_dir,
        knowledge_mode="layered",
        llm_overrides={},
    )
    verification = FirmwareVerificationRunner(
        output_dir=agent.output_dir,
        context=agent.context,
        max_findings=0,
        batch_size=2,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: object(),
        token_usage=reporter.calculate_token_usage,
    )
    findings = [{"name": f"finding-{index}", "description": "risk", "risk_score": 8.0} for index in range(5)]
    events: list[object] = []
    monkeypatch.setattr(verification, "get_findings_to_process", lambda finding=None: findings)
    monkeypatch.setattr(
        verification,
        "verify_finding_batch",
        lambda batch_index, batch, config: events.append((batch_index, [item["name"] for item in batch])),
    )
    monkeypatch.setattr(reporter, "write_summary", lambda **_kwargs: events.append("summary"))

    verification.verify()
    write_firmhive_legacy_outputs(FirmHiveRuntimeComponents(agent, verification, reporter))

    assert events == [
        (1, ["finding-0", "finding-1"]),
        (2, ["finding-2", "finding-3"]),
        (3, ["finding-4"]),
        "summary",
    ]


def test_master_agent_characterization_concurrent_writes_complete_before_report(tmp_path, monkeypatch):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
    from auto_firm_agent.agent.runtime.legacy_reporter import FirmHiveLegacyReporter
    from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner

    class FakeAgent:
        def run(self, *args, **kwargs):
            return {"status": "complete"}

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.build_agent",
        lambda *args, **kwargs: FakeAgent(),
    )
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "output"
    output.mkdir()
    agent = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=output.as_posix(),
        user_input="Analyze",
    )
    reporter = FirmHiveLegacyReporter(
        output_dir=output.as_posix(),
        knowledge_mode="layered",
        llm_overrides={},
    )
    verification = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=agent.context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: FakeAgent(),
        token_usage=reporter.calculate_token_usage,
    )
    findings = [{"name": f"finding-{index}", "description": "risk", "risk_score": 8.0} for index in range(2)]
    events: list[str] = []
    monkeypatch.setattr(verification, "get_findings_to_process", lambda finding=None: findings)

    def record_summary():
        records = (output / "verification_results.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(records) == 2
        events.append("summary")

    monkeypatch.setattr(reporter, "write_summary", lambda **_kwargs: record_summary())

    verification.verify_concurrently(max_workers=2)
    write_firmhive_legacy_outputs(FirmHiveRuntimeComponents(agent, verification, reporter))

    records = [
        json.loads(line)
        for line in (output / "verification_results.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert {record["verification_task"]["batch_index"] for record in records} == {1, 2}
    assert events == ["summary"]


def test_master_agent_characterization_verification_token_delta(tmp_path, monkeypatch):
    from auto_firm_agent.agent_core.firmware.master_agent import FirmwareMasterAgent
    from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner

    class FakeAgent:
        def run(self, *args, **kwargs):
            return {"status": "confirmed"}

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.firmware.master_agent.build_agent",
        lambda *args, **kwargs: FakeAgent(),
    )
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "output"
    output.mkdir()
    agent = FirmwareMasterAgent(
        firmware_root_path=firmware.as_posix(),
        output_dir=output.as_posix(),
        user_input="Analyze",
    )
    token_totals = iter([11, 18])
    verification = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=agent.context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: FakeAgent(),
        token_usage=lambda: next(token_totals),
    )

    verification.verify_finding_batch(
        1,
        [{"name": "finding", "description": "risk", "risk_score": 8.0}],
        object(),
    )

    record = json.loads((output / "verification_results.jsonl").read_text(encoding="utf-8"))
    assert record["verification_task"]["batch_index"] == 1
    assert record["verification_token_usage"] == 7


def test_build_firmhive_state_distinguishes_layered_records_from_normalized_findings(tmp_path):
    from auto_firm_agent.agent_core.firmware.tools.kb_normalize import layered_records_from_finding

    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    records = layered_records_from_finding(finding)
    (firmhive_output / "knowledge_base.jsonl").write_text(
        "\n".join(json.dumps(record) for record in records) + "\n",
        encoding="utf-8",
    )

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.agent_trace["firmhive"]["knowledge_base_records"] == len(records)
    assert state.agent_trace["firmhive"]["finding_records"] == 1
    assert state.agent_trace["firmhive"]["normalized_findings"] == len(state.findings) == 1
    assert state.findings[0].status == "triage"


def test_build_firmhive_state_normalizes_flat_observation_records(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    flat_record = {
        "record_type": "flat_observation",
        "finding": finding,
        "file_path": handler.as_posix(),
        "source_finding_id": finding["name"],
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(flat_record) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.agent_trace["firmhive"]["finding_records"] == 1
    assert len(state.findings) == 1
    assert state.findings[0].root_cause == finding["description"]
    assert state.findings[0].affected_files == [handler]


def test_firmhive_runtime_kb_snapshot_loads_records_and_findings(tmp_path):
    from auto_firm_agent.agent.runtime.kb.runtime_snapshot import load_runtime_kb_snapshot
    from auto_firm_agent.agent_core.firmware.tools.kb_normalize import layered_records_from_finding

    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    records = layered_records_from_finding(finding)
    (firmhive_output / "knowledge_base.jsonl").write_text(
        "\n".join(json.dumps(record) for record in records) + "\n",
        encoding="utf-8",
    )

    snapshot = load_runtime_kb_snapshot(firmware, firmhive_output)

    assert snapshot.kb_records == records
    assert snapshot.verification_records == []
    assert snapshot.finding_record_count == 1
    assert len(snapshot.findings) == 1
    assert snapshot.findings[0].root_cause == finding["description"]
    assert snapshot.findings[0].affected_files == [handler]


def test_build_firmhive_state_maps_structured_batch_verification(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "link_identifiers": [handler.as_posix(), "QUERY_STRING", "system"],
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": json.dumps({
            "results": [{
                "index": 0,
                "status": "confirmed",
                "accuracy": "accurate",
                "vulnerability": True,
                "risk_level": "High",
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "QUERY_STRING controls system command execution.",
            }]
        }),
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_maps_each_batch_verification_result_by_index(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    helper = firmware / "lib" / "safe.lua"
    handler.parent.mkdir(parents=True)
    helper.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    helper.write_text("print('safe')\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    findings = [
        {
            "name": "command-injection-apply",
            "location": handler.as_posix() + ":1",
            "description": "QUERY_STRING reaches system command execution",
            "code_snippet": "system($QUERY_STRING)",
            "risk_score": 8.8,
            "confidence": 8.1,
        },
        {
            "name": "false-positive-safe-helper",
            "location": helper.as_posix() + ":1",
            "description": "Claimed command injection is not present in safe helper",
            "code_snippet": "print('safe')",
            "risk_score": 7.0,
            "confidence": 7.0,
        },
    ]
    verification = {
        "verification_task": {"batch_index": 1, "findings": findings},
        "verification_result": {
            "results": [
                {
                    "index": 0,
                    "status": "confirmed",
                    "accuracy": "accurate",
                    "vulnerability": True,
                    "risk_level": "High",
                    "decision_checklist": CONFIRMATION_CHECKLIST,
                    "reason": "QUERY_STRING controls system command execution.",
                },
                {
                    "index": 1,
                    "status": "rejected",
                    "accuracy": "inaccurate",
                    "vulnerability": False,
                    "risk_level": "Low",
                    "reason": "The safe helper contains no command execution sink.",
                },
            ]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(
        "\n".join(json.dumps(finding) for finding in findings) + "\n",
        encoding="utf-8",
    )
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert [finding.status for finding in state.findings] == ["confirmed", "rejected"]
    assert [result["status"] for result in state.verification_results] == ["confirmed", "rejected"]


def test_build_firmhive_state_unwraps_agent_finish_verification_results(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "thought": "verified",
            "action": "finish",
            "action_input": {
                "results": [{
                    "index": 0,
                    "status": "confirmed",
                    "accuracy": "accurate",
                    "vulnerability": True,
                    "risk_level": "High",
                    "decision_checklist": CONFIRMATION_CHECKLIST,
                    "reason": "QUERY_STRING controls system command execution.",
                }]
            },
            "status": "complete",
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"

def test_build_firmhive_state_parses_python_repr_verification_results(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": repr({
            "action": "finish",
            "action_input": {"results": [{
                "index": 0,
                "status": "confirmed",
                "accuracy": "accurate",
                "vulnerability": True,
                "risk_level": "High",
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "verified",
            }]},
            "status": "complete",
        }),
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"

def test_build_firmhive_state_maps_rejected_verification_to_rejected_finding(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("echo safe\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "Claimed command injection is not present",
        "code_snippet": "echo safe",
        "risk_score": 8.0,
        "confidence": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "rejected",
                "accuracy": "inaccurate",
                "vulnerability": False,
                "risk_level": "Low",
                "reason": "The claimed sink is absent.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "rejected"
    assert state.verification_results[0]["status"] == "rejected"
    assert "The claimed sink is absent." in state.findings[0].limitations


def test_build_firmhive_state_keeps_incomplete_attack_chain_as_potential(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system(cmd)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "Dangerous helper can execute commands",
        "code_snippet": "system(cmd)",
        "risk_score": 7.0,
        "confidence": 6.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "triage",
                "accuracy": "partially",
                "vulnerability": True,
                "risk_level": "Medium",
                "reason": "Dangerous sink exists, but no attacker-controlled caller was found. Need evidence of route reachability from HTTP input.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "potential"
    assert state.findings[0].full_chain is False
    assert state.findings[0].chain_status == "incomplete"
    assert state.verification_results[0]["status"] == "potential"
    assert any("Need evidence of route reachability" in limitation for limitation in state.findings[0].limitations)


def test_build_firmhive_state_retains_unstructured_supported_finding_as_potential(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "www/HNAP1/control/SetNetworkTomographySettings.php:10",
        "description": "HNAP parameters reach exec without sanitization",
        "code_snippet": "exec('ping ' + $address)",
        "risk_score": 9.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": (
            "Partial analysis. Supported findings:\n- Command injection in "
            "SetNetworkTomographySettings.php; pre-auth reachability remains unknown."
        ),
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "potential"
    assert state.findings[0].full_chain is False

def test_build_firmhive_state_maps_technical_verification_error_to_triage(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "bin/httpd:sub_401000",
        "description": "Possible unsafe strcpy path needs verification",
        "risk_score": 5.0,
        "confidence": 4.0,
    }
    verification_result = {
        "status": "technical_error",
        "error_type": "format_error_budget_exceeded",
        "business_iterations": 1,
        "format_errors": 5,
        "tool_usage_errors": 0,
    }
    verification = {
        "verification_task": {"location": finding["location"], "description": finding["description"]},
        "verification_result": verification_result,
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "format_error_budget_exceeded"
    assert "format_error_budget_exceeded" in state.verification_results[0]["evidence"][0]


def test_build_firmhive_state_maps_python_repr_technical_verification_error_to_triage(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "bin/httpd:sub_401000",
        "description": "Possible unsafe strcpy path needs verification",
        "risk_score": 5.0,
        "confidence": 4.0,
    }
    verification = {
        "verification_task": {"location": finding["location"], "description": finding["description"]},
        "verification_result": "{'status': 'technical_error', 'error_type': 'tool_usage_error_budget_exceeded', 'business_iterations': 12, 'format_errors': 0, 'tool_usage_errors': 5}",
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "tool_usage_error_budget_exceeded"
    assert any("tool_usage_error_budget_exceeded" in limitation for limitation in state.findings[0].limitations)


def test_build_firmhive_state_maps_json_string_result_without_results_wrapper(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": json.dumps({
            "index": 0,
            "status": "confirmed",
            "accuracy": "accurate",
            "vulnerability": True,
            "risk_level": "High",
            "decision_checklist": CONFIRMATION_CHECKLIST,
            "reason": "The sink is reachable from QUERY_STRING.",
        }),
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_keeps_max_iterations_reason_in_triage(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "bin/httpd:sub_401000",
        "description": "Possible unsafe strcpy path needs verification",
        "risk_score": 5.0,
        "confidence": 4.0,
    }
    verification = {
        "verification_task": {"location": finding["location"], "description": finding["description"]},
        "verification_result": "Max iterations reached but no answer found.",
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "max_iterations"
    assert any("Max iterations reached" in limitation for limitation in state.findings[0].limitations)


def test_build_firmhive_state_prefers_latest_verification_record_for_same_finding(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    old_verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": "Max iterations reached but no answer found.",
    }
    new_verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "accuracy": "accurate",
                "vulnerability": True,
                "risk_level": "High",
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "Rerun confirmed QUERY_STRING reaches system command execution.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(
        json.dumps(old_verification) + "\n" + json.dumps(new_verification) + "\n",
        encoding="utf-8",
    )

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_keeps_latest_decisive_verification_over_later_technical_error(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
        "confidence": 8.1,
    }
    confirmed_verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "accuracy": "accurate",
                "vulnerability": True,
                "risk_level": "High",
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "Confirmed before rerun.",
            }]
        },
    }
    later_technical_error = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": "Max iterations reached but no answer found.",
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(
        json.dumps(confirmed_verification) + "\n" + json.dumps(later_technical_error) + "\n",
        encoding="utf-8",
    )

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_keeps_unverified_records_in_triage(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps({
        "location": "bin/httpd:sub_401000",
        "description": "Possible unsafe strcpy path needs verification",
        "risk_score": 5.0,
        "confidence": 4.0,
    }) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.findings[0].confidence == "low"
    assert state.findings[0].affected_files == [firmware / "bin" / "httpd"]
    assert state.firm_kb.layer_4_vulnerability.confirmed_findings == []


def test_build_firmhive_state_does_not_confirm_unstructured_partial_summary(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "cgi-bin" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": handler.as_posix() + ":1",
        "description": "QUERY_STRING reaches system command execution",
        "code_snippet": "system($QUERY_STRING)",
        "risk_score": 8.8,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": "Partial summary: the chain is confirmed but follow-up remains.",
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "triage"


def test_build_firmhive_state_downgrades_confirmed_findings_with_missing_evidence_path(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "plugin-code-execution",
        "location": "/opt/app/lua/plugin.lua:10",
        "description": "Plugin path executes attacker-controlled Lua",
        "risk_score": 8.8,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "vulnerability": True,
                "reason": "The plugin path executes Lua.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.findings[0].confidence == "low"
    assert any("missing firmware path" in limitation for limitation in state.findings[0].limitations)


def test_build_firmhive_state_downgrades_confirmed_result_without_structured_chain_support(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "bin" / "service"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($input)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "bin/service:1",
        "description": "Service input may reach command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "vulnerability": True,
                "reason": "The sink is present, but the attacker-controlled caller is not found.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "triage"


def test_build_firmhive_state_requires_complete_confirmation_checklist(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "location": "www/apply.cgi:1",
        "description": "QUERY_STRING reaches system command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "status": "confirmed",
                "vulnerability": True,
                "reason": "QUERY_STRING reaches the command sink.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.verification_results[0]["status"] == "triage"


def test_build_firmhive_state_accepts_flat_four_field_verifier_verdict(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": "www/apply.cgi:1",
        "description": "QUERY_STRING reaches system command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "thought": "Evidence is complete.",
            "action": "finish",
            "action_input": {
                "final_response": {
                    "index": 0,
                    "grade": "confirmed",
                    "artifact_correct": "yes",
                    "source_controlled": "yes",
                    "chain_complete": "yes",
                    "security_impact": "yes",
                    "reason": "QUERY_STRING reaches system command execution.",
                }
            },
            "status": "complete",
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_keeps_flat_confirmed_verdict_with_unknown_chain_as_potential(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": "www/apply.cgi:1",
        "description": "QUERY_STRING reaches system command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "grade": "confirmed",
            "artifact_correct": "yes",
            "source_controlled": "yes",
            "chain_complete": "unknown",
            "security_impact": "yes",
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "potential"


def test_build_firmhive_state_matches_batch_result_by_index_without_candidate_id(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "name": "command-injection-apply",
        "location": "www/apply.cgi:1",
        "description": "QUERY_STRING reaches system command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {"batch_index": 1, "findings": [finding]},
        "verification_result": {
            "results": [{
                "index": 0,
                "name": "a-different-result-name",
                "status": "confirmed",
                "vulnerability": True,
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "QUERY_STRING reaches the command sink.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "confirmed"
    assert state.verification_results[0]["status"] == "confirmed"


def test_build_firmhive_state_does_not_match_conflicting_candidate_by_runtime_id(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    handler = firmware / "www" / "apply.cgi"
    handler.parent.mkdir(parents=True)
    handler.write_text("system($QUERY_STRING)\n", encoding="utf-8")
    firmhive_output = tmp_path / "artifacts" / "firmhive"
    firmhive_output.mkdir(parents=True)
    finding = {
        "candidate_id": "candidate-source",
        "name": "command-injection-apply",
        "location": "www/apply.cgi:1",
        "description": "QUERY_STRING reaches system command execution",
        "risk_score": 8.0,
    }
    verification = {
        "verification_task": {
            "batch_index": 1,
            "findings": [{
                "candidate_id": "candidate-other",
                "runtime_finding_id": "FIRMHIVE-001",
                "description": "Unrelated candidate",
            }],
        },
        "verification_result": {
            "results": [{
                "candidate_id": "candidate-other",
                "index": 0,
                "status": "confirmed",
                "vulnerability": True,
                "decision_checklist": CONFIRMATION_CHECKLIST,
                "reason": "Unrelated candidate is confirmed.",
            }]
        },
    }
    (firmhive_output / "knowledge_base.jsonl").write_text(json.dumps(finding) + "\n", encoding="utf-8")
    (firmhive_output / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    state = build_firmhive_state(firmware, firmhive_output)

    assert state.findings[0].status == "triage"
    assert state.findings[0].limitations == ["Finding requires FirmHive verification before confirmation."]
