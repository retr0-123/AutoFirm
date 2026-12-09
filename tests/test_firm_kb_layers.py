from pathlib import Path
import os
import subprocess
import sys

from auto_firm_agent.agent.knowledge.schema import (
    ConfirmedFindingKnowledge,
    ConnectivityFact,
    DataflowFact,
    ExternalEntryKnowledge,
    FirmKnowledgeBase,
    FirmwareStructureKnowledge,
    HandoffFact,
    KnowledgePatch,
    ProtocolFact,
    VulnerabilityEffect,
    VulnerabilityPointKnowledge,
)
from auto_firm_agent.agent.knowledge.patch import apply_knowledge_patch
from auto_firm_agent.agent.knowledge.query import query_firm_kb
from auto_firm_agent.agent.knowledge.repository import FirmKbRepository
from auto_firm_agent.agent.knowledge.schema import (
    FirmKnowledgeBase as SchemaFirmKnowledgeBase,
    KnowledgePatch as SchemaKnowledgePatch,
)


def test_firm_kb_import_paths_are_available_after_package_restructure():
    from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase as PackagedFirmKnowledgeBase
    from auto_firm_agent.agent.knowledge.patch import apply_knowledge_patch as packaged_apply_knowledge_patch
    from auto_firm_agent.agent.knowledge.query import query_firm_kb as packaged_query_firm_kb
    from auto_firm_agent.agent.knowledge.repository import FirmKbRepository as PackagedFirmKbRepository

    assert FirmKnowledgeBase is PackagedFirmKnowledgeBase
    assert apply_knowledge_patch is packaged_apply_knowledge_patch
    assert query_firm_kb is packaged_query_firm_kb
    assert FirmKbRepository is PackagedFirmKbRepository


def test_layered_kb_merges_protocol_connectivity_dataflow_and_effects(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        protocol_facts=[ProtocolFact(id="proto-http", protocol="http", endpoint="/apply.cgi", evidence=["cgi route"])],
        connectivity_facts=[ConnectivityFact(id="conn-route-handler", source="/apply.cgi", target="www/cgi-bin/apply.cgi", relation="routes_to", evidence=["route table"])],
        dataflow_facts=[DataflowFact(id="flow-cmd", source={"file": "www/cgi-bin/apply.cgi", "line": 2}, sink={"file": "www/cgi-bin/apply.cgi", "line": 3}, via=[], confidence="high", evidence=["cmd reaches system"])],
        vulnerability_effects=[VulnerabilityEffect(id="effect-rce", finding_id="FIND-001", effect="remote_command_execution", evidence=["system($cmd)"])],
    ))

    assert kb.layer_1_surface.protocol_facts[0].endpoint == "/apply.cgi"
    assert kb.layer_2_connectivity.connectivity_facts[0].relation == "routes_to"
    assert kb.layer_3_dataflow.dataflow_facts[0].confidence == "high"
    assert kb.layer_4_vulnerability.vulnerability_effects[0].effect == "remote_command_execution"


def test_firm_kb_reexports_schema_models_for_backward_compatibility():
    assert FirmKnowledgeBase is SchemaFirmKnowledgeBase
    assert KnowledgePatch is SchemaKnowledgePatch


def test_firm_kb_schema_model_has_methods_without_compat_import(tmp_path):
    code = (
        "from pathlib import Path\n"
        "from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase, KnowledgePatch, ExternalEntryKnowledge\n"
        f"kb = FirmKnowledgeBase(firmware_root=Path({str(tmp_path)!r}))\n"
        "kb.apply_patch(KnowledgePatch(external_entries=[ExternalEntryKnowledge(id='entry', kind='web', asset='www/apply.cgi')]))\n"
        "assert kb.query_relevant(paths=[Path('www/apply.cgi')])['external_entries'][0]['id'] == 'entry'\n"
    )

    env = {**os.environ, "PYTHONPATH": str(Path.cwd() / "src")}
    result = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True, env=env)

    assert result.returncode == 0, result.stderr


def test_apply_knowledge_patch_module_function_merges_entries(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)

    apply_knowledge_patch(kb, KnowledgePatch(
        external_entries=[ExternalEntryKnowledge(
            id="ENTRY-001",
            kind="web_script",
            asset="www/cgi-bin/apply.cgi",
            evidence=["cgi route"],
        )],
    ))
    apply_knowledge_patch(kb, KnowledgePatch(
        external_entries=[ExternalEntryKnowledge(
            id="ENTRY-001",
            kind="web_script",
            asset="www/cgi-bin/apply.cgi",
            reachable_from=["http"],
            evidence=["QUERY_STRING"],
        )],
    ))

    entry = kb.external_entries[0]
    assert entry.evidence == ["cgi route", "QUERY_STRING"]
    assert entry.reachable_from == ["http"]


def test_kb_query_returns_relevant_slice_by_path(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        dataflow_facts=[DataflowFact(id="flow-cmd", source={"file": "www/cgi-bin/apply.cgi", "line": 2}, sink={"file": "www/cgi-bin/apply.cgi", "line": 3}, via=[], confidence="high", evidence=["cmd reaches system"])],
    ))

    result = kb.query_relevant(paths=[Path("www/cgi-bin/apply.cgi")])

    assert result["dataflow_facts"][0]["id"] == "flow-cmd"


def test_query_firm_kb_module_function_matches_public_kb_query(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        protocol_facts=[ProtocolFact(id="proto-apply", protocol="http", endpoint="www/cgi-bin/apply.cgi")],
        dataflow_facts=[DataflowFact(id="flow-cmd", source={"file": "www/cgi-bin/apply.cgi"}, sink={"file": "bin/sh"}, via=[])],
    ))

    direct = query_firm_kb(kb, paths=[Path("www/cgi-bin/apply.cgi")])
    via_model = kb.query_relevant(paths=[Path("www/cgi-bin/apply.cgi")])

    assert direct == via_model
    assert direct["protocol_facts"][0]["id"] == "proto-apply"
    assert direct["dataflow_facts"][0]["id"] == "flow-cmd"


def test_kb_query_returns_structured_handoffs_by_path(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    source = tmp_path / "www" / "cgi-bin" / "apply.cgi"
    target = tmp_path / "usr" / "sbin" / "httpd"
    kb.apply_patch(KnowledgePatch(
        handoff_facts=[HandoffFact(
            id="handoff-001",
            source=source.as_posix(),
            target=target.as_posix(),
            channel="argv",
            target_kind="elf",
            evidence=["apply.cgi invokes /usr/sbin/httpd"],
        )],
    ))

    by_source = kb.query_relevant(paths=[source])
    by_target = kb.query_relevant(paths=[target])

    assert by_source["handoff_facts"][0]["id"] == "handoff-001"
    assert by_target["handoff_facts"][0]["target_kind"] == "elf"


def test_kb_query_filters_surface_and_connectivity_facts_by_path(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        protocol_facts=[
            ProtocolFact(id="proto-apply", protocol="http", endpoint="www/cgi-bin/apply.cgi", evidence=["apply route"]),
            ProtocolFact(id="proto-status", protocol="http", endpoint="www/cgi-bin/status.cgi", evidence=["status route"]),
        ],
        connectivity_facts=[
            ConnectivityFact(id="conn-apply", source="/apply", target="www/cgi-bin/apply.cgi", relation="routes_to"),
            ConnectivityFact(id="conn-status", source="/status", target="www/cgi-bin/status.cgi", relation="routes_to"),
        ],
    ))

    result = kb.query_relevant(paths=[Path("www/cgi-bin/apply.cgi")])

    assert [fact["id"] for fact in result["protocol_facts"]] == ["proto-apply"]
    assert [fact["id"] for fact in result["connectivity_facts"]] == ["conn-apply"]


def test_kb_query_filters_vulnerability_context_by_finding_id(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        vulnerability_points=[
            VulnerabilityPointKnowledge(id="vuln-apply", kind="command_injection", source_refs=["entry-apply"], sink_refs=["sink-apply"], path_hypothesis="apply reaches system"),
            VulnerabilityPointKnowledge(id="vuln-status", kind="info_leak", source_refs=["entry-status"], sink_refs=["sink-status"], path_hypothesis="status leaks data"),
        ],
        confirmed_findings=[
            ConfirmedFindingKnowledge(id="FIND-APPLY", title="apply command injection", vulnerability_refs=["vuln-apply"]),
            ConfirmedFindingKnowledge(id="FIND-STATUS", title="status info leak", vulnerability_refs=["vuln-status"]),
        ],
        vulnerability_effects=[
            VulnerabilityEffect(id="effect-apply", finding_id="FIND-APPLY", effect="remote command execution"),
            VulnerabilityEffect(id="effect-status", finding_id="FIND-STATUS", effect="information disclosure"),
        ],
    ))

    result = kb.query_relevant(finding_ids=["FIND-APPLY", "vuln-apply"])

    assert [point["id"] for point in result["vulnerability_points"]] == ["vuln-apply"]
    assert [finding["id"] for finding in result["confirmed_findings"]] == ["FIND-APPLY"]
    assert [effect["id"] for effect in result["vulnerability_effects"]] == ["effect-apply"]


def test_kb_legacy_entry_aliases_are_not_serialized_as_top_level_fields(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        external_entries=[ExternalEntryKnowledge(id="ENTRY-001", kind="web_script", asset="www/cgi-bin/apply.cgi")],
    ))

    assert "external_entries" not in FirmKnowledgeBase.model_fields
    assert kb.external_entries == kb.layer_1_surface.external_entries
    assert "external_entries" not in kb.model_dump(mode="json")


def test_firm_kb_repository_writes_layered_schema(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        protocol_facts=[ProtocolFact(id="proto-http", protocol="http", endpoint="/apply.cgi", evidence=["route"])],
    ))
    repo = FirmKbRepository(tmp_path / "artifacts")

    path = repo.write(kb)
    loaded = path.read_text(encoding="utf-8")

    assert path.name == "firm_kb.json"
    assert '"layer_1_surface"' in loaded
    assert '"proto-http"' in loaded


def test_kb_query_agent_returns_layered_raw_and_entry_context_by_path(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        firmware_structure=FirmwareStructureKnowledge(
            runtime_stack=["uhttpd", "luci"],
            interesting_assets=["www/cgi-bin/luci", "etc/init.d/uhttpd"],
        ),
        external_entries=[ExternalEntryKnowledge(
            id="entry-luci",
            kind="luci_cgi",
            asset="www/cgi-bin/luci",
            handler="luci.sgi.cgi.run",
            evidence=["#!/usr/bin/lua"],
        )],
        handoff_facts=[HandoffFact(
            id="handoff-luci-dispatcher",
            source="www/cgi-bin/luci",
            target="luci.dispatcher",
            channel="lua_require",
            evidence=["require luci.sgi.cgi"],
        )],
        agent_observations=[{
            "kind": "pretool_result",
            "raw_knowledge": [{"path": "www/cgi-bin/luci", "reason": "Lua CGI entry"}],
        }],
    ))

    result = kb.query_relevant(paths=[Path("www/cgi-bin/luci")])

    assert result["firmware_structure"]["runtime_stack"] == ["uhttpd", "luci"]
    assert result["external_entries"][0]["id"] == "entry-luci"
    assert result["handoff_facts"][0]["id"] == "handoff-luci-dispatcher"
    assert result["agent_observations"][0]["kind"] == "pretool_result"


def test_kb_patch_merges_entries_without_dropping_existing_evidence(tmp_path):
    kb = FirmKnowledgeBase(firmware_root=tmp_path)
    kb.apply_patch(KnowledgePatch(
        external_entries=[ExternalEntryKnowledge(
            id="ENTRY-001",
            kind="web_script",
            asset="www/cgi-bin/apply.cgi",
            handler="apply.cgi",
            reachable_from=["http"],
            evidence=["cgi route"],
        )],
    ))

    kb.apply_patch(KnowledgePatch(
        external_entries=[ExternalEntryKnowledge(
            id="ENTRY-001",
            kind="web_script",
            asset="www/cgi-bin/apply.cgi",
            evidence=["QUERY_STRING"],
        )],
    ))

    entry = kb.external_entries[0]
    assert entry.handler == "apply.cgi"
    assert entry.reachable_from == ["http"]
    assert entry.evidence == ["cgi route", "QUERY_STRING"]
