import json

from auto_firm_agent.analysis.models import EntryPoint, Finding, Sink
from auto_firm_agent.reporting.markdown import write_markdown_report
from auto_firm_agent.reporting.writer import write_reports


def test_write_markdown_and_json_reports_use_firmhive_agent_trace(tmp_path):
    source = tmp_path / "apply.cgi"
    source.write_text("system($cmd)\n", encoding="utf-8")
    finding = Finding(
        id="FIND-001",
        type="command_injection",
        severity="high",
        confidence="high",
        status="confirmed",
        affected_files=[source],
        entry_points=[EntryPoint(id="ENTRY-001", kind="web_script", file=source, evidence="cgi", external_input=["QUERY_STRING"])],
        sinks=[Sink(id="SINK-001", kind="command_execution", file=source, line=1, evidence="system($cmd)")],
        route=[source.as_posix()],
        root_cause="external input reaches command execution",
        external_trigger_evidence="QUERY_STRING",
        impact="command execution",
        poc="send request",
        limitations=[],
        raw_evidence_refs=["system($cmd)"],
    )

    agent = {
        "runtime_model": "firmhive_source",
        "agent_tree": [
            {"agent_id": "root", "agent_name": "FirmwareRoot", "parent_agent_id": None},
            {"agent_id": "worker-1", "agent_name": "DataflowWorker", "parent_agent_id": "root"},
        ],
        "verification_results": [
            {"finding_id": "FIND-001", "status": "confirmed", "evidence": ["Confirmed by FirmHive verification"], "source": "firmhive"},
        ],
    }

    paths = write_reports([finding], tmp_path, agent=agent)

    markdown = paths.markdown.read_text(encoding="utf-8")
    assert "Verification and Provenance" in markdown
    assert "confirmed" in markdown
    assert "external input reaches command execution" in markdown
    assert "#### Verdict" in markdown
    assert "#### Attack Chain" in markdown
    assert "#### Evidence Map" in markdown
    assert "#### Binary Analysis" in markdown
    assert "#### PoC / Exploit Sketch" in markdown
    assert "- Agent provenance: 2 agents recorded" in markdown
    assert "- Agent roles: FirmwareRoot, DataflowWorker" in markdown
    assert "- Agents:" not in markdown
    data = json.loads(paths.json.read_text(encoding="utf-8"))


def test_write_reports_preserves_potential_findings(tmp_path):
    source = tmp_path / "apply.cgi"
    source.write_text("system($cmd)\n", encoding="utf-8")
    findings = [
        Finding(
            id="FIND-REJECTED",
            type="command_injection",
            severity="high",
            confidence="high",
            status="rejected",
            affected_files=[source],
            entry_points=[],
            sinks=[Sink(id="SINK-001", kind="command_execution", file=source, line=1, evidence="system($cmd)")],
            route=[source.as_posix()],
            root_cause="alert did not match code",
            external_trigger_evidence="FirmHive analysis",
            impact="none",
            limitations=["The claimed sink is absent."],
            raw_evidence_refs=[],
        ),
        Finding(
            id="FIND-POTENTIAL",
            type="command_injection",
            severity="medium",
            confidence="medium",
            status="potential",
            affected_files=[source],
            entry_points=[],
            sinks=[Sink(id="SINK-002", kind="command_execution", file=source, line=1, evidence="system($cmd)")],
            route=[source.as_posix()],
            root_cause="dangerous sink without caller",
            external_trigger_evidence="FirmHive analysis",
            impact="command execution if reachable",
            limitations=["Need evidence of route reachability from HTTP input."],
            raw_evidence_refs=[],
        ),
    ]

    paths = write_reports(findings, tmp_path)

    data = json.loads(paths.json.read_text(encoding="utf-8"))
    assert data["summary"]["rejected"] == 1
    assert data["summary"]["probable"] == 0
    assert data["summary"]["potential"] == 1
    markdown = paths.markdown.read_text(encoding="utf-8")
    assert "Rejected Findings" in markdown
    assert "Potential Findings" in markdown
    assert "Need evidence of route reachability from HTTP input." in markdown


def test_write_reports_separates_semantic_deferred_and_technical_errors(tmp_path):
    source = tmp_path / "apply.cgi"
    source.write_text("system($cmd)\n", encoding="utf-8")
    base = {
        "type": "command_injection",
        "severity": "medium",
        "confidence": "medium",
        "status": "triage",
        "affected_files": [source],
        "entry_points": [],
        "sinks": [],
        "route": [source.as_posix()],
        "root_cause": "partial chain",
        "external_trigger_evidence": "FirmHive analysis",
        "impact": "command execution if reachable",
        "raw_evidence_refs": [],
    }
    findings = [
        Finding(id="NEEDS-EVIDENCE", limitations=["Caller was not found."], **base),
        Finding(
            id="VERIFIER-FAILED",
            limitations=["format_error_budget_exceeded: business_iterations=0, format_errors=5"],
            **base,
        ),
    ]

    paths = write_reports(findings, tmp_path)

    deferred = [json.loads(line) for line in paths.deferred_candidates.read_text(encoding="utf-8").splitlines()]
    technical = [json.loads(line) for line in paths.technical_errors.read_text(encoding="utf-8").splitlines()]
    report = json.loads(paths.json.read_text(encoding="utf-8"))
    assert [row["id"] for row in deferred] == ["NEEDS-EVIDENCE"]
    assert [row["id"] for row in technical] == ["VERIFIER-FAILED"]
    assert technical[0]["technical_status"] == "technical_error"
    assert report["findings"] == []
    assert report["summary"]["triage"] == 0


def test_write_reports_normalizes_agent_trace_finding_types(tmp_path):
    source = tmp_path / "lighttpd.conf"
    source.write_text('server.tag = "lighttpd/1.4.53"\n', encoding="utf-8")
    finding = Finding(
        id="FIRMHIVE-006",
        type="info_disclosure",
        severity="low",
        confidence="high",
        status="potential",
        affected_files=[source],
        entry_points=[],
        sinks=[Sink(id="FIRMHIVE-006-SINK", kind="info_disclosure", file=source, line=1, evidence="server.tag")],
        route=[source.as_posix()],
        root_cause="Lighttpd version disclosure",
        external_trigger_evidence="HTTP response header",
        impact="version information disclosure",
        limitations=[],
        raw_evidence_refs=["server.tag"],
    )
    agent = {
        "runtime_model": "firmhive_source",
        "findings": [{
            "id": "FIRMHIVE-006",
            "type": "firmhive_finding",
            "sinks": [{"id": "FIRMHIVE-006-SINK", "kind": "firmhive_finding"}],
        }],
    }

    paths = write_reports([finding], tmp_path, agent=agent)

    text = paths.json.read_text(encoding="utf-8")
    assert "firmhive_finding" not in text
    data = json.loads(text)
    assert data["agent"]["findings"][0]["type"] == "info_disclosure"
    assert data["agent"]["findings"][0]["sinks"][0]["kind"] == "info_disclosure"


def test_markdown_report_renders_missing_poc_and_binary_coverage_placeholders(tmp_path):
    source = tmp_path / "restore.plua"
    source.write_text("exec('restore_cfg')\n", encoding="utf-8")
    finding = Finding(
        id="FIND-NO-POC",
        type="command_injection",
        severity="medium",
        confidence="medium",
        status="triage",
        affected_files=[source],
        entry_points=[],
        sinks=[],
        route=[],
        root_cause="upload reaches backend restore binary but parser behavior is not confirmed",
        external_trigger_evidence="multipart upload",
        impact="backend parser may process attacker-controlled file",
        limitations=["Binary parser was not analyzed."],
        raw_evidence_refs=["exec('restore_cfg')"],
    )

    paths = write_reports([finding], tmp_path)

    deferred = [json.loads(line) for line in paths.deferred_candidates.read_text(encoding="utf-8").splitlines()]
    assert deferred[0]["id"] == "FIND-NO-POC"
    assert deferred[0]["deferred_status"] == "needs_evidence"
    data = json.loads(paths.json.read_text(encoding="utf-8"))
    assert data["findings"] == []
    assert data["summary"]["triage"] == 0

    markdown_path = write_markdown_report([finding], tmp_path)
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "#### PoC / Exploit Sketch" in markdown
    assert "- Not recorded in this finding." in markdown
    assert "#### Binary Analysis" in markdown
    assert "- Coverage: Binary handoff indicated; binary evidence not recorded." in markdown
    assert "- Limitation: Binary parser was not analyzed." in markdown
