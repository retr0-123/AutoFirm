import json

from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.core.builder import AgentConfig
from auto_firm_agent.agent_core.firmware.verification_runner import FirmwareVerificationRunner
from auto_firm_agent.agent.runtime.kb.hypothesis_candidates import hypothesis_verification_candidates
from auto_firm_agent.agent_core.firmware.tools.shell_executor import ShellExecutorTool


def test_shell_executor_truncates_large_stdout(tmp_path):
    output = "a" * 40
    target = tmp_path / "large.txt"
    target.write_text(output, encoding="utf-8")
    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        max_shell_output_chars=10,
    )

    result = ShellExecutorTool(context=context).execute_shell("cat large.txt")

    assert "a" * 10 in result
    assert "[Output window: characters 0-10 of 40; next_offset=10]" in result
    assert "a" * 11 not in result


def test_shell_executor_keeps_short_stdout(tmp_path):
    target = tmp_path / "small.txt"
    target.write_text("short", encoding="utf-8")
    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        max_shell_output_chars=10,
    )

    result = ShellExecutorTool(context=context).execute_shell("cat small.txt")

    assert "short" in result
    assert "Output truncated" not in result


def test_verification_runner_selects_all_vulnerability_reports_only(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    records = [
        {"name": "finding-high", "description": "real issue", "risk_score": 8.0, "confidence": 8.0},
        {"record_type": "agent_observation", "record": {"name": "nested", "description": "nested issue", "risk_score": 7.0}},
        {"record_type": "dataflow_fact", "source": {"file": "a"}, "sink": {"file": "b"}},
        {"name": "note", "description": "informational", "risk_score": 0.0},
    ]
    (output / "knowledge_base.jsonl").write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

    runner = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=FlexibleContext(base_path=firmware.as_posix(), output=output.as_posix()),
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: object(),
        token_usage=lambda: 0,
    )

    selected = runner.get_findings_to_process()

    assert [finding["name"] for finding in selected] == ["finding-high", "nested"]


def test_hypothesis_verification_selector_merges_and_freezes_candidates(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    first = {
        "candidate_id": "c1",
        "name": "http-command-one",
        "file_path": "www/apply.cgi",
        "description": "HTTP upload reaches command execution",
        "risk_score": 8.0,
    }
    second = {
        "candidate_id": "c2",
        "name": "http-command-two",
        "file_path": "www/apply.cgi",
        "description": "HTTP request reaches command execution",
        "risk_score": 8.0,
    }
    records = [
        {"record_type": "agent_observation", "record_id": "r1", "candidate_id": "c1", "record": first},
        {"record_type": "agent_observation", "record_id": "r2", "candidate_id": "c2", "record": second},
    ]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert len(selected) == 1
    assert selected[0]["hypothesis_id"].startswith("hyp-")
    assert set(selected[0]["merged_candidate_ids"]) == {"c1", "c2"}
    manifest = [json.loads(line) for line in (output / "verification_input_manifest.jsonl").read_text().splitlines()]
    assert len(manifest) == 1
    assert set(manifest[0]["merged_candidate_ids"]) == {"c1", "c2"}
    assert (output / "verification_gap_queue.jsonl").is_file()


def test_hypothesis_verification_selector_excludes_informational_anchors_but_keeps_graph_evidence(tmp_path):
    from auto_firm_agent.agent.runtime.evidence.graph import build_evidence_graph

    output = tmp_path / "out"
    output.mkdir()
    anchor = {
        "candidate_id": "anchor",
        "name": "http-entry-anchor",
        "file_path": "www/apply.cgi",
        "description": "HTTP entry-point anchor; this is not itself a vulnerability",
        "risk_score": 8.0,
    }
    finding = {
        "candidate_id": "finding",
        "name": "local-command-sink",
        "file_path": "sbin/upgrade",
        "description": "HTTP upload reaches command execution",
        "risk_score": 8.0,
    }
    records = [
        {"record_type": "agent_observation", "record_id": "anchor-record", "candidate_id": "anchor", "record": anchor},
        {"record_type": "agent_observation", "record_id": "finding-record", "candidate_id": "finding", "record": finding},
    ]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert [finding["candidate_id"] for finding in selected] == ["finding"]
    assert any(fragment.kind == "source" for fragment in build_evidence_graph(records).fragments)


def test_verification_runner_uses_hypothesis_selector_when_enabled(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    records = [{
        "record_type": "agent_observation",
        "candidate_id": "c1",
        "record": {
            "candidate_id": "c1",
            "name": "http-command",
            "file_path": "www/apply.cgi",
            "description": "HTTP upload reaches command execution",
            "risk_score": 8.0,
        },
    }]
    (output / "knowledge_base.jsonl").write_text(json.dumps(records[0]) + "\n", encoding="utf-8")
    runner = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=FlexibleContext(
            base_path=firmware.as_posix(),
            output=output.as_posix(),
            hypothesis_verification=True,
        ),
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: object(),
        token_usage=lambda: 0,
        hypothesis_candidate_selector=lambda source_records, output_directory: (
            hypothesis_verification_candidates(source_records, output_directory)
        ),
    )

    selected = runner.get_findings_to_process()

    assert len(selected) == 1
    assert selected[0]["verification_scope"] == "hypothesis"
    assert (output / "verification_input_manifest.jsonl").is_file()


def test_verification_runner_retries_format_failure_with_tool_free_adjudicator(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    context = FlexibleContext(base_path=firmware.as_posix(), output=output.as_posix())
    configs = []

    class FailedAgent:
        def __init__(self):
            self.messages = []

        def run(self, *_args, **_kwargs):
            return "Partial analysis summary without a verdict."

    class RetryAgent:
        def run(self, *_args, **_kwargs):
            return {
                "artifact_correct": "yes",
                "source_controlled": "deferred",
                "chain_complete": "no",
                "security_impact": "unknown",
                "verdict": "rejected",
                "summary": "The caller is absent.",
            }

    def build_agent(config, child_context):
        configs.append(config)
        return FailedAgent() if len(configs) == 1 else RetryAgent()

    runner = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=build_agent,
        token_usage=lambda: 0,
    )

    runner.verify_finding_batch(1, [{
        "candidate_id": "candidate-1",
        "description": "candidate",
        "risk_score": 8,
    }], AgentConfig())

    record = json.loads((output / "verification_results.jsonl").read_text(encoding="utf-8"))
    assert record["verification_result"]["grade"] == "rejected"
    assert record["verification_result"]["source_controlled"] == "unknown"
    assert record["verification_result"]["candidate_id"] == "candidate-1"
    assert record["verification_result"]["reason"] == "The caller is absent."
    assert record["verification_retry"] == {"attempted": True, "successful": True}
    assert configs[1].tool_configs == []
    assert configs[1].max_iterations == 1
    assert configs[1].agent_instance_name == "FirmwareVerifierRetryAgent"


def test_verification_runner_normalizes_flat_retry_verdict_string(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    context = FlexibleContext(base_path=firmware.as_posix(), output=output.as_posix())

    class FailedAgent:
        messages = []

        def run(self, *_args, **_kwargs):
            return "Partial analysis summary without a verdict."

    class RetryAgent:
        def run(self, *_args, **_kwargs):
            return (
                "flat_verdict: no_supported_finding; source_controlled: deferred; "
                "artifact_correct: yes; chain_complete: deferred; security_impact: deferred; "
                "summary: Artifact anchors are present; source, chain, and impact are unknown."
            )

    agents = [FailedAgent(), RetryAgent()]
    runner = FirmwareVerificationRunner(
        output_dir=output.as_posix(),
        context=context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: agents.pop(0),
        token_usage=lambda: 0,
    )

    runner.verify_finding_batch(1, [{
        "candidate_id": "candidate-flat-verdict",
        "description": "candidate",
        "risk_score": 8,
    }], AgentConfig())

    record = json.loads((output / "verification_results.jsonl").read_text(encoding="utf-8"))
    assert record["verification_result"]["grade"] == "deferred"
    assert record["verification_result"]["candidate_id"] == "candidate-flat-verdict"
    assert record["verification_result"]["artifact_correct"] == "yes"
    assert record["verification_result"]["source_controlled"] == "unknown"
    assert record["verification_result"]["chain_complete"] == "unknown"
    assert record["verification_result"]["security_impact"] == "unknown"
    assert record["verification_retry"] == {"attempted": True, "successful": True}


def test_hypothesis_selector_blocks_explicit_uncertain_chains(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    finding = {
        "candidate_id": "uncertain-chain",
        "name": "uncertain-command-chain",
        "file_path": "www/apply.cgi",
        "description": "HTTP upload reaches command execution but requires further analysis to identify the caller",
        "risk_score": 8.0,
    }
    records = [{
        "record_type": "agent_observation",
        "candidate_id": "uncertain-chain",
        "record": finding,
    }]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert selected == []
    manifest = [json.loads(line) for line in (output / "verification_input_manifest.jsonl").read_text().splitlines()]
    assert manifest == []


def test_hypothesis_selector_blocks_parenthetical_auth_uncertainty(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    finding = {
        "candidate_id": "uncertain-auth-boundary",
        "name": "remote-handler-dispatch",
        "file_path": "www/cgi-bin/handler.plua",
        "description": "Remote input reaches a privileged handler; web-server auth policy (not evidenced in this directory).",
        "risk_score": 8.0,
    }
    records = [{
        "record_type": "agent_observation",
        "candidate_id": "uncertain-auth-boundary",
        "record": finding,
    }]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert selected == []


def test_hypothesis_selector_blocks_unproven_security_effect(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    finding = {
        "candidate_id": "unproven-effect",
        "name": "remote-dispatch-entry",
        "file_path": "www/index.php",
        "description": "The dispatcher reaches many handlers, but concrete privilege escalation must be proven per handler; none is claimed from this file alone.",
        "risk_score": 8.0,
    }
    records = [{
        "record_type": "agent_observation",
        "candidate_id": "unproven-effect",
        "record": finding,
    }]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert selected == []


def test_hypothesis_selector_blocks_missing_prerequisites(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    finding = {
        "candidate_id": "missing-prerequisites",
        "name": "conditional-config-restore",
        "file_path": "www/cgi-bin/restore.plua",
        "description": "Missing prerequisites: proof that the resource is reachable pre-authentication; real impact requires a valid parsed archive.",
        "risk_score": 8.0,
    }
    records = [{
        "record_type": "agent_observation",
        "candidate_id": "missing-prerequisites",
        "record": finding,
    }]

    selected = hypothesis_verification_candidates(records, output.as_posix())

    assert selected == []
