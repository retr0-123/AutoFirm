import json
from pathlib import Path

from auto_firm_agent.agent_core.firmware.utils.convert2md import generate_verification_report_md
from auto_firm_agent.agent_core.firmware.verification_runner import _normalize_retry_verdict


def test_retry_verdict_normalizes_probable_impact_and_preserves_potential():
    finding = {"candidate_id": "candidate-1"}
    verdict = {
        "candidate_id": "candidate-1",
        "grade": "potential",
        "artifact_correct": "yes",
        "source_controlled": "partial",
        "chain_complete": "partial",
        "security_impact": "probable",
    }

    normalized = _normalize_retry_verdict(verdict, [finding])

    assert normalized is not None
    assert normalized["grade"] == "potential"
    assert normalized["security_impact"] == "partial"

    deferred = _normalize_retry_verdict({**verdict, "grade": "deferred"}, [finding])

    assert deferred is not None
    assert deferred["grade"] == "potential"


def test_generate_verification_report_reads_batch_findings_and_agent_finish_results(tmp_path):
    finding = {
        "name": "command-injection-apply",
        "location": "www/apply.cgi:1",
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
                "final_response": {
                    "results": [{
                        "index": 0,
                        "status": "confirmed",
                        "accuracy": "accurate",
                        "vulnerability": True,
                        "risk_level": "High",
                        "reason": "QUERY_STRING controls system command execution.",
                    }]
                }
            },
            "status": "complete",
        },
        "verification_duration_seconds": 1.25,
        "verification_token_usage": 1234,
    }
    (tmp_path / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    success, path = generate_verification_report_md(tmp_path)

    assert success is True
    markdown = Path(path).read_text(encoding="utf-8")
    assert "Verification Report (1 findings)" in markdown
    assert "No verified finding" not in markdown
    assert "command-injection-apply" in markdown
    assert "Description Accuracy:** `accurate`" in markdown
    assert "Is Real Vulnerability:** `True`" in markdown
    assert "QUERY_STRING controls system command execution." in markdown


def test_generate_verification_report_keeps_unstructured_max_iteration_results(tmp_path):
    verification = {
        "verification_task": {
            "batch_index": 1,
            "findings": [{
                "name": "needs-triage",
                "location": "bin/httpd:sub_401000",
                "description": "Possible unsafe strcpy path needs verification",
                "risk_score": 5.0,
            }],
        },
        "verification_result": "Max iterations reached but no answer found.",
    }
    (tmp_path / "verification_results.jsonl").write_text(json.dumps(verification) + "\n", encoding="utf-8")

    success, path = generate_verification_report_md(tmp_path)

    assert success is True
    markdown = Path(path).read_text(encoding="utf-8")
    assert "Verification Report (1 findings)" in markdown
    assert "Max iterations reached but no answer found." in markdown
