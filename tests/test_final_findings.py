import json
from pathlib import Path

from auto_firm_agent.agent_core.firmware.utils.final_findings import collect_finish_finding_records
from auto_firm_agent.agent.runtime.verification import verification_status


def test_collect_finish_finding_records_preserves_supported_prose(tmp_path):
    message = {
        "role": "assistant",
        "content": json.dumps({
            "action": "finish",
            "action_input": {
                "final_response": (
                    "Inspected paths: config/accountmgnt, config/xl2tpd, "
                    "config/pptpd, config/dropbear.\n\n"
                    "Supported findings (candidates, chains incomplete):\n"
                    "- Hardcoded RSA private key material in /etc/config/accountmgnt\n"
                    "- Hardcoded admin credentials for xl2tpd and pptpd\n"
                    "- dropbear root password auth enabled\n\n"
                    "No fully supported exploit chain was completed."
                )
            },
            "status": "complete",
        }),
    }
    log_dir = tmp_path / "agent_logs"
    log_dir.mkdir()
    (log_dir / "message.jsonl").write_text(json.dumps(message) + "\n", encoding="utf-8")

    records = collect_finish_finding_records(log_dir)

    assert [record["location"] for record in records] == [
        "etc/config/accountmgnt",
        "config/xl2tpd",
        "config/dropbear",
    ]
    assert all(record["risk_score"] >= 6 for record in records)
    assert all(record["verification_result"]["status"] == "potential" for record in records)


def test_verification_status_keeps_supported_local_findings_as_potential():
    probable_with_incomplete_chain = {
        "grade": "probable",
        "artifact_correct": "yes",
        "source_controlled": "partial",
        "chain_complete": "partial",
        "security_impact": "yes",
    }
    potential_with_unproven_source = {
        "grade": "potential",
        "artifact_correct": "yes",
        "source_controlled": "no",
        "chain_complete": "no",
        "security_impact": "partial",
    }
    deferred_without_effect = {
        "grade": "deferred",
        "artifact_correct": "yes",
        "source_controlled": "partial",
        "chain_complete": "partial",
        "security_impact": "unknown",
    }

    assert verification_status(probable_with_incomplete_chain) == "potential"
    assert verification_status(potential_with_unproven_source) == "potential"
    assert verification_status(deferred_without_effect) == "triage"
