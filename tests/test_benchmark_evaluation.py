import json

from auto_firm_agent.benchmark.artifacts import finalize_run, initialize_run
from auto_firm_agent.benchmark.evaluation import (
    _contrast_rows,
    build_evaluation_report,
    load_manual_audits,
    write_manual_audit_queue,
    write_evaluation_artifacts,
)
from auto_firm_agent.benchmark.models import (
    BenchmarkMetrics,
    BenchmarkRunSpec,
    ManualAuditDecision,
    FirmwareSubject,
)


FIRMWARE_SHA256 = "a" * 64
CHECKLIST_FIELDS = (
    "artifact_exists",
    "location_matches",
    "attacker_controlled",
    "handoff_supported",
    "guard_accounted_for",
    "sink_reachable",
    "effect_supported",
    "exploitability_supported",
)


def _manifest(tmp_path, *, variants=("full",), repetitions=((1, 42),)):
    firmware = tmp_path / "firmware"
    firmware.mkdir(exist_ok=True)
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "evaluation-test",
        "subjects": [{
            "subject_id": "fw",
            "firmware_dir": firmware.as_posix(),
            "sha256": FIRMWARE_SHA256,
        }],
        "variants": [{
            "name": variant,
            "runner": "firmhive" if variant == "firmhive" else "auto",
            "ablation": {},
        } for variant in variants],
        "repetitions": [
            {"trial": trial, "seed": seed} for trial, seed in repetitions
        ],
    }), encoding="utf-8")
    return path


def _complete_run(
    tmp_path,
    trial,
    findings,
    *,
    variant="full",
    seed=42,
    cost=0.1,
    knowledge_events=(),
):
    firmware = tmp_path / "firmware"
    firmware.mkdir(exist_ok=True)
    output = (
        tmp_path / "experiment" / "runs" / "fw" / variant
        / f"trial-{trial:03d}" / f"seed-{seed}"
    )
    spec = BenchmarkRunSpec(
        run_id=f"fw--{variant}--trial-{trial:03d}--seed-{seed}",
        firmware=FirmwareSubject("fw", firmware, {"sha256": FIRMWARE_SHA256}),
        runner="firmhive" if variant == "firmhive" else "auto",
        output_dir=output,
        variant=variant,
        trial=trial,
        seed=seed,
        experiment_id="evaluation-test",
    )
    config = tmp_path / "config.yaml"
    config.write_text("{}\n", encoding="utf-8")
    initialize_run(spec, ["runner"], config, tmp_path)
    metrics = BenchmarkMetrics(
        run_id=spec.run_id,
        firmware_id="fw",
        runner=spec.runner,
        exit_code=0,
        elapsed_seconds=float(trial),
        findings=len(findings),
        confirmed=len(findings),
        probable=0,
        triage=0,
        total_tokens=10 * trial,
        llm_calls=2,
        tool_invocations=3,
        monetary_cost_usd=cost,
        firmware_sha256=FIRMWARE_SHA256,
        variant=variant,
        trial=trial,
        seed=seed,
    )
    if knowledge_events:
        knowledge_path = output / "artifacts" / "firmhive" / "knowledge_metrics.jsonl"
        knowledge_path.parent.mkdir(parents=True)
        knowledge_path.write_text(
            "".join(json.dumps(event) + "\n" for event in knowledge_events),
            encoding="utf-8",
        )
    return finalize_run(spec, metrics, findings, "reports/report.json")


def _decision(record, decision, vulnerability_id=None, *, artifacts=()):
    return ManualAuditDecision(
        candidate_id=record.candidate_id,
        auditor_id="codex",
        decision=decision,
        reason="raw firmware evidence checked",
        canonical_vulnerability_id=vulnerability_id,
        checklist={
            field: decision == "valid" for field in CHECKLIST_FIELDS
        },
        validated_artifacts=tuple(artifacts),
    )


def test_evaluation_includes_all_planned_runs_and_audited_unique_yield(tmp_path):
    manifest = _manifest(tmp_path, repetitions=((1, 42), (2, 43)))
    records = _complete_run(tmp_path, 1, [
        {"id": "F1", "status": "confirmed", "full_chain": True, "root_cause": "input reaches system"},
        {"id": "F2", "status": "confirmed", "root_cause": "guard blocks input"},
        {"id": "F3", "status": "potential", "root_cause": "local command sink"},
    ])
    audits = [
        _decision(records[0], "valid", "V-1", artifacts=("www/apply.cgi", "bin/system")),
        _decision(records[1], "invalid"),
        _decision(records[2], "valid", "V-2"),
    ]

    report = build_evaluation_report(tmp_path / "experiment", manifest, audits=audits)

    assert [row["state"] for row in report["per_run"]] == ["complete", "pending"]
    complete = report["per_run"][0]
    assert complete["candidates"] == 3
    assert complete["audit_valid"] == 2
    assert complete["audit_invalid"] == 1
    assert complete["conditional_audit_precision"] == 2 / 3
    assert complete["unique_vulnerabilities"] == 2
    assert complete["full_chain_vulnerabilities"] == 1
    assert complete["agent_possible"] == 1
    firmware = report["per_firmware"][0]
    assert firmware["completion_rate"] == 0.5
    assert firmware["unique_vulnerabilities"] == 2
    assert firmware["full_chain_vulnerabilities"] == 1
    assert firmware["agent_possible"] == 1
    assert report["rq1_overall"][0]["complete_runs"] == 1
    assert report["rq1_overall"][0]["unique_vulnerabilities"] == 2
    assert report["rq1_overall"][0]["full_chain_vulnerabilities"] == 1
    assert report["audit"]["method"] == "single_auditor_manual_artifact_audit"
    assert report["audit"]["excluded_context_fields"] == [
        "variant",
        "runner",
        "trial",
        "seed",
        "agent_status",
        "verification_kind",
    ]
    assert "rq1_stability" not in report
    assert report["rq2_stability"][0]["variant"] == "full"
    assert "gt_recall" not in complete

    output = tmp_path / "tables"
    write_evaluation_artifacts(output, report, manifest_path=manifest)
    assert (output / "paper_rq2_stability.csv").is_file()
    assert not (output / "paper_rq1_stability.csv").exists()


def test_manual_audit_queue_omits_run_context_and_automated_status(tmp_path):
    records = _complete_run(tmp_path, 1, [{
        "id": "F1",
        "status": "potential",
        "full_chain": False,
        "verification_kind": "internal_agent_confirmation",
        "root_cause": "input reaches system",
    }])
    output = tmp_path / "audit-queue.jsonl"

    write_manual_audit_queue(tmp_path / "experiment", output)

    row = json.loads(output.read_text(encoding="utf-8"))
    assert row["candidate_ids"] == [records[0].candidate_id]
    assert row["firmware_id"] == "fw"
    assert row["finding"]["root_cause"] == "input reaches system"
    assert "variant" not in row
    assert "status" not in row["finding"]
    assert "full_chain" not in row["finding"]
    assert "verification_kind" not in row["finding"]
    assert row["artifact_path_checks"] == []


def test_manual_audit_queue_clusters_duplicates_and_loader_expands_decision(tmp_path):
    first = _complete_run(tmp_path, 1, [{
        "id": "F1",
        "status": "confirmed",
        "root_cause": "input reaches system",
        "affected_files": ["www/apply.cgi", "bin/system"],
    }])
    second = _complete_run(tmp_path, 2, [{
        "id": "F1",
        "status": "confirmed",
        "root_cause": "input reaches system",
        "affected_files": ["www/apply.cgi", "bin/system"],
    }], seed=43)
    queue = tmp_path / "audit-queue.jsonl"
    write_manual_audit_queue(tmp_path / "experiment", queue)
    queue_row = json.loads(queue.read_text(encoding="utf-8"))
    expected_ids = sorted([first[0].candidate_id, second[0].candidate_id])
    assert queue_row["candidate_ids"] == expected_ids
    assert [item["reported_path"] for item in queue_row["artifact_path_checks"]] == [
        "www/apply.cgi",
        "bin/system",
    ]
    assert all(item["exists"] is False for item in queue_row["artifact_path_checks"])

    audit = tmp_path / "audit.jsonl"
    audit.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "candidate_ids": expected_ids,
        "auditor_id": "codex",
        "decision": "valid",
        "reason": "same evidence cluster checked once",
        "canonical_vulnerability_id": "V-1",
        "validated_artifacts": ["www/apply.cgi", "bin/system"],
        "checklist": {field: True for field in CHECKLIST_FIELDS},
    }) + "\n", encoding="utf-8")

    decisions = load_manual_audits(audit)

    assert [decision.candidate_id for decision in decisions] == expected_ids
    assert all(
        decision.validated_artifacts == ("bin/system", "www/apply.cgi")
        for decision in decisions
    )


def test_case_candidate_requires_complete_store_query_lineage(tmp_path):
    manifest = _manifest(
        tmp_path,
        variants=("pkh_memory", "layered_kb_only", "full"),
    )
    _complete_run(tmp_path, 1, [], variant="pkh_memory")
    _complete_run(tmp_path, 1, [], variant="layered_kb_only")
    raw_candidate_id = "candidate-final"
    raw_chain_id = "chain-final"
    references = [
        {
            "record_id": "record-entry",
            "candidate_id": raw_candidate_id,
            "chain_id": raw_chain_id,
            "producer_agent_id": "web-agent",
            "producer_task_id": "task-web",
        },
        {
            "record_id": "record-sink",
            "candidate_id": raw_candidate_id,
            "chain_id": raw_chain_id,
            "producer_agent_id": "binary-agent",
            "producer_task_id": "task-bin",
        },
    ]
    records = _complete_run(
        tmp_path,
        1,
        [{
            "candidate_id": raw_candidate_id,
            "chain_id": raw_chain_id,
            "status": "confirmed",
            "root_cause": "input reaches system",
        }],
        knowledge_events=[
            {"operation": "store", "stored_records": references},
            {
                "operation": "query",
                "consumer_agent_id": "verifier",
                "query_key": "chain_id",
                "query_value": raw_chain_id,
                "returned_records": references,
            },
        ],
    )
    audits = [_decision(
        records[0],
        "valid",
        "V-CASE",
        artifacts=("www/apply.cgi", "lib/net.lua", "bin/system"),
    )]

    report = build_evaluation_report(tmp_path / "experiment", manifest, audits=audits)

    full = next(row for row in report["per_run"] if row["variant"] == "full")
    assert full["complete_chains"] == 1
    assert full["cross_agent_chains"] == 1
    assert full["cross_artifact_chains"] == 1
    case = report["rq3_case_candidates"][0]
    assert case["measurable_eligible"] is True
    assert case["lineage_complete"] is True
    assert case["producer_agent_ids"] == ["binary-agent", "web-agent"]
    assert case["weak_settings"]["pkh_memory"]["reported"] is False


def test_component_contrast_uses_firmware_level_deltas():
    rows = [
        {
            "firmware_id": "fw-1",
            "variant": "flat_memory",
            "planned_runs": 2,
            "complete_runs": 2,
            "unique_vulnerabilities": 1,
        },
        {
            "firmware_id": "fw-1",
            "variant": "pkh_memory",
            "planned_runs": 2,
            "complete_runs": 2,
            "unique_vulnerabilities": 3,
        },
        {
            "firmware_id": "fw-2",
            "variant": "flat_memory",
            "planned_runs": 2,
            "complete_runs": 2,
            "unique_vulnerabilities": 2,
        },
        {
            "firmware_id": "fw-2",
            "variant": "pkh_memory",
            "planned_runs": 2,
            "complete_runs": 2,
            "unique_vulnerabilities": 5,
        },
    ]

    contrasts = _contrast_rows(
        rows,
        (("flat_memory", "pkh_memory"),),
        {"unique_vulnerabilities": "unique_vulnerabilities"},
    )

    assert contrasts == [{
        "left_variant": "flat_memory",
        "right_variant": "pkh_memory",
        "metric": "unique_vulnerabilities",
        "paired_firmware": 2,
        "median_delta": 2.5,
        "q1_delta": 2.25,
        "q3_delta": 2.75,
        "bootstrap_ci95_low": 2.0,
        "bootstrap_ci95_high": 3.0,
        "wins": 2,
        "ties": 0,
        "losses": 0,
    }]
