import json

import pytest

from auto_firm_agent.benchmark.artifacts import (
    completed_run_metrics,
    finalize_run,
    initialize_run,
    load_finding_ledger,
    normalize_findings,
)
from auto_firm_agent.benchmark.models import BenchmarkMetrics, BenchmarkRunSpec, FirmwareSubject


def _metrics(spec: BenchmarkRunSpec, findings: int = 1) -> BenchmarkMetrics:
    return BenchmarkMetrics(
        run_id=spec.run_id,
        firmware_id=spec.firmware.firmware_id,
        runner=spec.runner,
        exit_code=0,
        elapsed_seconds=1.0,
        findings=findings,
        confirmed=findings,
        probable=0,
        triage=0,
        total_tokens=10,
        variant=spec.variant,
        trial=spec.trial,
        seed=spec.seed,
    )


def _spec(tmp_path) -> BenchmarkRunSpec:
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    return BenchmarkRunSpec(
        run_id="fw--full--trial-001--seed-42",
        firmware=FirmwareSubject("fw", firmware, {"sha256": "abc"}),
        runner="auto",
        output_dir=tmp_path / "run",
        variant="full",
        trial=1,
        seed=42,
        experiment_id="paper-v1",
    )


def test_completed_run_requires_hash_validated_marker(tmp_path):
    spec = _spec(tmp_path)
    config = tmp_path / "config.yaml"
    config.write_text("{}\n", encoding="utf-8")
    initialize_run(spec, ["runner", "--seed", "42"], config, tmp_path)
    raw_artifact = spec.output_dir / "raw-result.json"
    raw_artifact.write_text('{"status":"original"}\n', encoding="utf-8")
    findings = [{"id": "FIND-1", "status": "confirmed", "root_cause": "input reaches system"}]

    written = finalize_run(spec, _metrics(spec), findings, "reports/report.json")

    assert completed_run_metrics(spec.output_dir, spec.run_id) == _metrics(spec)
    assert load_finding_ledger(spec.output_dir) == written
    with pytest.raises(FileExistsError):
        initialize_run(spec, ["runner"], config, tmp_path)

    with (spec.output_dir / "findings.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"pollution": True}) + "\n")
    with pytest.raises(ValueError, match="artifact changed"):
        completed_run_metrics(spec.output_dir)

    (spec.output_dir / "findings.jsonl").write_text(
        "".join(json.dumps(record.__dict__, sort_keys=True) + "\n" for record in written),
        encoding="utf-8",
    )
    raw_artifact.write_text('{"status":"mutated"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="artifact tree changed"):
        completed_run_metrics(spec.output_dir)


def test_normalized_candidate_and_vulnerability_ids_are_stable(tmp_path):
    spec = _spec(tmp_path)
    finding = {"id": "FIND-1", "status": "confirmed", "root_cause": "HTTP input reaches system"}

    first = normalize_findings(spec, [finding], "reports/report.json")[0]
    second = normalize_findings(spec, [finding], "reports/report.json")[0]

    assert first.candidate_id == second.candidate_id
    assert first.canonical_vulnerability_id == second.canonical_vulnerability_id
    assert first.agent_confirmed is True


def test_normalized_finding_checks_firmware_relative_artifact_paths(tmp_path):
    spec = _spec(tmp_path)
    target = spec.firmware.firmware_dir / "www" / "apply.cgi"
    target.parent.mkdir()
    target.write_text("#!/bin/sh\n", encoding="utf-8")
    finding = {
        "id": "FIND-1",
        "affected_files": [
            "www/apply.cgi",
            "/sbin/sysupgrade",
            "PRIV_SINK_BINARY=/sbin/sysupgrade",
            "../outside",
        ],
    }

    record = normalize_findings(spec, [finding], "reports/report.json")[0]
    checks = {item["reported_path"]: item for item in record.artifact_path_checks}

    assert checks["www/apply.cgi"] == {
        "reported_path": "www/apply.cgi",
        "normalized_path": "www/apply.cgi",
        "exists": True,
        "kind": "file",
    }
    assert checks["/sbin/sysupgrade"]["normalized_path"] == "sbin/sysupgrade"
    assert checks["/sbin/sysupgrade"]["exists"] is False
    assert checks["PRIV_SINK_BINARY=/sbin/sysupgrade"]["exists"] is False
    assert checks["../outside"]["kind"] == "invalid"
