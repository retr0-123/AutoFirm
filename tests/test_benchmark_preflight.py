import json

from auto_firm_agent.benchmark.preflight import (
    build_preflight_report,
    tree_sha256,
    write_preflight_reports,
)


def _write_inputs(tmp_path, *, complete_metadata: bool):
    firmware = tmp_path / "dataset" / "fw"
    firmware.mkdir(parents=True)
    (firmware / "app.bin").write_bytes(b"firmware")
    metadata = {
        "device_model": "M1",
        "firmware_version": "1.0",
        "release_date": "2026-01-01",
        "sha256": tree_sha256(firmware),
        "tree_sha256": tree_sha256(firmware),
        "architecture": "mipsel",
        "firmware_family": "linux-router",
    } if complete_metadata else {}
    (tmp_path / "prices.json").write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "currency": "USD",
        "basis": "per_million_tokens",
        "models": {
            "test-model": {
                "input_per_million_usd": 1,
                "output_per_million_usd": 2,
            },
        },
    }), encoding="utf-8")
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "experiment_id": "preflight-test",
        "price_table": "prices.json",
        "subjects": [{
            "subject_id": "fw",
            "firmware_dir": firmware.as_posix(),
            **metadata,
        }],
        "variants": [{"name": "full", "runner": "auto", "ablation": {}}],
        "repetitions": [{"trial": 1, "seed": 42}],
    }), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "llm:\n  base_url: https://llm.example/v1\n  api_key: test-secret\n  model: test-model\n"
        "ida:\n  enabled: false\n",
        encoding="utf-8",
    )
    return manifest, config


def test_formal_preflight_validates_inputs_and_never_serializes_api_key(tmp_path, monkeypatch):
    manifest, config = _write_inputs(tmp_path, complete_metadata=True)
    output_root = tmp_path / "new-output"
    canary = output_root / "canary"
    canary.mkdir(parents=True)
    (canary / "canary.json").write_text(json.dumps({
        "schema_version": "afa.canary.v1",
        "ready": True,
        "exit_code": 0,
        "run_id": "fw--full--trial-001--seed-42",
        "cost_usd": 0.25,
    }), encoding="utf-8")
    config.write_text(
        config.read_text(encoding="utf-8")
        .replace(
            "ida:",
            "  request_cache_enabled: true\n"
            + f"  request_cache_dir: {(tmp_path / 'shared-cache').as_posix()}\n"
            + "  budget_usd: 5.0\n"
            + f"  budget_price_table: {(tmp_path / 'prices.json').as_posix()}\n"
            + "ida:",
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "auto_firm_agent.benchmark.preflight.shutil.which",
        lambda command: f"/usr/bin/{command}",
    )
    monkeypatch.setattr(
        "auto_firm_agent.benchmark.preflight._balance_check",
        lambda *_args: {"is_available": True, "balance_infos": []},
    )

    report, environment = build_preflight_report(
        manifest,
        config,
        output_root=output_root,
        repo_root=tmp_path,
        formal=True,
        verify_hashes=True,
        check_balance=True,
    )

    assert report["ready"] is True
    assert report["checks"]["hash_mismatches"] == []
    assert report["checks"]["credential_source"] == "config:llm.api_key"
    assert environment["llm"]["credential_configured"] is True
    assert "test-secret" not in json.dumps({"report": report, "environment": environment})

    report_dir = tmp_path / "reports"
    write_preflight_reports(report_dir, report, environment)
    assert (report_dir / "preflight.json").is_file()
    assert (report_dir / "environment.json").is_file()


def test_formal_preflight_requires_budget_canary_and_balance_check(tmp_path, monkeypatch):
    manifest, config = _write_inputs(tmp_path, complete_metadata=True)
    monkeypatch.setattr(
        "auto_firm_agent.benchmark.preflight.shutil.which",
        lambda command: f"/usr/bin/{command}",
    )

    report, _ = build_preflight_report(
        manifest,
        config,
        output_root=tmp_path / "new-output",
        repo_root=tmp_path,
        formal=True,
    )

    assert report["ready"] is False
    assert "formal experiment requires llm.budget_usd" in report["errors"]
    assert "formal experiment requires a persistent shared llm.request_cache_dir" in report["errors"]
    assert "formal experiment requires a successful canary report" in report["errors"]
    assert "formal experiment requires an LLM balance check" in report["errors"]


def test_pilot_allows_incomplete_subject_metadata(tmp_path, monkeypatch):
    manifest, config = _write_inputs(tmp_path, complete_metadata=False)
    monkeypatch.setattr(
        "auto_firm_agent.benchmark.preflight.shutil.which",
        lambda command: f"/usr/bin/{command}",
    )

    report, _ = build_preflight_report(manifest, config, repo_root=tmp_path)

    assert report["ready"] is True
    assert report["checks"]["subjects_missing_metadata"]["fw"] == [
        "device_model",
        "firmware_version",
        "release_date",
        "sha256",
        "architecture",
        "firmware_family",
    ]
    assert report["warnings"] == []
