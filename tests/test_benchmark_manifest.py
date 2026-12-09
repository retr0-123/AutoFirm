from pathlib import Path

import pytest

from auto_firm_agent.benchmark.manifest import load_experiment_manifest, load_manifest
from auto_firm_agent.benchmark.scheduler import build_experiment_run_specs


def test_load_manifest_reads_directory_entries(tmp_path):
    firmware = tmp_path / "fw1"
    firmware.mkdir()
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        '{"firmware_id":"fw-001","firmware_dir":"' + firmware.as_posix() + '","vendor":"acme","model":"r1","version":"1.0"}\n',
        encoding="utf-8",
    )

    entries = load_manifest(manifest)

    assert len(entries) == 1
    assert entries[0].firmware_id == "fw-001"
    assert entries[0].firmware_dir == firmware
    assert entries[0].metadata == {"vendor": "acme", "model": "r1", "version": "1.0"}


def test_load_manifest_rejects_missing_firmware_dir(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text('{"firmware_id":"fw-001","firmware_dir":"/missing/fw"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="firmware_dir does not exist"):
        load_manifest(manifest)


def test_load_experiment_manifest_binds_variants_trials_and_dataset_root(tmp_path):
    firmware = tmp_path / "dataset" / "vendor" / "fw"
    firmware.mkdir(parents=True)
    price_table = tmp_path / "prices.json"
    price_table.write_text('{"schema_version":"afa.benchmark.v1","models":{}}\n', encoding="utf-8")
    manifest = tmp_path / "experiment.json"
    manifest.write_text(
        '{"schema_version":"afa.benchmark.v1","experiment_id":"paper-v1",'
        '"price_table":"prices.json",'
        '"subjects":[{"subject_id":"fw-001","firmware_dir":"vendor/fw"}],'
        '"variants":[{"name":"pkh_memory","runner":"auto","ablation":{"knowledge_mode":"pkh"}}],'
        '"repetitions":[{"trial":1,"seed":42},{"trial":2,"seed":42}]}\n',
        encoding="utf-8",
    )

    loaded = load_experiment_manifest(manifest, dataset_root=tmp_path / "dataset")

    assert loaded.experiment_id == "paper-v1"
    assert loaded.subjects[0].firmware_dir == firmware
    assert loaded.variants[0].ablation == {"knowledge_mode": "pkh"}
    assert [(item.trial, item.seed) for item in loaded.repetitions] == [(1, 42), (2, 42)]
    assert loaded.price_table == price_table


def test_load_experiment_manifest_rejects_duplicate_run_identity(tmp_path):
    firmware = tmp_path / "fw"
    firmware.mkdir()
    manifest = tmp_path / "experiment.json"
    manifest.write_text(
        '{"schema_version":"afa.benchmark.v1","experiment_id":"paper-v1",'
        '"subjects":[{"subject_id":"fw","firmware_dir":"' + firmware.as_posix() + '"}],'
        '"variants":[{"name":"full","runner":"auto"}],'
        '"repetitions":[{"trial":1,"seed":42},{"trial":1,"seed":42}]}\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="duplicate trial/seed identity"):
        load_experiment_manifest(manifest)


def test_pilot_stage1_is_a_three_run_subset_of_the_eighteen_run_pilot(tmp_path):
    manifest_dir = Path(__file__).resolve().parents[1] / "experiment_manifests"
    stage1 = load_experiment_manifest(
        manifest_dir / "firmware20_pilot_stage1.json", require_paths=False
    )
    pilot = load_experiment_manifest(
        manifest_dir / "firmware20_pilot.json", require_paths=False
    )
    stage1_ids = {
        spec.run_id for spec in build_experiment_run_specs(stage1, tmp_path / "runs")
    }
    pilot_ids = {
        spec.run_id for spec in build_experiment_run_specs(pilot, tmp_path / "runs")
    }

    assert stage1.experiment_id == pilot.experiment_id == "kta-firm-pilot-v3"
    assert len(stage1_ids) == 3
    assert len(pilot_ids) == 18
    assert stage1_ids < pilot_ids
