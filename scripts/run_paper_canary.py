#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from auto_firm_agent.benchmark.manifest import load_experiment_manifest
from auto_firm_agent.benchmark.scheduler import run_benchmark
from auto_firm_agent.config import load_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one budget-gated paper experiment canary.")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--firmware-id")
    parser.add_argument("--variant")
    parser.add_argument("--run-timeout-seconds", type=int)
    args = parser.parse_args()

    output_root = args.output_root.resolve()
    canary_root = output_root / "canary"
    if canary_root.exists():
        raise ValueError(f"canary output already exists: {canary_root}")
    canary_root.mkdir(parents=True)

    manifest = load_experiment_manifest(args.manifest, dataset_root=args.dataset_root)
    firmware_id = args.firmware_id or manifest.subjects[0].firmware_id
    subject = next((item for item in manifest.subjects if item.firmware_id == firmware_id), None)
    variant_name = args.variant or next(item.name for item in manifest.variants if item.runner == "auto")
    variant = next((item for item in manifest.variants if item.name == variant_name), None)
    if subject is None or variant is None:
        raise ValueError("requested canary firmware or variant is absent from the manifest")
    canary_manifest = replace(
        manifest,
        experiment_id=f"{manifest.experiment_id}-canary",
        subjects=(subject,),
        variants=(variant,),
        repetitions=(manifest.repetitions[0],),
        price_table=manifest.price_table.resolve() if manifest.price_table else None,
    )
    canary_manifest_path = canary_root / "canary_manifest.json"
    canary_manifest_path.write_text(json.dumps(_manifest_json(canary_manifest)), encoding="utf-8")

    result = run_benchmark(
        canary_manifest_path,
        str(Path(__file__).resolve().parent / "run_firmhive_subject.sh {firmware_dir} {output_dir}"),
        args.config,
        canary_root,
        run_timeout_seconds=args.run_timeout_seconds,
    )
    metrics_path = canary_root / "runs" / subject.firmware_id / variant.name / "trial-001" / f"seed-{manifest.repetitions[0].seed}" / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.is_file() else {}
    config = load_config(args.config)
    report = {
        "schema_version": "afa.canary.v1",
        "ready": result.get("completed") == 1 and metrics.get("exit_code") == 0,
        "exit_code": metrics.get("exit_code", 2),
        "run_id": metrics.get("run_id"),
        "firmware_id": subject.firmware_id,
        "variant": variant.name,
        "budget_usd": config.llm.budget_usd,
        "cost_usd": metrics.get("monetary_cost_usd"),
        "total_tokens": metrics.get("total_tokens"),
        "llm_transport_errors": metrics.get("llm_transport_errors"),
        "llm_circuit_open_events": metrics.get("llm_circuit_open_events"),
        "scheduler_result": result,
    }
    report_path = canary_root / "canary.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(report_path.as_posix())
    raise SystemExit(0 if report["ready"] else 2)


def _manifest_json(manifest: Any) -> dict[str, object]:
    value = vars(manifest).copy()
    value["subjects"] = [
        {**vars(item), "firmware_dir": item.firmware_dir.as_posix(), "subject_id": item.subject_id}
        for item in manifest.subjects
    ]
    value["variants"] = [vars(item) for item in manifest.variants]
    value["repetitions"] = [vars(item) for item in manifest.repetitions]
    value["price_table"] = manifest.price_table.as_posix() if manifest.price_table else None
    return value


if __name__ == "__main__":
    main()
