#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from auto_firm_agent.benchmark.evaluation import (
    build_evaluation_report,
    load_manual_audits,
    write_manual_audit_queue,
    write_evaluation_artifacts,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build paper tables from completed, hash-validated benchmark runs.")
    parser.add_argument("run_root", type=Path, help="Canonical experiment root containing runs/.")
    parser.add_argument("--manifest", type=Path, required=True, help="Experiment manifest defining all planned runs.")
    parser.add_argument(
        "--audit",
        type=Path,
        default=None,
        help="Versioned single-auditor manual artifact-audit JSONL ledger.",
    )
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for deterministic paper artifacts.")
    args = parser.parse_args()

    audits = load_manual_audits(args.audit) if args.audit else []
    report = build_evaluation_report(args.run_root, args.manifest, audits=audits)
    write_evaluation_artifacts(
        args.output_dir,
        report,
        audit_path=args.audit,
        manifest_path=args.manifest,
    )
    write_manual_audit_queue(args.run_root, args.output_dir / "manual_audit_queue.jsonl")
    print(json.dumps({
        "planned_runs": len(report["per_run"]),
        "completed_runs": sum(row["state"] == "complete" for row in report["per_run"]),
        "output": (args.output_dir / "paper_evaluation.json").as_posix(),
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
