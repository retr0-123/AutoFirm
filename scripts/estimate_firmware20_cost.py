#!/usr/bin/env python3
"""Summarize measured paper-run cost; retained filename for operator familiarity."""

from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path

from auto_firm_agent.benchmark.evaluation import collect_completed_runs


def main() -> None:
    parser = argparse.ArgumentParser(description="Report measured token usage and versioned-price cost.")
    parser.add_argument("run_root", type=Path)
    args = parser.parse_args()

    grouped = defaultdict(list)
    for metrics, _ in collect_completed_runs(args.run_root):
        grouped[metrics.variant].append(metrics)
    writer = csv.writer(sys.stdout)
    writer.writerow([
        "variant",
        "completed_runs",
        "priced_runs",
        "prompt_tokens",
        "completion_tokens",
        "cached_tokens",
        "cost_usd",
    ])
    for variant, rows in sorted(grouped.items()):
        priced = [row.monetary_cost_usd for row in rows if row.monetary_cost_usd is not None]
        writer.writerow([
            variant,
            len(rows),
            len(priced),
            _sum_known(row.prompt_tokens for row in rows),
            _sum_known(row.completion_tokens for row in rows),
            _sum_known(row.cached_tokens for row in rows),
            sum(priced) if len(priced) == len(rows) else "",
        ])


def _sum_known(values: object) -> int | str:
    collected = list(values)  # type: ignore[arg-type]
    return sum(collected) if collected and all(value is not None for value in collected) else ""


if __name__ == "__main__":
    main()
