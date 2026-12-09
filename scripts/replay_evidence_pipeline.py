#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from auto_firm_agent.agent.runtime.evidence.replay import replay_completed_runs


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Replay completed runs through the evidence/hypothesis pipeline without LLM calls."
    )
    parser.add_argument("run_root", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = replay_completed_runs(args.run_root, args.output_dir)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
