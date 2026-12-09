#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from auto_firm_agent.agent_core.request_cache import JsonCache


def main() -> None:
    parser = argparse.ArgumentParser(description="Show the persistent cross-process LLM budget ledger.")
    parser.add_argument("--cache-dir", type=Path, required=True)
    args = parser.parse_args()
    state = JsonCache(
        args.cache_dir / "llm_request_cache.sqlite",
        namespace="llm:circuit",
    ).get({"kind": "experiment_budget"})
    print(json.dumps(state or {"spent_usd": 0.0, "reservations": {}}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
