#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from auto_firm_agent.agent_core.llmclient import reset_llm_circuit


def main() -> None:
    parser = argparse.ArgumentParser(description="Reset a persistent LLM circuit breaker after provider recovery.")
    parser.add_argument("--cache-dir", type=Path, required=True)
    args = parser.parse_args()
    print(reset_llm_circuit(args.cache_dir).as_posix())


if __name__ == "__main__":
    main()
