#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "usage: run_firmhive_subject.sh FIRMWARE_DIR OUTPUT_DIR" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FIRMHIVE_DIR="$(cd "${FIRMHIVE_DIR:-$REPO_ROOT/../firmhive}" && pwd)"
PYTHON="${FIRMHIVE_PYTHON:-$FIRMHIVE_DIR/.venv/bin/python}"
FIRMWARE_DIR="$1"
OUTPUT_DIR="$2"

if [[ ! -x "$PYTHON" ]]; then
  echo "FirmHive Python is not executable: $PYTHON" >&2
  exit 1
fi

if [[ -n "${AFA_LLM_API_KEY:-}" ]]; then
  export DEEPSEEK_API_KEY="$AFA_LLM_API_KEY"
fi

cd "$FIRMHIVE_DIR"
exec "$PYTHON" -u main.py \
  --search_dir "$FIRMWARE_DIR" \
  --mode "${FIRMHIVE_MODE:-all}" \
  --concurrent \
  --max_workers "${FIRMHIVE_MAX_WORKERS:-2}" \
  --max_iterations "${FIRMHIVE_MAX_ITERATIONS:-30}" \
  --max_levels "${FIRMHIVE_MAX_LEVELS:-4}" \
  --verification_max_iterations "${FIRMHIVE_VERIFICATION_MAX_ITERATIONS:-10}" \
  --verification_max_levels "${FIRMHIVE_VERIFICATION_MAX_LEVELS:-1}" \
  --max_agent_creations "${FIRMHIVE_MAX_AGENT_CREATIONS:-120}" \
  --max_parallel_tasks_per_delegation "${FIRMHIVE_MAX_PARALLEL_TASKS_PER_DELEGATION:-4}" \
  --max_duplicate_delegations "${FIRMHIVE_MAX_DUPLICATE_DELEGATIONS:-1}" \
  --max_shell_output_chars "${FIRMHIVE_MAX_SHELL_OUTPUT_CHARS:-3000}" \
  --history_tool_keep_chars "${FIRMHIVE_HISTORY_TOOL_KEEP_CHARS:-800}" \
  --history_keep_last_n "${FIRMHIVE_HISTORY_KEEP_LAST_N:-12}" \
  --max_tool_result_chars "${FIRMHIVE_MAX_TOOL_RESULT_CHARS:-4000}" \
  --output "$OUTPUT_DIR"
