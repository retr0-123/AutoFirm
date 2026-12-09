#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST="${1:-$REPO_ROOT/experiment_manifests/firmware20_experiment.json}"
CONFIG="${AFA_CONFIG:-$REPO_ROOT/configs/firmware20-paper.yaml}"
OUT_ROOT="${AFA_EXPERIMENT_OUT:-$REPO_ROOT/.afa-runs/firmware20-paper-v1}"
PREFLIGHT_DIR="${AFA_PREFLIGHT_DIR:-$OUT_ROOT/preflight}"
LOCAL_ENV="${AFA_ENV_FILE:-$REPO_ROOT/.env.local}"

if [[ -f "$LOCAL_ENV" ]]; then
  set -a
  source "$LOCAL_ENV"
  set +a
fi

if [[ -z "${AFA_FIRMWARE_ROOT:-}" ]]; then
  echo "AFA_FIRMWARE_ROOT must point to the extracted firmware dataset root." >&2
  exit 2
fi
export AFA_REQUEST_CACHE_DIR="${AFA_REQUEST_CACHE_DIR:-$OUT_ROOT/shared-request-cache}"
mkdir -p "$AFA_REQUEST_CACHE_DIR"

FIRMHIVE_TEMPLATE="$REPO_ROOT/scripts/run_firmhive_subject.sh {firmware_dir} {output_dir}"
BENCHMARK_ARGS=(
  --manifest "$MANIFEST"
  --firmhive-command "$FIRMHIVE_TEMPLATE"
  --config "$CONFIG"
  --output "$OUT_ROOT"
)
if [[ -n "${AFA_RUN_TIMEOUT_SECONDS:-}" ]]; then
  BENCHMARK_ARGS+=(--run-timeout-seconds "$AFA_RUN_TIMEOUT_SECONDS")
fi

cd "$REPO_ROOT"
PREFLIGHT_ARGS=(
  --manifest "$MANIFEST"
  --config "$CONFIG"
  --output-root "$OUT_ROOT"
  --report-dir "$PREFLIGHT_DIR"
)
if [[ "${AFA_FORMAL:-0}" == "1" ]]; then
  PREFLIGHT_ARGS+=(--formal)
  PREFLIGHT_ARGS+=(--check-balance)
fi
if [[ "${AFA_VERIFY_HASHES:-0}" == "1" ]]; then
  PREFLIGHT_ARGS+=(--verify-hashes)
fi
poetry run python scripts/preflight_paper_experiments.py "${PREFLIGHT_ARGS[@]}"
poetry run auto-firm-agent benchmark "${BENCHMARK_ARGS[@]}"

echo "Canonical run summary: $OUT_ROOT/summary.jsonl"
echo "Monitor: poetry run python scripts/monitor_paper_experiments.py '$MANIFEST' '$OUT_ROOT'"
echo "Generate audited paper tables with scripts/summarize_paper_experiments.py after the audit ledger is complete."
