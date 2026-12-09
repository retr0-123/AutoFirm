#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
MANIFEST="${1:-$REPO_ROOT/experiment_manifests/firmware20_experiment.json}"
CONFIG="${AFA_CONFIG:-$REPO_ROOT/configs/firmware20-paper.yaml}"
OUT_ROOT="${AFA_EXPERIMENT_OUT:-$REPO_ROOT/.afa-runs/firmware20-paper-v1}"
LOCAL_ENV="${AFA_ENV_FILE:-$REPO_ROOT/.env.local}"

if [[ -f "$LOCAL_ENV" ]]; then
  set -a
  source "$LOCAL_ENV"
  set +a
fi
: "${AFA_FIRMWARE_ROOT:?AFA_FIRMWARE_ROOT must point to the extracted firmware dataset root}"
export AFA_REQUEST_CACHE_DIR="${AFA_REQUEST_CACHE_DIR:-$OUT_ROOT/shared-request-cache}"
mkdir -p "$AFA_REQUEST_CACHE_DIR"

ARGS=(
  --manifest "$MANIFEST"
  --config "$CONFIG"
  --output-root "$OUT_ROOT"
  --dataset-root "$AFA_FIRMWARE_ROOT"
)
if [[ -n "${AFA_RUN_TIMEOUT_SECONDS:-}" ]]; then
  ARGS+=(--run-timeout-seconds "$AFA_RUN_TIMEOUT_SECONDS")
fi
cd "$REPO_ROOT"
poetry run python scripts/run_paper_canary.py "${ARGS[@]}"
