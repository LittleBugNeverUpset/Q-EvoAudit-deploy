#!/usr/bin/env bash
# Run every single-asset trial prepared by prepare_experience_trials.py.
set -euo pipefail

TRIAL_DIR=${TRIAL_DIR:?set TRIAL_DIR to the directory containing assets/*.jsonl}
RUN_BASE=${RUN_BASE:?set RUN_BASE to the same prefix used for prepare_experience_trials.py}
TICKETS=${TICKETS:?set TICKETS to a cumulative seen batch JSONL}
CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_crypto_fix_v2.json}
MODEL=${MODEL:-qwen2.5-coder:14b}
REPS=${REPS:-2}
if [ -z "${SEEDS:-}" ]; then
  case "$REPS" in
    1) SEEDS=11 ;;
    2) SEEDS=11,22 ;;
    *) SEEDS="" ;;
  esac
fi

shopt -s nullglob
stores=("$TRIAL_DIR"/assets/*.jsonl)
if [ "${#stores[@]}" -eq 0 ]; then
  echo "ERROR: no trial asset stores found under $TRIAL_DIR/assets" >&2
  exit 1
fi

for store in "${stores[@]}"; do
  asset_id=$(basename "$store" .jsonl)
  echo "== trial asset=$asset_id store=$store"
  CONFIG="$CONFIG" \
  MODEL="$MODEL" \
  RUN_BASE="$RUN_BASE/$asset_id" \
  TICKETS="$TICKETS" \
  REPS="$REPS" \
  SEEDS="$SEEDS" \
  EXPERIENCE_ASSETS="$store" \
  EXPERIENCE_INCLUDE_CANDIDATES=1 \
  EXPERIENCE_TOP_K="${EXPERIENCE_TOP_K:-1}" \
  bash scripts/run_w5_rsi_candidate.sh
done
