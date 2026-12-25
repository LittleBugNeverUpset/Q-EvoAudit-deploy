#!/usr/bin/env bash
# One-command server launcher for the resumable 3-seed stochastic paired LORO
# experiment on the new 386 baseline folds.
#
# Usage (from deploy/m2-server with Q-EvoAudit_env active):
#   bash scripts/run_server_rsi_stat_v1.sh
#
# Override SEEDS="101,102,103,104,105" only after the 3-seed pass is reviewed.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-python}
CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
FOLDS_DIR=${FOLDS_DIR:-data/rsi_batches/loro_seen_expansion_pqc_name_v1}
OUT_ROOT=${OUT_ROOT:-data/experience/loro_stat_v1}
RESULTS_ROOT=${RESULTS_ROOT:-../results}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_stat_protocol_27b_v1}
SEEDS=${SEEDS:-101,102,103}
TEMPERATURE=${TEMPERATURE:-0.3}
RESUME=${RESUME:-1}
MAX_ASSETS=${MAX_ASSETS:-12}
COVERAGE_AWARE=${COVERAGE_AWARE:-1}
THROUGH_BATCH=${THROUGH_BATCH:-none}
VALIDATE=${VALIDATE:-1}

export PYTHON CONFIG MODEL FOLDS_DIR OUT_ROOT RESULTS_ROOT RUN_BASE SEEDS
export TEMPERATURE RESUME MAX_ASSETS COVERAGE_AWARE THROUGH_BATCH

IFS=',' read -r -a SEED_VALUES <<< "$SEEDS"
REPS=${#SEED_VALUES[@]}
if [ "$REPS" -lt 3 ]; then
  echo "ERROR: need at least 3 seeds (got $REPS)" >&2
  exit 1
fi
mkdir -p "$RESULTS_ROOT/$RUN_BASE"
LOG="$RESULTS_ROOT/$RUN_BASE/driver.log"

echo "=== statistical LORO server run start: $(date -Is)" | tee -a "$LOG"
echo "config=$CONFIG" | tee -a "$LOG"
echo "model=$MODEL" | tee -a "$LOG"
echo "folds=$FOLDS_DIR seeds=$SEEDS reps=$REPS temperature=$TEMPERATURE resume=$RESUME" | tee -a "$LOG"

bash scripts/run_rsi_stat_protocol.sh 2>&1 | tee -a "$LOG"

if [ "$VALIDATE" = "1" ]; then
  echo "=== validating stochastic artifacts for every fold" | tee -a "$LOG"
  FAILED=0
  for fold_dir in "$FOLDS_DIR"/fold_*; do
    [ -d "$fold_dir" ] || continue
    fold_id=$(basename "$fold_dir")
    eval_tickets="$fold_dir/eval_repo.jsonl"
    for arm in a0_control trial; do
      if [ "$arm" = "a0_control" ]; then
        run_path="$RESULTS_ROOT/$RUN_BASE/$fold_id/a0_control"
        out_json="$RESULTS_ROOT/$RUN_BASE/$fold_id/validation_a0_control.json"
      else
        run_path="$RESULTS_ROOT/$RUN_BASE/$fold_id"
        out_json="$RESULTS_ROOT/$RUN_BASE/$fold_id/validation_trial.json"
      fi
      if ! "$PYTHON" scripts/validate_run_artifacts.py "$run_path" \
          --tickets "$eval_tickets" --config "$CONFIG" \
          --reps "$REPS" --seeds "$SEEDS" --stochastic --json \
          > "$out_json" 2>> "$LOG"; then
        echo "VALIDATION FAILED: fold=$fold_id arm=$arm (see $out_json)" | tee -a "$LOG" >&2
        FAILED=1
      fi
    done
  done
  if [ "$FAILED" = "1" ]; then
    echo "=== server run finished with validation failures: $(date -Is)" | tee -a "$LOG" >&2
    exit 1
  fi
fi

echo "=== statistical LORO server run complete: $(date -Is)" | tee -a "$LOG"
echo "Results: $RESULTS_ROOT/$RUN_BASE"
echo "Next: sync results back, then evaluate with evaluate_rsi_loro.py v4."
