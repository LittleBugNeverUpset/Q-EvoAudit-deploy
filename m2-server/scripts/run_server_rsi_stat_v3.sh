#!/usr/bin/env bash
# One-command server launcher for the pre-registered v3 P0 guarded stochastic
# LORO run on the frozen seen-expansion v3 23 folds.
#
# Usage (from deploy/m2-server with Q-EvoAudit_env active):
#   bash scripts/run_server_rsi_stat_v3.sh
#
# The launcher refuses to start if the frozen v3 candidate/config/code hashes,
# P0 preflight gates, or the no-asset prompt identity check fail. It explicitly
# fixes retrieval to two_stage_exact_language and route policy to p0_guard_v1,
# then runs 23 folds x 3 seeds (101-103) with interleaved paired same-session
# control/trial arms, temperature 0.3, and runtime top-k=3.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-python}
# If an absolute interpreter is supplied, make plain `python` in nested
# runner scripts resolve to the same conda environment.
if [[ "$PYTHON" == */* ]]; then
  PYTHON_DIR=$(cd "$(dirname "$PYTHON")" && pwd)
  export PATH="$PYTHON_DIR:$PATH"
fi
CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1_p0_guard_v1.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
FOLDS_DIR=${FOLDS_DIR:-data/rsi_batches/loro_seen_expansion_pqc_name_v3}
OUT_ROOT=${OUT_ROOT:-data/experience/loro_seen_expansion_pqc_name_v3_p0_guard_v1}
RESULTS_ROOT=${RESULTS_ROOT:-../results}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_stat_protocol_27b_v3}
FREEZE_MANIFEST=${FREEZE_MANIFEST:-$OUT_ROOT/freeze_manifest.json}
SEEDS=${SEEDS:-101,102,103}
TEMPERATURE=${TEMPERATURE:-0.3}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
EXPERIENCE_RETRIEVAL_MODE=${EXPERIENCE_RETRIEVAL_MODE:-two_stage_exact_language}
EXPERIENCE_ROUTE_POLICY=${EXPERIENCE_ROUTE_POLICY:-p0_guard_v1}
RESUME=${RESUME:-1}
VALIDATE=${VALIDATE:-1}

if [ "$EXPERIENCE_RETRIEVAL_MODE" != "two_stage_exact_language" ]; then
  echo "ERROR: pre-registered retrieval mode is two_stage_exact_language (got $EXPERIENCE_RETRIEVAL_MODE)" >&2
  exit 1
fi
if [ "$EXPERIENCE_ROUTE_POLICY" != "p0_guard_v1" ]; then
  echo "ERROR: pre-registered route policy is p0_guard_v1 (got $EXPERIENCE_ROUTE_POLICY)" >&2
  exit 1
fi

export PYTHON CONFIG MODEL FOLDS_DIR OUT_ROOT RESULTS_ROOT RUN_BASE SEEDS
export TEMPERATURE EXPERIENCE_TOP_K RESUME
export EXPERIENCE_RETRIEVAL_MODE EXPERIENCE_ROUTE_POLICY
export MAX_ASSETS=${MAX_ASSETS:-12}
export COVERAGE_AWARE=${COVERAGE_AWARE:-1}
export FORCE_PROPOSER=0
export THROUGH_BATCH=${THROUGH_BATCH:-none}

IFS=',' read -r -a SEED_VALUES <<< "$SEEDS"
REPS=${#SEED_VALUES[@]}
if [ "$REPS" -ne 3 ]; then
  echo "ERROR: pre-registered v3 protocol uses exactly 3 seeds (got $REPS)" >&2
  exit 1
fi
if [ "$SEEDS" != "101,102,103" ]; then
  echo "ERROR: pre-registered v3 seeds are 101,102,103 (got $SEEDS)" >&2
  exit 1
fi
if [ "$EXPERIENCE_TOP_K" != "3" ]; then
  echo "ERROR: pre-registered v3 runtime top-k is 3 (got $EXPERIENCE_TOP_K)" >&2
  exit 1
fi
if [ ! -f "$FREEZE_MANIFEST" ]; then
  echo "ERROR: freeze manifest not found: $FREEZE_MANIFEST" >&2
  exit 1
fi

mkdir -p "$RESULTS_ROOT/$RUN_BASE"
LOG="$RESULTS_ROOT/$RUN_BASE/driver.log"
echo "=== v3 P0 statistical LORO server run start: $(date -Is)" | tee -a "$LOG"
echo "config=$CONFIG" | tee -a "$LOG"
echo "model=$MODEL" | tee -a "$LOG"
echo "folds=$FOLDS_DIR candidates=$OUT_ROOT seeds=$SEEDS reps=$REPS temperature=$TEMPERATURE top_k=$EXPERIENCE_TOP_K retrieval=$EXPERIENCE_RETRIEVAL_MODE route_policy=$EXPERIENCE_ROUTE_POLICY resume=$RESUME" | tee -a "$LOG"

VERIFY_ARGS=(--manifest "$FREEZE_MANIFEST")
if [ -d "../../data-module" ]; then
  VERIFY_ARGS+=(--require-workspace)
fi
echo "=== verifying frozen v3 P0 manifest, code hashes, P0 preflight, and no-asset prompt identity" | tee -a "$LOG"
"$PYTHON" scripts/verify_p0_freeze_v3.py "${VERIFY_ARGS[@]}" \
  > "$RESULTS_ROOT/$RUN_BASE/freeze_check.json" 2>> "$LOG"
cat "$RESULTS_ROOT/$RUN_BASE/freeze_check.json" | tee -a "$LOG"
"$PYTHON" - "$RESULTS_ROOT/$RUN_BASE/freeze_check.json" <<'PY'
import json, sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
if not payload.get("passed"):
    raise SystemExit("ERROR: frozen v3 P0 verification failed; refusing to run")
PY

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

echo "=== v3 P0 statistical LORO server run complete: $(date -Is)" | tee -a "$LOG"
echo "Results: $RESULTS_ROOT/$RUN_BASE"
echo "Next: sync results back, then run evaluate_rsi_loro.py (v5) and audit_p0_non_under_v3.py."
