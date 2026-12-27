#!/usr/bin/env bash
# Arm-level resume launcher for the frozen v5 seen-expansion stochastic LORO
# run on the 23 folds (3 seeds, temperature 0.3, interleaved paired arms).
#
# Use this after an interruption of run_server_rsi_stat_v2.sh. It preserves
# completed folds and completed control/trial arms, quarantines only incomplete
# arm directories, and reruns only the missing arms under the same frozen
# candidates/config/retrieval policy. It refuses to start if the frozen v5
# manifest hashes or no-asset prompt identity fail.
#
# Usage (from deploy/m2-server with Q-EvoAudit_env active):
#   bash scripts/resume_server_rsi_stat_v2.sh
# Dry run (no GPU/model call, no files written):
#   DRY_RUN=1 bash scripts/resume_server_rsi_stat_v2.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-python}
# If an absolute interpreter is supplied, make plain `python` in the nested
# S0 runner resolve to the same conda environment.
if [[ "$PYTHON" == */* ]]; then
  PYTHON_DIR=$(cd "$(dirname "$PYTHON")" && pwd)
  export PATH="$PYTHON_DIR:$PATH"
fi
CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
FOLDS_DIR=${FOLDS_DIR:-data/rsi_batches/loro_seen_expansion_pqc_name_v2}
OUT_ROOT=${OUT_ROOT:-data/experience/loro_seen_expansion_pqc_name_v2_deterministic_v5}
RESULTS_ROOT=${RESULTS_ROOT:-../results}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_stat_protocol_27b_v2}
FREEZE_MANIFEST=${FREEZE_MANIFEST:-$OUT_ROOT/freeze_manifest.json}
SEEDS=${SEEDS:-101,102,103}
TEMPERATURE=${TEMPERATURE:-0.3}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
DRY_RUN=${DRY_RUN:-0}

export PYTHON CONFIG MODEL FOLDS_DIR OUT_ROOT RESULTS_ROOT RUN_BASE SEEDS
export TEMPERATURE EXPERIENCE_TOP_K
export MAX_ASSETS=${MAX_ASSETS:-12}
export COVERAGE_AWARE=${COVERAGE_AWARE:-1}
export THROUGH_BATCH=${THROUGH_BATCH:-none}

IFS=',' read -r -a SEED_VALUES <<< "$SEEDS"
REPS=${#SEED_VALUES[@]}
if [ "$REPS" -lt 3 ]; then
  echo "ERROR: need at least 3 seeds (got $REPS)" >&2
  exit 1
fi
if [ "$EXPERIENCE_TOP_K" != "3" ]; then
  echo "ERROR: pre-registered v5 runtime top-k is 3 (got $EXPERIENCE_TOP_K)" >&2
  exit 1
fi
if [ ! -f "$FREEZE_MANIFEST" ]; then
  echo "ERROR: freeze manifest not found: $FREEZE_MANIFEST" >&2
  exit 1
fi

mkdir -p "$RESULTS_ROOT/$RUN_BASE"
if [ "$DRY_RUN" = "1" ]; then
  FREEZE_CHECK_OUT=$(mktemp)
else
  FREEZE_CHECK_OUT="$RESULTS_ROOT/$RUN_BASE/freeze_check_resume.json"
fi
echo "=== v5 statistical LORO arm-level resume start: $(date -Is)"
echo "config=$CONFIG"
echo "model=$MODEL"
echo "folds=$FOLDS_DIR candidates=$OUT_ROOT seeds=$SEEDS reps=$REPS temperature=$TEMPERATURE top_k=$EXPERIENCE_TOP_K dry_run=$DRY_RUN"

echo "=== verifying frozen v5 manifest, code hashes, and no-asset prompt identity"
"$PYTHON" scripts/verify_v5_freeze.py --manifest "$FREEZE_MANIFEST" \
  > "$FREEZE_CHECK_OUT"
cat "$FREEZE_CHECK_OUT"
"$PYTHON" - "$FREEZE_CHECK_OUT" <<'PY'
import json, sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
if not payload.get("passed"):
    raise SystemExit("ERROR: frozen v5 verification failed; refusing to run")
PY

RESUME_ARGS=(
  --folds-dir "$FOLDS_DIR"
  --candidates-root "$OUT_ROOT"
  --results-root "$RESULTS_ROOT"
  --run-base "$RUN_BASE"
  --config "$CONFIG"
  --model "$MODEL"
  --seeds "$SEEDS"
  --temperature "$TEMPERATURE"
  --experience-top-k "$EXPERIENCE_TOP_K"
  --python "$PYTHON"
)
if [ "$DRY_RUN" = "1" ]; then
  RESUME_ARGS+=(--dry-run)
fi
"$PYTHON" scripts/resume_v5_stat_protocol.py "${RESUME_ARGS[@]}"

if [ "$DRY_RUN" = "1" ]; then
  echo "=== dry run complete; no model call and no artifacts modified"
  exit 0
fi

echo "=== validating stochastic artifacts for every fold"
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
        > "$out_json" 2>&1; then
      echo "VALIDATION FAILED: fold=$fold_id arm=$arm (see $out_json)" >&2
      FAILED=1
    fi
  done
done
if [ "$FAILED" = "1" ]; then
  echo "=== resume finished with validation failures: $(date -Is)" >&2
  exit 1
fi

echo "=== v5 statistical LORO arm-level resume complete: $(date -Is)"
echo "Results: $RESULTS_ROOT/$RUN_BASE"
echo "Next: sync results back, then run evaluate_rsi_loro.py (v5) and audit_v5_non_under_fallback.py."
