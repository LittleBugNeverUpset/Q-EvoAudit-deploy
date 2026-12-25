#!/usr/bin/env bash
# Run paired LORO control/trial trials with stochastic decoding and an
# interleaved control/trial schedule.
#
# For every fold and every independent seed, the no-asset control and the
# asset trial are run back-to-back in the same server session. Odd seed indices
# run control -> trial; even seed indices run trial -> control to balance
# temporal drift. Each run records its seed, temperature, and schedule event.
set -euo pipefail

PYTHON=${PYTHON:-python}
CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
FOLDS_DIR=${FOLDS_DIR:-data/rsi_batches/loro_seen_expansion_v1}
OUT_ROOT=${OUT_ROOT:-data/experience/loro_stat}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_stat_protocol_27b}
RESULTS_ROOT=${RESULTS_ROOT:-../results}
MAX_ASSETS=${MAX_ASSETS:-12}
SEEDS=${SEEDS:-101,102,103,104,105}
TEMPERATURE=${TEMPERATURE:-0.3}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
FORCE_PROPOSER=${FORCE_PROPOSER:-0}
COVERAGE_AWARE=${COVERAGE_AWARE:-1}
NUM_CTX=${NUM_CTX:-8192}
MAX_TOKENS=${MAX_TOKENS:-2048}
THROUGH_BATCH=${THROUGH_BATCH-batch3}

IFS=',' read -r -a SEED_VALUES <<< "$SEEDS"
REPS=${#SEED_VALUES[@]}
if [ "$REPS" -lt 3 ]; then
  echo "ERROR: statistical protocol requires at least 3 independent seeds (got $REPS)" >&2
  exit 1
fi
for seed in "${SEED_VALUES[@]}"; do
  if [[ ! "$seed" =~ ^-?[0-9]+$ ]]; then
    echo "ERROR: invalid seed '$seed'" >&2
    exit 1
  fi
done
if ! "$PYTHON" - "$TEMPERATURE" <<'PY'
import sys
try:
    value = float(sys.argv[1])
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if value > 0 else 1)
PY
then
  echo "ERROR: TEMPERATURE must be > 0 for the stochastic protocol (got $TEMPERATURE)" >&2
  exit 1
fi

for fold_dir in "$FOLDS_DIR"/fold_*; do
  [ -d "$fold_dir" ] || continue
  fold_id=$(basename "$fold_dir")
  cards="$fold_dir/train_failure_cards.jsonl"
  eval_tickets="$fold_dir/eval_repo.jsonl"
  [ -f "$cards" ] || { echo "ERROR: missing $cards" >&2; exit 1; }
  [ -f "$eval_tickets" ] || { echo "ERROR: missing $eval_tickets" >&2; exit 1; }
  out_dir="$OUT_ROOT/$fold_id"
  mkdir -p "$out_dir"
  cands="$out_dir/candidates.jsonl"
  if [ "$FORCE_PROPOSER" = "1" ] || [ ! -f "$cands" ]; then
    echo "== LORO proposer fold=$fold_id"
    PROPOSER_ARGS=(
      --cards "$cards"
      --mode ollama
      --model "$MODEL"
      --think false
      --proposer-role main_policy_27b
      --max-assets "$MAX_ASSETS"
      --num-ctx "$NUM_CTX"
      --max-tokens "$MAX_TOKENS"
      --rejected-out "$out_dir/rejected.jsonl"
      --out "$cands"
      --out-memory "$out_dir/proposer_memory.jsonl"
      --summary "$out_dir/proposer_summary.json"
    )
    if [ "$THROUGH_BATCH" != "none" ]; then
      PROPOSER_ARGS+=(--through-batch "$THROUGH_BATCH")
    fi
    if [ "$COVERAGE_AWARE" = "1" ]; then
      PROPOSER_ARGS+=(--coverage-aware)
    fi
    "$PYTHON" scripts/propose_experience_assets.py "${PROPOSER_ARGS[@]}"
  fi

  protocol_file="$RESULTS_ROOT/$RUN_BASE/$fold_id/stat_protocol.json"
  mkdir -p "$(dirname "$protocol_file")"
  "$PYTHON" - "$protocol_file" "$fold_id" "$TEMPERATURE" "$SEEDS" <<'PY'
import json, sys
path, fold_id, temperature, seeds_csv = sys.argv[1:5]
seeds = [int(s) for s in seeds_csv.split(',')]
order = []
for rep, seed in enumerate(seeds, start=1):
    arms = ["control", "trial"] if rep % 2 == 1 else ["trial", "control"]
    order.append({"rep": rep, "seed": seed, "arms": arms})
with open(path, "w", encoding="utf-8") as fh:
    json.dump({
        "fold_id": fold_id,
        "design": "paired_interleaved",
        "temperature": float(temperature),
        "seeds": seeds,
        "reps": len(seeds),
        "order": order,
    }, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PY
  schedule_file="$RESULTS_ROOT/$RUN_BASE/$fold_id/stat_schedule.jsonl"
  : > "$schedule_file"

  for rep in $(seq 1 "$REPS"); do
    seed="${SEED_VALUES[$((rep - 1))]}"
    if [ $((rep % 2)) -eq 1 ]; then
      ARMS=("control" "trial")
    else
      ARMS=("trial" "control")
    fi
    for order_in_pair in 0 1; do
      arm="${ARMS[$order_in_pair]}"
      if [ "$arm" = "control" ]; then
        run_dir="$RESULTS_ROOT/$RUN_BASE/$fold_id/a0_control/rep$rep"
        started=$(date -Is)
        echo "== LORO stat fold=$fold_id rep=$rep seed=$seed arm=control order=$order_in_pair temperature=$TEMPERATURE"
        CONFIG="$CONFIG" \
        MODEL="$MODEL" \
        RUN_BASE="$RUN_BASE/$fold_id/a0_control" \
        TICKETS="$eval_tickets" \
        REPS="$REPS" \
        REP_INDEX="$rep" \
        SEEDS="$SEEDS" \
        TEMPERATURE="$TEMPERATURE" \
        EXPERIENCE_ASSETS="" \
        bash scripts/run_w5_phase1_candidate.sh
        finished=$(date -Is)
      else
        run_dir="$RESULTS_ROOT/$RUN_BASE/$fold_id/rep$rep"
        if [ ! -s "$cands" ]; then
          echo "== LORO stat fold=$fold_id rep=$rep seed=$seed arm=trial: no candidates; skipped"
          continue
        fi
        started=$(date -Is)
        echo "== LORO stat fold=$fold_id rep=$rep seed=$seed arm=trial order=$order_in_pair temperature=$TEMPERATURE"
        CONFIG="$CONFIG" \
        MODEL="$MODEL" \
        RUN_BASE="$RUN_BASE/$fold_id" \
        TICKETS="$eval_tickets" \
        REPS="$REPS" \
        REP_INDEX="$rep" \
        SEEDS="$SEEDS" \
        TEMPERATURE="$TEMPERATURE" \
        EXPERIENCE_ASSETS="$cands" \
        EXPERIENCE_INCLUDE_CANDIDATES=1 \
        EXPERIENCE_RETRIEVAL_MODE=two_stage \
        EXPERIENCE_TOP_K="$EXPERIENCE_TOP_K" \
        bash scripts/run_w5_rsi_candidate.sh
        finished=$(date -Is)
      fi
      "$PYTHON" - "$schedule_file" "$fold_id" "$rep" "$seed" "$arm" "$order_in_pair" "$TEMPERATURE" "$started" "$finished" "$run_dir" <<'PY'
import json, sys
(path, fold_id, rep, seed, arm, order_in_pair, temperature,
 started, finished, run_dir) = sys.argv[1:11]
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "fold_id": fold_id,
        "rep": int(rep),
        "seed": int(seed),
        "arm": arm,
        "order_in_pair": int(order_in_pair),
        "temperature": float(temperature),
        "started_at": started,
        "finished_at": finished,
        "run_dir": run_dir,
    }, ensure_ascii=False) + "\n")
PY
    done
  done
done

echo "Statistical LORO runs complete. Evaluate with:"
echo "  python scripts/evaluate_rsi_loro.py --labels <combined seen labels> --results-root ../results/$RUN_BASE --out-json ../results/w5_rsi_stat_eval.json --out-md ../results/w5_rsi_stat_eval.md"
