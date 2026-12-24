#!/usr/bin/env bash
# Run all seen-repo leave-one-repo-out folds: 27B proposer on training cards,
# then a two-stage retrieval trial on the held-out seen repo.
set -euo pipefail

CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_crypto_fix_v3_two_stage.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
FOLDS_DIR=${FOLDS_DIR:-data/rsi_batches/loro}
OUT_ROOT=${OUT_ROOT:-data/experience/loro}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_loro_27b}
MAX_ASSETS=${MAX_ASSETS:-12}
REPS=${REPS:-2}
SEEDS=${SEEDS:-11,22}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
FORCE_PROPOSER=${FORCE_PROPOSER:-0}
RUN_BASELINE_CONTROL=${RUN_BASELINE_CONTROL:-1}
FORCE_CONTROL=${FORCE_CONTROL:-0}
COVERAGE_AWARE=${COVERAGE_AWARE:-1}
NUM_CTX=${NUM_CTX:-8192}
MAX_TOKENS=${MAX_TOKENS:-2048}
THROUGH_BATCH=${THROUGH_BATCH-batch3}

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
    python scripts/propose_experience_assets.py "${PROPOSER_ARGS[@]}"
  fi
  # Run the no-asset control immediately before the trial to keep the
  # comparison in the same server session and model-load state.
  if [ "$RUN_BASELINE_CONTROL" = "1" ]; then
    control_dir="$RUN_BASE/$fold_id/a0_control"
    if [ "$FORCE_CONTROL" = "1" ] || [ ! -s "$control_dir/rep1/results.jsonl" ] || [ ! -s "$control_dir/rep2/results.jsonl" ]; then
      echo "== LORO same-session A0 control fold=$fold_id"
      CONFIG="$CONFIG" \
      MODEL="$MODEL" \
      RUN_BASE="$control_dir" \
      TICKETS="$eval_tickets" \
      REPS="$REPS" \
      SEEDS="$SEEDS" \
      EXPERIENCE_ASSETS="" \
      bash scripts/run_w5_phase1_candidate.sh
    fi
  fi
  if [ ! -s "$cands" ]; then
    echo "== LORO trial fold=$fold_id: no new candidates; skipping"
    continue
  fi
  echo "== LORO trial fold=$fold_id tickets=$eval_tickets"
  CONFIG="$CONFIG" \
  MODEL="$MODEL" \
  RUN_BASE="$RUN_BASE/$fold_id" \
  TICKETS="$eval_tickets" \
  REPS="$REPS" \
  SEEDS="$SEEDS" \
  EXPERIENCE_ASSETS="$cands" \
  EXPERIENCE_INCLUDE_CANDIDATES=1 \
  EXPERIENCE_RETRIEVAL_MODE=two_stage \
  EXPERIENCE_TOP_K="$EXPERIENCE_TOP_K" \
  bash scripts/run_w5_rsi_candidate.sh
done

echo "LORO runs complete. Evaluate with:"
echo "  python scripts/evaluate_rsi_loro.py --labels <combined seen labels> --out-json ../results/w5_rsi_loro_eval.json --out-md ../results/w5_rsi_loro_eval.md"
