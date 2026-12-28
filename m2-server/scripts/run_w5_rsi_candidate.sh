#!/usr/bin/env bash
# Run one frozen RSI asset candidate on a prepared cumulative or fixed-eval batch.
#
# Example after local asset compilation and server sync:
#   python scripts/prepare_rsi_batches.py --include-unseen-eval
#   CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
#   MODEL=qwen2.5-coder:14b \
#   RUN_BASE=m4_w5_rsi_a5_batch1_eval \
#   TICKETS=data/rsi_batches/unseen_eval.jsonl \
#   EXPERIENCE_ASSETS=data/experience/w5_experience_assets.jsonl \
#   SEEDS=11,22 REPS=2 \
#   bash scripts/run_w5_rsi_candidate.sh
set -euo pipefail

CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_crypto_fix_v2.json}
MODEL=${MODEL:-qwen2.5-coder:14b}
RUN_BASE=${RUN_BASE:?set RUN_BASE to the frozen RSI run directory name}
TICKETS=${TICKETS:?set TICKETS to a prepared RSI batch JSONL}
EXPERIENCE_ASSETS=${EXPERIENCE_ASSETS:?set EXPERIENCE_ASSETS to a compiled asset store}
EXPERIENCE_INCLUDE_CANDIDATES=${EXPERIENCE_INCLUDE_CANDIDATES:-0}
EXPERIENCE_RETRIEVAL_MODE=${EXPERIENCE_RETRIEVAL_MODE:-}
EXPERIENCE_ROUTE_POLICY=${EXPERIENCE_ROUTE_POLICY:-}
REPS=${REPS:-2}
REP_INDEX=${REP_INDEX:-}
TEMPERATURE=${TEMPERATURE:-0.0}
SEEDS=${SEEDS:-}

case "$TICKETS" in
  *heldout*|*test_v1*)
    echo "ERROR: sealed heldout/test_v1 tickets are forbidden in RSI runs: $TICKETS" >&2
    exit 1
    ;;
esac
if [ ! -f "$TICKETS" ]; then
  echo "ERROR: tickets file not found: $TICKETS" >&2
  exit 1
fi
if [ ! -f "$EXPERIENCE_ASSETS" ]; then
  echo "ERROR: experience asset store not found: $EXPERIENCE_ASSETS" >&2
  exit 1
fi

# Refuse a candidate-only store unless the trial mode is explicit.
python - "$EXPERIENCE_ASSETS" "$EXPERIENCE_INCLUDE_CANDIDATES" <<'PY'
import sys
from m2agent.experience import load_assets

assets = load_assets(sys.argv[1])
active = [a for a in assets if a.get("status") in {"kept", "passed"}]
candidates = [a for a in assets if a.get("status") == "candidate"]
include_candidates = sys.argv[2] == "1"
if not active and not (include_candidates and candidates):
    raise SystemExit(
        "ERROR: no kept/passed assets; set EXPERIENCE_INCLUDE_CANDIDATES=1 only for an explicit trial")
mode = "trial-including-candidates" if include_candidates else "active-assets-only"
print(f"experience assets ({mode}): active={len(active)} candidates={len(candidates)} total={len(assets)}")
PY

CONFIG="$CONFIG" \
MODEL="$MODEL" \
RUN_BASE="$RUN_BASE" \
TICKETS="$TICKETS" \
REPS="$REPS" \
REP_INDEX="$REP_INDEX" \
TEMPERATURE="$TEMPERATURE" \
SEEDS="$SEEDS" \
EXPERIENCE_ASSETS="$EXPERIENCE_ASSETS" \
EXPERIENCE_TOP_K="${EXPERIENCE_TOP_K:-3}" \
EXPERIENCE_INCLUDE_CANDIDATES="$EXPERIENCE_INCLUDE_CANDIDATES" \
EXPERIENCE_RETRIEVAL_MODE="$EXPERIENCE_RETRIEVAL_MODE" \
EXPERIENCE_ROUTE_POLICY="$EXPERIENCE_ROUTE_POLICY" \
bash scripts/run_w5_phase1_candidate.sh
