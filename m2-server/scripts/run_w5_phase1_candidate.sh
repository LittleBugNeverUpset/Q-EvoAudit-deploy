#!/usr/bin/env bash
# Run one W5 Phase 1 candidate config twice on power120.
#
# Example:
#   CONFIG=data/w5_candidate_configs/a1_forced_evidence.json \
#   MODEL=qwen2.5-coder:14b RUN_BASE=m4_w5_d1_a1_forced_evidence_14b \
#   bash scripts/run_w5_phase1_candidate.sh
set -euo pipefail

CONFIG=${CONFIG:-data/w5_candidate_configs/a2_multi_hypothesis.json}
MODEL=${MODEL:-qwen2.5-coder:14b}
RUN_BASE=${RUN_BASE:?set RUN_BASE to the frozen candidate run directory name}
TICKETS=${TICKETS:-data/tickets_w4_power120.jsonl}
REPS=${REPS:-2}
REP_INDEX=${REP_INDEX:-}
TEMPERATURE=${TEMPERATURE:-0.0}
SEEDS=${SEEDS:-}
BASE_URL=${BASE_URL:-http://localhost:11434}
EXPERIENCE_ASSETS=${EXPERIENCE_ASSETS:-}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
EXPERIENCE_INCLUDE_CANDIDATES=${EXPERIENCE_INCLUDE_CANDIDATES:-0}
EXPERIENCE_RETRIEVAL_MODE=${EXPERIENCE_RETRIEVAL_MODE:-}
EXPERIENCE_ROUTE_POLICY=${EXPERIENCE_ROUTE_POLICY:-}
FORCED_DIAGNOSTIC_TOOL=${FORCED_DIAGNOSTIC_TOOL:-none}

# The frozen W5 protocol uses think=auto for 14B and think=false for 27B.
if [ -z "${THINK:-}" ]; then
  case "$MODEL" in
    *27B*|*27b*) THINK=false ;;
    *) THINK=auto ;;
  esac
fi
case "$MODEL" in
  *27B*|*27b*)
    if [ "$THINK" != "false" ]; then
      echo "ERROR: 27B W5 runs require THINK=false (got $THINK)" >&2
      exit 1
    fi
    ;;
  *)
    if [ "$THINK" != "auto" ]; then
      echo "ERROR: 14B W5 runs require THINK=auto (got $THINK)" >&2
      exit 1
    fi
    ;;
esac
export THINK

echo "== model=$MODEL think=$THINK config=$CONFIG seeds=${SEEDS:-none}"

CONFIG="$CONFIG" \
TICKETS="$TICKETS" \
RUN_BASE="$RUN_BASE" \
REPS="$REPS" \
REP_INDEX="$REP_INDEX" \
TEMPERATURE="$TEMPERATURE" \
SEEDS="$SEEDS" \
MODEL="$MODEL" \
BASE_URL="$BASE_URL" \
EXPERIENCE_ASSETS="$EXPERIENCE_ASSETS" \
EXPERIENCE_TOP_K="$EXPERIENCE_TOP_K" \
EXPERIENCE_INCLUDE_CANDIDATES="$EXPERIENCE_INCLUDE_CANDIDATES" \
EXPERIENCE_RETRIEVAL_MODE="$EXPERIENCE_RETRIEVAL_MODE" \
EXPERIENCE_ROUTE_POLICY="$EXPERIENCE_ROUTE_POLICY" \
FORCED_DIAGNOSTIC_TOOL="$FORCED_DIAGNOSTIC_TOOL" \
bash scripts/run_s0_candidate.sh
