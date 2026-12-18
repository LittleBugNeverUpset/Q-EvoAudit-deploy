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
BASE_URL=${BASE_URL:-http://localhost:11434}

CONFIG="$CONFIG" \
TICKETS="$TICKETS" \
RUN_BASE="$RUN_BASE" \
REPS="$REPS" \
MODEL="$MODEL" \
BASE_URL="$BASE_URL" \
bash scripts/run_s0_candidate.sh
