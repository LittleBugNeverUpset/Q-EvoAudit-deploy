#!/usr/bin/env bash
# Run one scaffold candidate config on its domain tickets, N repeats.
# Usage:
#   CONFIG=data/w4_candidate_configs/scaffold_s0_crypto_error_jwt.json \
#   TICKETS=data/tickets_w4_smoke40_jwt.jsonl \
#   RUN_BASE=m4_w4_d65_s0_crypto_jwt bash scripts/run_s0_candidate.sh
set -euo pipefail

CONFIG=${CONFIG:?set CONFIG to a resolved scaffold JSON}
TICKETS=${TICKETS:?set TICKETS to a domain ticket JSONL}
RUN_BASE=${RUN_BASE:-m4_w4_d65_candidate}
REPS=${REPS:-2}
LIMIT=${LIMIT:-0}

for rep in $(seq 1 "$REPS"); do
  echo "== $RUN_BASE rep$rep config=$CONFIG tickets=$TICKETS"
  RUN="$RUN_BASE/rep$rep" SCAFFOLD_CONFIG="$CONFIG" TICKETS="$TICKETS" LIMIT="$LIMIT" \
    bash scripts/run_s0_smoke.sh
done
