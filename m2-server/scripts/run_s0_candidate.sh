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
REP_INDEX=${REP_INDEX:-}
TEMPERATURE=${TEMPERATURE:-0.0}
LIMIT=${LIMIT:-0}
SEEDS=${SEEDS:-}
EXPERIENCE_ASSETS=${EXPERIENCE_ASSETS:-}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
EXPERIENCE_INCLUDE_CANDIDATES=${EXPERIENCE_INCLUDE_CANDIDATES:-0}
EXPERIENCE_RETRIEVAL_MODE=${EXPERIENCE_RETRIEVAL_MODE:-}
EXPERIENCE_ROUTE_POLICY=${EXPERIENCE_ROUTE_POLICY:-}
FORCED_DIAGNOSTIC_TOOL=${FORCED_DIAGNOSTIC_TOOL:-none}

SEED_VALUES=()
if [ -n "$SEEDS" ]; then
  IFS=',' read -r -a SEED_VALUES <<< "$SEEDS"
  if [ "${#SEED_VALUES[@]}" -ne "$REPS" ]; then
    echo "ERROR: SEEDS count (${#SEED_VALUES[@]}) must equal REPS ($REPS)" >&2
    exit 1
  fi
  for seed in "${SEED_VALUES[@]}"; do
    if [[ ! "$seed" =~ ^-?[0-9]+$ ]]; then
      echo "ERROR: invalid seed '$seed'" >&2
      exit 1
    fi
  done
fi

if [ -n "$REP_INDEX" ]; then
  if ! [[ "$REP_INDEX" =~ ^[0-9]+$ ]] || [ "$REP_INDEX" -lt 1 ] || [ "$REP_INDEX" -gt "$REPS" ]; then
    echo "ERROR: REP_INDEX must be in 1..$REPS (got $REP_INDEX)" >&2
    exit 1
  fi
  REP_INDICES=("$REP_INDEX")
else
  REP_INDICES=()
  for rep in $(seq 1 "$REPS"); do REP_INDICES+=("$rep"); done
fi

for rep in "${REP_INDICES[@]}"; do
  seed="${SEED_VALUES[$((rep - 1))]:-}"
  echo "== $RUN_BASE rep$rep config=$CONFIG tickets=$TICKETS seed=${seed:-none} temperature=$TEMPERATURE"
  RUN="$RUN_BASE/rep$rep" SCAFFOLD_CONFIG="$CONFIG" TICKETS="$TICKETS" LIMIT="$LIMIT" \
    SEED="$seed" TEMPERATURE="$TEMPERATURE" \
    EXPERIENCE_ASSETS="$EXPERIENCE_ASSETS" EXPERIENCE_TOP_K="$EXPERIENCE_TOP_K" \
    EXPERIENCE_INCLUDE_CANDIDATES="$EXPERIENCE_INCLUDE_CANDIDATES" \
    EXPERIENCE_RETRIEVAL_MODE="$EXPERIENCE_RETRIEVAL_MODE" \
    EXPERIENCE_ROUTE_POLICY="$EXPERIENCE_ROUTE_POLICY" \
    FORCED_DIAGNOSTIC_TOOL="$FORCED_DIAGNOSTIC_TOOL" \
    bash scripts/run_s0_smoke.sh
done
