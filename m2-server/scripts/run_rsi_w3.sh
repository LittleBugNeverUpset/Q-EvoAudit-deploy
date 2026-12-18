#!/usr/bin/env bash
# W3 policy experiments (repo-disjoint dev/heldout).
#
#   VARIANT=w3_r0_dev         m2.v6, no cards, no policy   -> results/m4_w3_r0_dev
#   VARIANT=w3_r0_held        m2.v6, no cards, no policy   -> results/m4_w3_r0_held
#   VARIANT=w3_r1_held        m2.v6, frozen policy         -> results/m4_w3_r1_held
#   VARIANT=w3_prompt_card    m2.v5 + prompt-only card     -> results/m4_w3_prompt_card
#
# Example:
#   VARIANT=w3_r0_dev bash scripts/run_rsi_w3.sh
set -euo pipefail

VARIANT=${VARIANT:-w3_r0_dev}
MODEL=${MODEL:-qwen2.5-coder:14b}
BACKEND=${BACKEND:-ollama}
MAX_TOOL_STEPS=${MAX_TOOL_STEPS:-6}
POLICIES=${POLICIES:-data/policies.jsonl}

if [ "$BACKEND" = "ollama" ]; then
  BASE_URL=${BASE_URL:-http://localhost:11434}
else
  BASE_URL=${BASE_URL:-http://localhost:8000/v1}
fi

DEV_TICKETS=data/tickets_rsi_w3_dev.jsonl
HELD_TICKETS=data/tickets_rsi_w3_heldout.jsonl
NO_CARDS=1
NO_POLICY=1

case "$VARIANT" in
  w3_r0_dev)
    OUT_RUN=${RUN:-m4_w3_r0_dev}; TICKETS=$DEV_TICKETS; PROMPT_VERSION=m2.v6 ;;
  w3_r0_held)
    OUT_RUN=${RUN:-m4_w3_r0_held}; TICKETS=$HELD_TICKETS; PROMPT_VERSION=m2.v6 ;;
  w3_r1_held)
    OUT_RUN=${RUN:-m4_w3_r1_held}; TICKETS=$HELD_TICKETS; NO_POLICY=0; PROMPT_VERSION=m2.v6 ;;
  w3_prompt_card)
    OUT_RUN=${RUN:-m4_w3_prompt_card}; TICKETS=$HELD_TICKETS; NO_CARDS=0
    CARDS=data/experience_cards.jsonl; PLAYBOOKS=data/_no_playbooks.jsonl
    PROMPT_VERSION=m2.v5 ;;
  *)
    echo "unknown VARIANT=$VARIANT (w3_r0_dev|w3_r0_held|w3_r1_held|w3_prompt_card)" >&2
    exit 2 ;;
esac

export RUN="$OUT_RUN" TICKETS MODEL BACKEND BASE_URL MAX_TOOL_STEPS
export NO_CARDS NO_POLICY POLICIES PROMPT_VERSION
export CARDS=${CARDS:-data/_no_cards.jsonl}
export PLAYBOOKS=${PLAYBOOKS:-data/_no_playbooks.jsonl}

if [ "$VARIANT" = "w3_r1_held" ]; then
  if [ ! -f "$POLICIES" ]; then
    echo "missing $POLICIES; run policy_synth + w3_gate on W3-dev first" >&2
    exit 1
  fi
  if ! python - "$POLICIES" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
sys.exit(0 if any(row.get("status") == "passed" for row in rows) else 1)
PY
  then
    echo "no passed policy in $POLICIES; refusing to run w3_r1_held" >&2
    exit 1
  fi
fi

echo "variant=$VARIANT run=$RUN tickets=$TICKETS prompt=$PROMPT_VERSION"
echo "no_cards=$NO_CARDS no_policy=$NO_POLICY policies=$POLICIES"
bash scripts/run_batch.sh
