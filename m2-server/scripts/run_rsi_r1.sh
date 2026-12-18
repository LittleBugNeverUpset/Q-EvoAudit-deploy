#!/usr/bin/env bash
# M4 W2 Round-1 runner on the RSI-heldout split (python-jose + jjwt).
#
#   VARIANT=r1_all     m2.v5 + cards + playbooks      (default)
#   VARIANT=r1_card    m2.v5 + cards only
#   VARIANT=r1_nogate  m2.v5 + pending (not admitted) assets are ignored by the
#                      client, so this is equivalent to r0_v5; kept for naming
#   VARIANT=r0_v5      m2.v5 prompt, no assets        (prompt ablation)
#
# Example:
#   VARIANT=r1_all MODEL=qwen2.5-coder:14b BACKEND=ollama \
#   BASE_URL=http://localhost:11434 bash scripts/run_rsi_r1.sh
set -euo pipefail

VARIANT=${VARIANT:-r1_all}
MODEL=${MODEL:-qwen2.5-coder:14b}
BACKEND=${BACKEND:-ollama}
TICKETS=${TICKETS:-data/tickets_rsi_heldout.jsonl}
MAX_TOOL_STEPS=${MAX_TOOL_STEPS:-6}
CARDS=${CARDS:-data/experience_cards.jsonl}
PLAYBOOKS=${PLAYBOOKS:-data/playbooks.jsonl}
NO_CARDS=${NO_CARDS:-0}

if [ "$BACKEND" = "ollama" ]; then
  BASE_URL=${BASE_URL:-http://localhost:11434}
else
  BASE_URL=${BASE_URL:-http://localhost:8000/v1}
fi

case "$VARIANT" in
  r1_all)   OUT_RUN=${RUN:-m4_r1_all} ;;
  r1_card)  OUT_RUN=${RUN:-m4_r1_card}; PLAYBOOKS=data/_no_playbooks.jsonl ;;
  r1_nogate) OUT_RUN=${RUN:-m4_r1_nogate}; CARDS=data/_no_cards.jsonl; PLAYBOOKS=data/_no_playbooks.jsonl ;;
  r0_v5)    OUT_RUN=${RUN:-m4_r0_v5}; NO_CARDS=1 ;;
  *) echo "unknown VARIANT=$VARIANT (r1_all|r1_card|r1_nogate|r0_v5)" >&2; exit 2 ;;
esac

export RUN="$OUT_RUN"
export TICKETS MODEL BACKEND BASE_URL MAX_TOOL_STEPS CARDS PLAYBOOKS NO_CARDS
export PROMPT_VERSION=${PROMPT_VERSION:-m2.v5}

echo "variant=$VARIANT run=$RUN model=$MODEL tickets=$TICKETS"
bash scripts/run_batch.sh
