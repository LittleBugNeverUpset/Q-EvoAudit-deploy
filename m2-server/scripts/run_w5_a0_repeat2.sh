#!/usr/bin/env bash
# Run the second repeat of the frozen W5 corrected baseline on power120.
set -euo pipefail

REP=${REP:-2}
BASE_URL=${BASE_URL:-http://localhost:11434}
TICKETS=${TICKETS:-data/tickets_w4_power120.jsonl}
LIMIT=${LIMIT:-0}
MODEL_14B=${MODEL_14B:-qwen2.5-coder:14b}
MODEL_27B=${MODEL_27B:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
RUN_14B=${RUN_14B:-m4_w5_corrected_baseline_14b_nokb_rep${REP}}
RUN_27B=${RUN_27B:-m4_w5_corrected_baseline_27b_nokb_rep${REP}}

echo "== W5 A0 repeat $REP: $RUN_14B"
RUN="$RUN_14B" \
TICKETS="$TICKETS" \
LIMIT="$LIMIT" \
MODEL="$MODEL_14B" \
BASE_URL="$BASE_URL" \
NUM_CTX=8192 MAX_TOKENS=4096 THINK=auto \
bash scripts/run_s0_smoke.sh

echo "== W5 A0 repeat $REP: $RUN_27B"
RUN="$RUN_27B" \
TICKETS="$TICKETS" \
LIMIT="$LIMIT" \
MODEL="$MODEL_27B" \
BASE_URL="$BASE_URL" \
NUM_CTX=8192 MAX_TOKENS=4096 THINK=false \
bash scripts/run_s0_smoke.sh
