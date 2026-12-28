#!/usr/bin/env bash
# Run the 566-ticket / 23-repo seen_expansion v3 A0 baseline (two seeds).
# Adds frozen exp_targeted_02 (100 tickets) to the v2 pool; same 23 pinned repos.
set -euo pipefail

cd "$(dirname "$0")/.."

CONFIG=${CONFIG:-data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json}
MODEL=${MODEL:-modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest}
RUN_BASE=${RUN_BASE:-m4_w5_rsi_27b_a0_seen_expansion566_pqc_name_v1}
TICKETS=${TICKETS:-data/rsi_batches/seen_expansion_566.jsonl}
REGISTRY=${REGISTRY:-data/repos_seen_expansion_23_v3.yaml}
REPS=${REPS:-2}
SEEDS=${SEEDS:-11,22}

python scripts/fetch_repos.py --registry "$REGISTRY" --dest repos

CONFIG="$CONFIG" \
MODEL="$MODEL" \
RUN_BASE="$RUN_BASE" \
TICKETS="$TICKETS" \
REPS="$REPS" \
SEEDS="$SEEDS" \
bash scripts/run_w5_phase1_candidate.sh
