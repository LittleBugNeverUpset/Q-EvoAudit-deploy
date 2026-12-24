#!/usr/bin/env bash
# B2 external-teacher first run (prereg: docs/plans/W5-B2-Teacher-FirstRun-Prereg-v1.md).
# Sends ONLY the privacy-scanned 23-card de-identified projection to deepseek-v4-pro.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${DEEPSEEK_API_KEY:?DEEPSEEK_API_KEY is required}"
PYTHON_BIN=${PYTHON_BIN:-/home/littlebug/miniconda3/envs/Q-EvoAudit_env/bin/python}
export DEEPSEEK_TIMEOUT=${DEEPSEEK_TIMEOUT:-600}

D=data/experience/b2_teacher_v1
"$PYTHON_BIN" scripts/propose_experience_assets.py \
  --mode deepseek --model deepseek-v4-pro --think false \
  --cards "$D/b2_first_run_v1_cards.jsonl" \
  --out "$D/b2_first_run_v1_assets.jsonl" \
  --rejected-out "$D/b2_first_run_v1_rejected.jsonl" \
  --summary "$D/b2_first_run_v1_summary.json" \
  --existing-assets data/experience/w5_experience_assets_a5_batch3_27b.jsonl \
  --coverage-aware --max-assets 8 --max-clusters 12 --min-support 2 \
  --num-ctx 32768 --max-tokens 16384 \
  --round 1 --generation 1 --proposer-role b2_deepseek_r1
