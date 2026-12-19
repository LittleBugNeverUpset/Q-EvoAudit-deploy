#!/usr/bin/env bash
# Run the W5 large-model upper-bound test with DeepSeek API.
set -euo pipefail

: "${DEEPSEEK_API_KEY:?DEEPSEEK_API_KEY is required}"

MODEL=${MODEL:-deepseek-v4-pro}
BASE_URL=${BASE_URL:-https://api.deepseek.com}
TICKETS=${TICKETS:-data/tickets_w4_power120.jsonl}
REPO_ROOT=${REPO_ROOT:-repos}
LIMIT=${LIMIT:-0}
RUN=${RUN:-m4_w5_upperbound_deepseek_v4pro}
OUT=${OUT:-../results/$RUN/results.jsonl}
MAX_TOKENS=${MAX_TOKENS:-4096}
DEEPSEEK_THINKING=${DEEPSEEK_THINKING:-enabled}
DEEPSEEK_REASONING_EFFORT=${DEEPSEEK_REASONING_EFFORT:-high}
DEEPSEEK_TIMEOUT=${DEEPSEEK_TIMEOUT:-180}
PYTHON_BIN=${PYTHON_BIN:-python}
export DEEPSEEK_THINKING DEEPSEEK_REASONING_EFFORT DEEPSEEK_TIMEOUT

RUN_DIR=$(dirname "$OUT")
mkdir -p "$RUN_DIR"

{
  echo "date: $(date -Is)"
  echo "host: $(hostname)"
  echo "model: $MODEL"
  echo "backend: deepseek"
  echo "base_url: $BASE_URL"
  echo "tickets: $TICKETS"
  echo "repo_root: $REPO_ROOT"
  echo "limit: $LIMIT"
  echo "max_tokens: $MAX_TOKENS"
  echo "thinking: $DEEPSEEK_THINKING"
  echo "reasoning_effort: $DEEPSEEK_REASONING_EFFORT"
  echo "knowledge_base: none"
  echo "scaffold_config: none"
} > "$RUN_DIR/meta.txt"

ARGS=(--tickets "$TICKETS" --repo-root "$REPO_ROOT" --out "$OUT"
      --backend deepseek --base-url "$BASE_URL" --model "$MODEL"
      --limit "$LIMIT" --num-ctx 8192 --max-tokens "$MAX_TOKENS")

"$PYTHON_BIN" -m m2agent.s0_cli "${ARGS[@]}" | tee "$RUN_DIR/summary.json"
echo "run dir: $RUN_DIR"
