#!/usr/bin/env bash
# Batch run. Outputs go to ../results/<RUN>/ by default (separate from code).
#
#   RUN=pilot2 TICKETS=data/tickets_dev.jsonl LIMIT=20 MAX_TOOL_STEPS=6 \
#   MODEL=Qwen/Qwen2.5-Coder-14B-Instruct-AWQ bash scripts/run_batch.sh
set -euo pipefail

REPO_ROOT=${REPO_ROOT:-repos}
TICKETS=${TICKETS:-data/tickets_dev.jsonl}
RUN=${RUN:-run_$(date +%Y%m%d_%H%M%S)}
RESULTS_DIR=${RESULTS_DIR:-../results}
OUT=${OUT:-$RESULTS_DIR/$RUN/traces.jsonl}
RUN_DIR=$(dirname "$OUT")
LIMIT=${LIMIT:-0}
BACKEND=${BACKEND:-openai}
BASE_URL=${BASE_URL:-http://localhost:8000/v1}
MODEL=${MODEL:-Qwen/Qwen2.5-Coder-14B-Instruct-AWQ}
JSON_MODE=${JSON_MODE:-schema}
MAX_TOOL_STEPS=${MAX_TOOL_STEPS:-4}
CARDS=${CARDS:-data/experience_cards.jsonl}
PLAYBOOKS=${PLAYBOOKS:-data/playbooks.jsonl}
POLICIES=${POLICIES:-data/policies.jsonl}
NO_CARDS=${NO_CARDS:-0}
NO_POLICY=${NO_POLICY:-0}

mkdir -p "$RUN_DIR"
META="$RUN_DIR/meta.txt"
SUMMARY="$RUN_DIR/summary.json"

{
  echo "date: $(date -Is)"
  echo "host: $(hostname)"
  echo "gpu: $(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>/dev/null | head -1 || echo unknown)"
  echo "model: $MODEL"
  echo "model_hash: ${MODEL_HASH:-unknown}"
  echo "model_quant: ${MODEL_QUANT:-unknown}"
  echo "backend: $BACKEND"
  echo "base_url: $BASE_URL"
  echo "tickets: $TICKETS"
  echo "limit: $LIMIT"
  echo "json_mode: $JSON_MODE"
  echo "max_tool_steps: $MAX_TOOL_STEPS"
  echo "prompt_version: ${PROMPT_VERSION:-m2.v5}"
  echo "cards: $CARDS (no_cards=$NO_CARDS)"
  echo "playbooks: $PLAYBOOKS"
  echo "policies: $POLICIES (no_policy=$NO_POLICY)"
  echo "git_commit: $(git -C .. rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "git_dirty_files: $(git -C .. status --porcelain 2>/dev/null | wc -l)"
} > "$META"

ARGS=(--tickets "$TICKETS" --repo-root "$REPO_ROOT" --out "$OUT"
      --backend "$BACKEND" --base-url "$BASE_URL" --model "$MODEL"
      --json-mode "$JSON_MODE" --max-tool-steps "$MAX_TOOL_STEPS"
      --prompt-version "${PROMPT_VERSION:-m2.v6}"
      --cards "$CARDS" --playbooks "$PLAYBOOKS" --policies "$POLICIES")
if [ -n "${MODEL_HASH:-}" ]; then ARGS+=(--model-hash "$MODEL_HASH"); fi
if [ -n "${MODEL_QUANT:-}" ]; then ARGS+=(--model-quant "$MODEL_QUANT"); fi
if [ "$NO_CARDS" = "1" ]; then ARGS+=(--no-cards); fi
if [ "$NO_POLICY" = "1" ]; then ARGS+=(--no-policy); fi
if [ "$LIMIT" != "0" ]; then ARGS+=(--limit "$LIMIT"); fi

python -m m2agent.cli "${ARGS[@]}" | tee "$SUMMARY"
echo "run dir: $RUN_DIR"
