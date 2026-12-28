#!/usr/bin/env bash
# S0 minimal evidence-induction smoke (W4 D5.3).
# Runs 10 tickets by default; writes results to ../results/m4_w4_s0_smoke/.
set -euo pipefail

MODEL=${MODEL:-qwen2.5-coder:14b}
TICKETS=${TICKETS:-data/tickets_w4_dev.jsonl}
LIMIT=${LIMIT:-10}
RUN=${RUN:-m4_w4_s0_smoke}
BASE_URL=${BASE_URL:-http://localhost:11434}
CONSTRUCTOR_MODEL=${CONSTRUCTOR_MODEL:-}
SCAFFOLD_CONFIG=${SCAFFOLD_CONFIG:-}
NUM_CTX=${NUM_CTX:-8192}
MAX_TOKENS=${MAX_TOKENS:-4096}
THINK=${THINK:-auto}
SEED=${SEED:-}
TEMPERATURE=${TEMPERATURE:-0.0}
KNOWLEDGE_BASE=${KNOWLEDGE_BASE:-}
KNOWLEDGE_TOP_K=${KNOWLEDGE_TOP_K:-3}
KNOWLEDGE_KIND=${KNOWLEDGE_KIND:-any}
EXPERIENCE_ASSETS=${EXPERIENCE_ASSETS:-}
EXPERIENCE_TOP_K=${EXPERIENCE_TOP_K:-3}
EXPERIENCE_INCLUDE_CANDIDATES=${EXPERIENCE_INCLUDE_CANDIDATES:-0}
EXPERIENCE_RETRIEVAL_MODE=${EXPERIENCE_RETRIEVAL_MODE:-}
EXPERIENCE_ROUTE_POLICY=${EXPERIENCE_ROUTE_POLICY:-}
FORCED_DIAGNOSTIC_TOOL=${FORCED_DIAGNOSTIC_TOOL:-none}
OUT=${OUT:-../results/$RUN/results.jsonl}
RUN_DIR=$(dirname "$OUT")
mkdir -p "$RUN_DIR"

{
  echo "date: $(date -Is)"
  echo "host: $(hostname)"
  echo "model: $MODEL"
  echo "constructor_model: ${CONSTRUCTOR_MODEL:-deterministic}"
  echo "tickets: $TICKETS"
  echo "limit: $LIMIT"
  echo "scaffold_config: ${SCAFFOLD_CONFIG:-none}"
  echo "num_ctx: $NUM_CTX"
  echo "max_tokens: $MAX_TOKENS"
  echo "think: $THINK"
  echo "seed: ${SEED:-none}"
  echo "temperature: $TEMPERATURE"
  echo "knowledge_base: ${KNOWLEDGE_BASE:-none}"
  echo "knowledge_top_k: $KNOWLEDGE_TOP_K"
  echo "knowledge_kind: $KNOWLEDGE_KIND"
  if [ -n "$KNOWLEDGE_BASE" ] && [ -f "$KNOWLEDGE_BASE" ]; then
    echo "knowledge_base_sha256: $(sha256sum "$KNOWLEDGE_BASE" | cut -d' ' -f1)"
  fi
  echo "experience_assets: ${EXPERIENCE_ASSETS:-none}"
  echo "experience_top_k: $EXPERIENCE_TOP_K"
  echo "experience_include_candidates: $EXPERIENCE_INCLUDE_CANDIDATES"
  echo "experience_retrieval_mode: ${EXPERIENCE_RETRIEVAL_MODE:-config/default}"
  echo "experience_route_policy: ${EXPERIENCE_ROUTE_POLICY:-config/default}"
  echo "forced_diagnostic_tool: $FORCED_DIAGNOSTIC_TOOL"
  if [ -n "$EXPERIENCE_ASSETS" ] && [ -f "$EXPERIENCE_ASSETS" ]; then
    echo "experience_assets_sha256: $(sha256sum "$EXPERIENCE_ASSETS" | cut -d' ' -f1)"
  fi
  echo "backend: ollama"
} > "$RUN_DIR/meta.txt"

ARGS=(--tickets "$TICKETS" --repo-root repos --out "$OUT"
      --backend ollama --base-url "$BASE_URL" --model "$MODEL"
      --limit "$LIMIT" --num-ctx "$NUM_CTX" \
      --max-tokens "$MAX_TOKENS" --think "$THINK" --temperature "$TEMPERATURE")
if [ -n "$SEED" ]; then
  ARGS+=(--seed "$SEED")
fi
if [ -n "$SCAFFOLD_CONFIG" ]; then
  ARGS+=(--scaffold-config "$SCAFFOLD_CONFIG")
fi
if [ -n "$CONSTRUCTOR_MODEL" ]; then
  ARGS+=(--constructor-model "$CONSTRUCTOR_MODEL")
fi
if [ -n "$KNOWLEDGE_BASE" ]; then
  ARGS+=(--knowledge-base "$KNOWLEDGE_BASE" --knowledge-top-k "$KNOWLEDGE_TOP_K" --knowledge-kind "$KNOWLEDGE_KIND")
fi
if [ -n "$EXPERIENCE_ASSETS" ]; then
  ARGS+=(--experience-assets "$EXPERIENCE_ASSETS" --experience-top-k "$EXPERIENCE_TOP_K")
  if [ -n "$EXPERIENCE_RETRIEVAL_MODE" ]; then
    ARGS+=(--experience-retrieval-mode "$EXPERIENCE_RETRIEVAL_MODE")
  fi
  if [ -n "$EXPERIENCE_ROUTE_POLICY" ]; then
    ARGS+=(--experience-route-policy "$EXPERIENCE_ROUTE_POLICY")
  fi
  if [ "$EXPERIENCE_INCLUDE_CANDIDATES" = "1" ]; then
    ARGS+=(--experience-include-candidates)
  fi
fi
if [ "$FORCED_DIAGNOSTIC_TOOL" != "none" ]; then
  ARGS+=(--forced-diagnostic-tool "$FORCED_DIAGNOSTIC_TOOL")
fi

python -m m2agent.s0_cli "${ARGS[@]}" | tee "$RUN_DIR/summary.json"
echo "run dir: $RUN_DIR"
