#!/usr/bin/env bash
# One-ticket smoke test against a local model server.
set -euo pipefail

REPO_ROOT=${REPO_ROOT:-repos}
OUT=${OUT:-../results/smoke/traces.jsonl}
BACKEND=${BACKEND:-openai}
BASE_URL=${BASE_URL:-http://localhost:8000/v1}
MODEL=${MODEL:-Qwen/Qwen2.5-Coder-7B-Instruct}
mkdir -p "$(dirname "$OUT")"

if [ ! -d "$REPO_ROOT/seed_pyjwt" ]; then
  echo "seed_pyjwt not found under $REPO_ROOT; run: python scripts/fetch_repos.py --only seed_pyjwt" >&2
  exit 2
fi

python -m m2agent.cli \
  --tickets data/tickets_sample.jsonl \
  --repo-root "$REPO_ROOT" \
  --out "$OUT" \
  --backend "$BACKEND" \
  --base-url "$BASE_URL" \
  --model "$MODEL" \
  --limit 1
