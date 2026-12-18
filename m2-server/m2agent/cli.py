"""CLI: run the M2 agent over a JSONL file of tickets.

Example (vLLM on the same host):

    python -m m2agent.cli \
      --tickets data/tickets_sample.jsonl \
      --repo-root repos \
      --out traces.jsonl \
      --backend openai \
      --base-url http://localhost:8000/v1 \
      --model Qwen/Qwen2.5-Coder-7B-Instruct \
      --limit 1

The output is one Trace JSON object per line (append-only). Re-running appends;
use a fresh --out file per experiment.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from .cards import load_library
from .models import ModelError, OllamaModel, OpenAICompatModel
from .policies import load_library as load_policies
from .runner import PROMPT_VERSION, run_ticket, save_trace


def build_model(args):
    if args.backend == "ollama":
        return OllamaModel(
            base_url=args.base_url or "http://localhost:11434",
            model=args.model,
            temperature=args.temperature,
            max_tokens=args.max_tokens,
            timeout=args.timeout,
            model_hash=args.model_hash,
            quant=args.model_quant,
        )
    return OpenAICompatModel(
        base_url=args.base_url or "http://localhost:8000/v1",
        model=args.model,
        api_key=args.api_key,
        temperature=args.temperature,
        max_tokens=args.max_tokens,
        timeout=args.timeout,
        json_mode=args.json_mode,
        model_hash=args.model_hash,
        quant=args.model_quant,
    )


def load_tickets(path: Path) -> list[dict]:
    tickets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            tickets.append(json.loads(line))
    return tickets


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the M2 agent over tickets")
    ap.add_argument("--tickets", required=True, help="JSONL file of Ticket objects")
    ap.add_argument("--repo-root", required=True, help="directory containing <repo_id>/ checkouts")
    ap.add_argument("--out", required=True, help="output Trace JSONL (append)")
    ap.add_argument("--backend", choices=["openai", "ollama"], default="openai")
    ap.add_argument("--base-url", help="default: http://localhost:8000/v1 (openai) / http://localhost:11434 (ollama)")
    ap.add_argument("--model", default="Qwen/Qwen2.5-Coder-7B-Instruct")
    ap.add_argument("--api-key", default="EMPTY")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--max-tokens", type=int, default=2048)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--json-mode", choices=["schema", "object", "none"], default="schema")
    ap.add_argument("--max-tool-steps", type=int, default=4)
    ap.add_argument("--verifier-retries", type=int, default=1)
    ap.add_argument("--prompt-version", default=PROMPT_VERSION)
    ap.add_argument("--model-hash", default=None)
    ap.add_argument("--model-quant", default=None)
    ap.add_argument("--cards", default="data/experience_cards.jsonl",
                    help="experience-card Artifact JSONL (default: data/experience_cards.jsonl)")
    ap.add_argument("--playbooks", default="data/playbooks.jsonl",
                    help="playbook Artifact JSONL (default: data/playbooks.jsonl)")
    ap.add_argument("--no-cards", action="store_true", help="disable cards/playbooks (R0 behavior)")
    ap.add_argument("--policies", default="data/policies.jsonl",
                    help="policy Artifact JSONL (default: data/policies.jsonl)")
    ap.add_argument("--no-policy", action="store_true", help="disable deterministic policy guard")
    ap.add_argument("--limit", type=int, default=0, help="run only the first N tickets")
    args = ap.parse_args(argv)

    tickets = load_tickets(Path(args.tickets))
    if args.limit:
        tickets = tickets[: args.limit]

    model = build_model(args)
    repo_root = Path(args.repo_root)
    cards = [] if args.no_cards else load_library(args.cards)
    playbooks = [] if args.no_cards else load_library(args.playbooks)
    policies = [] if args.no_policy else load_policies(args.policies)
    counts: Counter = Counter()
    errors: list[dict] = []
    started = time.monotonic()

    for i, ticket in enumerate(tickets, start=1):
        repo = repo_root / ticket["repo_id"]
        if not repo.is_dir():
            counts["skipped_missing_repo"] += 1
            print(f"[{i}/{len(tickets)}] skip {ticket['ticket_id']}: {repo} missing", file=sys.stderr)
            continue
        try:
            trace = run_ticket(
                ticket,
                repo,
                model,
                max_tool_steps=args.max_tool_steps,
                verifier_retries=args.verifier_retries,
                prompt_version=args.prompt_version,
                cards=cards,
                playbooks=playbooks,
                policies=policies,
            )
        except (ModelError, RuntimeError, OSError) as exc:
            counts["error"] += 1
            errors.append({"ticket_id": ticket["ticket_id"], "error": str(exc)})
            print(f"[{i}/{len(tickets)}] error {ticket['ticket_id']}: {exc}", file=sys.stderr)
            continue
        save_trace(trace, args.out)
        counts[trace.outcome.value] += 1
        counts[f"verifier_{trace.verifier.status.value}"] += 1
        print(
            f"[{i}/{len(tickets)}] {ticket['ticket_id']} {trace.outcome.value} "
            f"resolved={trace.output.resolution.value} steps={len(trace.steps)}",
            file=sys.stderr,
        )

    summary = {
        "tickets": len(tickets),
        "outcomes": dict(counts),
        "errors": errors,
        "elapsed_s": round(time.monotonic() - started, 2),
        "out": args.out,
        "prompt_version": args.prompt_version,
        "cards_loaded": len([c for c in cards if c.get("status") == "passed"]),
        "playbooks_loaded": len([p for p in playbooks if p.get("status") == "passed"]),
        "policies_loaded": len([p for p in policies if p.get("status") == "passed"]),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
