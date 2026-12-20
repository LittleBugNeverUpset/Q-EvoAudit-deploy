#!/usr/bin/env python3
"""Build de-identified failure cards from cumulative seen RSI scan batches."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience_evolution import (  # noqa: E402
    build_failure_cards,
    read_jsonl,
    select_seen_tickets,
    sha256_file,
    stream_jsonl_for_ids,
    write_jsonl,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--through-batch", default="batch1")
    ap.add_argument("--source-model", default="same_policy")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", default=None)
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    tickets_path = Path(args.tickets)
    labels_path = Path(args.labels)
    results_path = Path(args.results)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tickets = read_jsonl(tickets_path)
    _, selected_ids, _, _ = select_seen_tickets(
        tickets, manifest, args.through_batch)
    allowed = set(selected_ids)
    labels = stream_jsonl_for_ids(labels_path, allowed)
    rows = stream_jsonl_for_ids(results_path, allowed)
    cards, card_summary = build_failure_cards(
        rows, tickets, labels, manifest,
        through_batch=args.through_batch,
        source_model=args.source_model,
    )
    write_jsonl(args.out, cards)
    summary = {
        "version": "w5-rsi-failure-cards-v1",
        "inputs": {
            "manifest": {"path": str(manifest_path), "sha256": sha256_file(manifest_path)},
            "tickets": {"path": str(tickets_path), "sha256": sha256_file(tickets_path)},
            "labels": {"path": str(labels_path), "sha256": sha256_file(labels_path)},
            "results": {"path": str(results_path), "sha256": sha256_file(results_path)},
        },
        "source_model_role": args.source_model,
        "out": {"path": str(args.out), "sha256": sha256_file(args.out)},
        **card_summary,
    }
    if args.summary:
        target = Path(args.summary)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
