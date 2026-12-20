#!/usr/bin/env python3
"""Materialize cumulative seen-scan ticket batches from the frozen RSI split."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience_evolution import (  # noqa: E402
    read_jsonl,
    select_scan_batches,
    sha256_file,
    unseen_eval_ticket_ids,
    write_jsonl,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--out-dir", default="data/rsi_batches")
    ap.add_argument("--include-unseen-eval", action="store_true",
                    help="also write the fixed unseen-dev evaluation ticket list")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    tickets_path = Path(args.tickets)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tickets = read_jsonl(tickets_path)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    batch_names = list((manifest.get("scan_batches") or {}).keys())
    written: dict[str, dict] = {}
    for index, through in enumerate(batch_names, 1):
        names, repos = select_scan_batches(manifest, through)
        rows = [ticket for ticket in tickets
                if str(ticket.get("repo_id") or "") in repos]
        expected = sum(int(manifest["scan_batches"][name].get("tickets") or 0)
                       for name in names)
        if len(rows) != expected:
            raise SystemExit(
                f"{through}: expected {expected} tickets, found {len(rows)}")
        name = "batch1" if index == 1 else "batch1_" + "_".join(
            str(step) for step in range(2, index + 1))
        target = out_dir / f"{name}.jsonl"
        write_jsonl(target, rows)
        written[name] = {"path": str(target), "tickets": len(rows),
                         "sha256": sha256_file(target), "through_batch": through}

    if args.include_unseen_eval:
        unseen_ids = set(unseen_eval_ticket_ids(tickets, manifest))
        rows = [ticket for ticket in tickets
                if str(ticket.get("ticket_id") or "") in unseen_ids]
        target = out_dir / "unseen_eval.jsonl"
        write_jsonl(target, rows)
        written["unseen_eval"] = {"path": str(target), "tickets": len(rows),
                                  "sha256": sha256_file(target),
                                  "role": "fixed measurement only"}

    summary = {
        "version": "w5-rsi-batches-v1",
        "manifest": {"path": str(manifest_path), "sha256": sha256_file(manifest_path)},
        "tickets": {"path": str(tickets_path), "sha256": sha256_file(tickets_path)},
        "written": written,
        "heldout_included": False,
    }
    manifest_out = out_dir / "manifest.json"
    manifest_out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
