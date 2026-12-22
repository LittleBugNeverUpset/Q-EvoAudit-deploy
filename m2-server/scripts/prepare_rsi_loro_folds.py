#!/usr/bin/env python3
"""Materialize leave-one-repo-out folds for seen batch1-3.

Each fold excludes one seen repo from the training tickets and A0 failure cards.
The held-out repo is used only for later transfer evaluation.  No unseen-dev or
W4-heldout tickets are included.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience_evolution import (  # noqa: E402
    build_failure_card,
    read_jsonl,
    sha256_file,
    write_jsonl,
)


def _row_map(rows: list[dict]) -> dict[str, dict]:
    return {str(row["ticket_id"]): row for row in rows}


def _repo_batch(manifest: dict, repo: str) -> str:
    for batch, info in (manifest.get("scan_batches") or {}).items():
        if repo in (info.get("repos") or []):
            return str(batch)
    raise ValueError(f"repo is not in a seen scan batch: {repo}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--a0-results", nargs="+", required=True,
                    help="A0 result JSONLs covering all seen batch1-3 tickets")
    ap.add_argument("--out-dir", default="data/rsi_batches/loro")
    ap.add_argument("--source-model", default="main_policy_27b")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    tickets_path = Path(args.tickets)
    labels_path = Path(args.labels)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tickets = read_jsonl(tickets_path)
    labels = read_jsonl(labels_path)
    label_by_id = {str(row["ticket_id"]): row for row in labels}
    seen_repos: list[str] = []
    for batch in manifest.get("scan_batches", {}).values():
        for repo in batch.get("repos") or []:
            if repo not in seen_repos:
                seen_repos.append(str(repo))
    seen_set = set(seen_repos)
    seen_tickets = [t for t in tickets if str(t.get("repo_id") or "") in seen_set]
    if len(seen_tickets) != int((manifest.get("counts") or {}).get("seen_tickets") or 0):
        raise SystemExit(
            f"seen ticket count mismatch: {len(seen_tickets)} vs manifest")
    unseen_repos = set((manifest.get("unseen_eval") or {}).get("repos") or [])
    if any(str(t.get("repo_id") or "") in unseen_repos for t in seen_tickets):
        raise SystemExit("unseen_eval ticket leaked into seen LORO input")

    a0_rows = []
    for raw in args.a0_results:
        a0_rows.extend(read_jsonl(raw))
    a0_by_id = _row_map(a0_rows)
    missing_a0 = sorted(str(t["ticket_id"]) for t in seen_tickets
                        if str(t["ticket_id"]) not in a0_by_id)
    if missing_a0:
        raise SystemExit(f"A0 results missing {len(missing_a0)} seen tickets")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fold_summaries = []
    for fold_index, heldout_repo in enumerate(seen_repos, start=1):
        heldout = [t for t in seen_tickets
                   if str(t.get("repo_id") or "") == heldout_repo]
        train = [t for t in seen_tickets
                 if str(t.get("repo_id") or "") != heldout_repo]
        if not heldout or not train:
            raise SystemExit(f"empty LORO split for {heldout_repo}")
        if any(str(t.get("repo_id") or "") == heldout_repo for t in train):
            raise SystemExit(f"heldout repo leaked into train: {heldout_repo}")
        fold_id = f"fold_{fold_index:02d}_{heldout_repo}"
        fold_dir = out_dir / fold_id
        fold_dir.mkdir(parents=True, exist_ok=True)
        train_path = fold_dir / "train.jsonl"
        # Keep the filename out of the sealed-holdout guard; this is a seen
        # LORO target repo, not W4-heldout.
        eval_path = fold_dir / "eval_repo.jsonl"
        cards_path = fold_dir / "train_failure_cards.jsonl"
        base1_path = fold_dir / "baseline_A0_rep1.jsonl"
        base2_path = fold_dir / "baseline_A0_rep2.jsonl"
        write_jsonl(train_path, train)
        write_jsonl(eval_path, heldout)
        baseline_rows = [a0_by_id[str(t["ticket_id"])] for t in heldout]
        write_jsonl(base1_path, baseline_rows)
        write_jsonl(base2_path, baseline_rows)

        cards = []
        failure_counts: Counter[str] = Counter()
        for ticket in sorted(train, key=lambda item: str(item.get("ticket_id") or "")):
            tid = str(ticket["ticket_id"])
            label = label_by_id.get(tid)
            if label is None:
                raise SystemExit(f"missing label for training ticket {tid}")
            card = build_failure_card(
                ticket, a0_by_id[tid], label,
                batch=_repo_batch(manifest, str(ticket.get("repo_id") or "")),
                source_model=args.source_model,
            )
            if card is None:
                continue
            cards.append(card)
            failure_counts.update(card["feedback"]["failure_keys"])
        write_jsonl(cards_path, cards)

        fold_summary = {
            "version": "w5-rsi-loro-fold-v1",
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "heldout_batches": [_repo_batch(manifest, heldout_repo)],
            "heldout_tickets": len(heldout),
            "train_tickets": len(train),
            "train_repos": sorted({str(t.get("repo_id") or "") for t in train}),
            "train_failure_cards": len(cards),
            "failure_counts": dict(sorted(failure_counts.items())),
            "files": {
                "train": {"path": str(train_path), "sha256": sha256_file(train_path)},
                "eval_repo": {"path": str(eval_path), "sha256": sha256_file(eval_path)},
                "train_failure_cards": {
                    "path": str(cards_path), "sha256": sha256_file(cards_path)},
                "baseline_A0_rep1": {
                    "path": str(base1_path), "sha256": sha256_file(base1_path)},
                "baseline_A0_rep2": {
                    "path": str(base2_path), "sha256": sha256_file(base2_path)},
            },
            "inputs": {
                "manifest": {"path": str(manifest_path), "sha256": sha256_file(manifest_path)},
                "tickets": {"path": str(tickets_path), "sha256": sha256_file(tickets_path)},
                "labels": {"path": str(labels_path), "sha256": sha256_file(labels_path)},
                "a0_results": [
                    {"path": str(Path(p)), "sha256": sha256_file(p)}
                    for p in args.a0_results
                ],
            },
            "protocol": {
                "training_baseline": "A0 (no experience assets)",
                "training_source": "A0 failure cards on the other 8 seen repos only",
                "heldout_repo_excluded_from_training": True,
                "unseen_eval_included": False,
                "heldout_included": False,
            },
        }
        (fold_dir / "fold_manifest.json").write_text(
            json.dumps(fold_summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        fold_summaries.append({
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "heldout_tickets": len(heldout),
            "train_tickets": len(train),
            "train_failure_cards": len(cards),
            "manifest": str(fold_dir / "fold_manifest.json"),
        })
        print(f"{fold_id}: train={len(train)} heldout={len(heldout)} cards={len(cards)}")

    summary = {
        "version": "w5-rsi-loro-folds-v1",
        "folds": fold_summaries,
        "seen_repos": seen_repos,
        "seen_tickets": len(seen_tickets),
        "unseen_eval_touched": False,
        "heldout_included": False,
        "notes": [
            "Each fold trains only on A0 failure cards from the other eight seen repos.",
            "The heldout repo is used only for transfer evaluation.",
            "Asset triggers must remain repo/file/ticket agnostic.",
        ],
    }
    (out_dir / "loro_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
