#!/usr/bin/env python3
"""Materialize repo-level leave-one-repo-out folds for a seen expansion pool.

The v1 default pool is analysis-only and contains the original seen 146 tickets
plus frozen exp_pilot_01 and exp_core_01 (386 tickets, 19 repos). The v2 pool
adds frozen exp_targeted_01 (466 tickets, 23 repos). Fixed unseen-dev 154,
W4-heldout 152, and test_v1 are never accepted here.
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


ALLOWED_SOURCES = {"w5_dev_seen146", "exp_pilot_01", "exp_core_01"}
ALLOWED_SOURCES_V2 = ALLOWED_SOURCES | {"exp_targeted_01"}
TICKET_FIELDS = (
    "ticket_id", "repo_id", "commit", "file", "line", "language",
    "difficulty", "l4_subtype", "source_rule_id", "candidate",
)


def _ticket_view(row: dict) -> dict:
    ticket = {field: row.get(field) for field in TICKET_FIELDS}
    ticket["split"] = "seen_expansion_loro"
    ticket["notes"] = f"seen_expansion_loro:{row.get('source_batch')}"
    return ticket


def _label_view(row: dict) -> dict:
    label = dict(row.get("label") or {})
    label["ticket_id"] = str(row["ticket_id"])
    return label


def _load_results(paths: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            raise SystemExit(f"A0 results not found: {path}")
        for row in read_jsonl(path):
            tid = str(row.get("ticket_id") or "")
            if not tid:
                raise SystemExit(f"{path}: row without ticket_id")
            if tid in out:
                raise SystemExit(f"duplicate A0 result for {tid} in {path}")
            out[tid] = row
    return out


def _validate_baseline(rows: dict[str, dict], expected: set[str],
                       tickets: dict[str, dict], label: str) -> None:
    missing = sorted(expected - set(rows))
    extra = sorted(set(rows) - expected)
    if missing or extra:
        raise SystemExit(
            f"{label}: baseline coverage mismatch; missing={len(missing)} "
            f"({missing[:5]}), extra={len(extra)} ({extra[:5]})")
    for tid in sorted(expected):
        actual_repo = str(rows[tid].get("repo_id") or "")
        expected_repo = str(tickets[tid].get("repo_id") or "")
        if actual_repo and actual_repo != expected_repo:
            raise SystemExit(
                f"{label}: repo mismatch for {tid}: {actual_repo} != {expected_repo}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pool", required=True,
                    help="seen_expansion_pool_v1.jsonl (386 rows, 19 repos)")
    ap.add_argument("--a0-rep1", nargs="+", required=True,
                    help="A0 result files for seed/repeat 1 covering all 386 tickets")
    ap.add_argument("--a0-rep2", nargs="+", required=True,
                    help="A0 result files for seed/repeat 2 covering all 386 tickets")
    ap.add_argument("--out-dir", default="data/rsi_batches/loro_seen_expansion_v1")
    ap.add_argument("--combined-tickets", default=None,
                    help="optional local path for the combined 386 ticket JSONL")
    ap.add_argument("--combined-labels", default=None,
                    help="optional local path for the combined 386 label JSONL")
    ap.add_argument("--source-model", default="main_policy_27b")
    ap.add_argument("--expected-tickets", type=int, default=386)
    ap.add_argument("--expected-repos", type=int, default=19)
    ap.add_argument("--allowed-sources", default=None,
                    help="comma-separated allowed source_batch values")
    ap.add_argument("--fold-version", default="seen-expansion-loro-fold-v1")
    ap.add_argument("--summary-version", default="seen-expansion-loro-folds-v1")
    args = ap.parse_args(argv)

    allowed_sources = (
        {s.strip() for s in args.allowed_sources.split(",") if s.strip()}
        if args.allowed_sources else ALLOWED_SOURCES
    )
    pool_path = Path(args.pool)
    pool = read_jsonl(pool_path)
    if len(pool) != args.expected_tickets:
        raise SystemExit(
            f"expected {args.expected_tickets} pool tickets, got {len(pool)}")
    pool_by_id = {str(row["ticket_id"]): row for row in pool}
    if len(pool_by_id) != len(pool):
        raise SystemExit("duplicate ticket_id in seen expansion pool")
    repos = sorted({str(row["repo_id"]) for row in pool})
    if len(repos) != args.expected_repos:
        raise SystemExit(
            f"expected {args.expected_repos} seen expansion repos, got {len(repos)}")
    sources = {str(row.get("source_batch") or "") for row in pool}
    if sources != allowed_sources:
        raise SystemExit(f"unexpected pool sources: {sorted(sources)}")

    tickets = {tid: _ticket_view(row) for tid, row in pool_by_id.items()}
    labels = {tid: _label_view(row) for tid, row in pool_by_id.items()}
    expected = set(tickets)
    rep1 = _load_results(args.a0_rep1)
    rep2 = _load_results(args.a0_rep2)
    _validate_baseline(rep1, expected, tickets, "A0 rep1")
    _validate_baseline(rep2, expected, tickets, "A0 rep2")

    if args.combined_tickets:
        write_jsonl(Path(args.combined_tickets), [tickets[tid] for tid in sorted(tickets)])
    if args.combined_labels:
        write_jsonl(Path(args.combined_labels), [labels[tid] for tid in sorted(labels)])

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fold_summaries = []
    for fold_index, heldout_repo in enumerate(repos, start=1):
        heldout = [tickets[tid] for tid in sorted(tickets)
                   if str(tickets[tid]["repo_id"]) == heldout_repo]
        train = [tickets[tid] for tid in sorted(tickets)
                 if str(tickets[tid]["repo_id"]) != heldout_repo]
        if not heldout or not train:
            raise SystemExit(f"empty LORO split for {heldout_repo}")
        if any(str(t.get("repo_id") or "") == heldout_repo for t in train):
            raise SystemExit(f"heldout repo leaked into train: {heldout_repo}")

        fold_id = f"fold_{fold_index:02d}_{heldout_repo}"
        fold_dir = out_dir / fold_id
        fold_dir.mkdir(parents=True, exist_ok=True)
        train_path = fold_dir / "train.jsonl"
        eval_path = fold_dir / "eval_repo.jsonl"
        cards_path = fold_dir / "train_failure_cards.jsonl"
        base1_path = fold_dir / "baseline_A0_rep1.jsonl"
        base2_path = fold_dir / "baseline_A0_rep2.jsonl"
        write_jsonl(train_path, train)
        write_jsonl(eval_path, heldout)
        write_jsonl(base1_path, [rep1[str(t["ticket_id"])] for t in heldout])
        write_jsonl(base2_path, [rep2[str(t["ticket_id"])] for t in heldout])

        cards = []
        failure_counts: Counter[str] = Counter()
        for ticket in train:
            tid = str(ticket["ticket_id"])
            card = build_failure_card(
                ticket, rep1[tid], labels[tid],
                batch=str(pool_by_id[tid].get("source_batch") or "seen_expansion"),
                source_model=args.source_model,
            )
            if card is None:
                continue
            cards.append(card)
            failure_counts.update(card["feedback"]["failure_keys"])
        write_jsonl(cards_path, cards)

        fold_summary = {
            "version": args.fold_version,
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "heldout_tickets": len(heldout),
            "train_tickets": len(train),
            "train_repos": sorted({str(t["repo_id"]) for t in train}),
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
            "protocol": {
                "schema_profile": "expansion-v1",
                "training_baseline": "A0 (no experience assets)",
                "training_source": (
                    f"A0 failure cards on the other {len(repos) - 1} seen repos only"),
                "heldout_repo_excluded_from_training": True,
                "unseen_eval_included": False,
                "w4_heldout_included": False,
                "test_v1_included": False,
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
        "version": args.summary_version,
        "pool": {"path": str(pool_path), "sha256": sha256_file(pool_path)},
        "a0_inputs": {
            "rep1": [{"path": p, "sha256": sha256_file(Path(p))} for p in args.a0_rep1],
            "rep2": [{"path": p, "sha256": sha256_file(Path(p))} for p in args.a0_rep2],
        },
        "folds": fold_summaries,
        "seen_repos": repos,
        "seen_tickets": len(tickets),
        "unseen_eval_touched": False,
        "w4_heldout_included": False,
        "test_v1_included": False,
        "notes": [
            f"Each fold trains only on A0 failure cards from the other {len(repos) - 1} seen repos.",
            "The held-out repo is used only for transfer evaluation.",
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
