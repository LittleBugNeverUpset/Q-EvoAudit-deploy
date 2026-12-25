#!/usr/bin/env python
"""Offline replay: frozen 386-pool A0 rows under w5-pqc-name-fix-v1.

Compares the deterministic post-verifier name-table patch against the frozen
v3 baseline rows and against the inherited v3.1 rule set, without GPU or
runtime changes.  Reports fact deltas, final status deltas, aggregate metrics
and label-aware correct-outcome deltas.  Adoption as the pool baseline still
requires a full same-code 386 rerun; any gains here are engineering fixes and
must never be counted as RSI gains.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.crypto_fix import (  # noqa: E402
    apply_crypto_fix,
    finalize_result_with_crypto_fix,
)
from m2agent.experience_evolution import (  # noqa: E402
    aggregate_metrics,
    score_row,
)

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).resolve().parents[1]
BATCH = SERVER / "data/rsi_batches/seen_expansion_386.jsonl"
LABELS = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_labels.jsonl"
RESULTS = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
OUT = ROOT / "data-module/expansion/seen_expansion_pool_v1/pqc_name_fix_v1_replay.json"
REPO_ROOTS = [
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注A/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注B/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/RSI/repos"),
]


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def find_repo(ticket: dict) -> Path | None:
    for root in REPO_ROOTS:
        cand = root / str(ticket.get("repo_id") or "")
        rel = str(ticket.get("file") or "")
        if cand.is_dir() and (cand / rel).is_file():
            return cand
    return None


def correct_outcome(score: dict) -> bool:
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def fact_view(row: dict) -> dict:
    fact = row.get("fact") or {}
    return {key: fact.get(key) for key in
            ("primitive", "mode", "curve", "key_size", "usage")}


def main() -> int:
    tickets = {t["ticket_id"]: t for t in load_jsonl(BATCH)}
    labels = {l["ticket_id"]: l for l in load_jsonl(LABELS)}
    base_rows = {r["ticket_id"]: r for r in load_jsonl(RESULTS)}
    order = sorted(tickets)
    missing_repo = [tid for tid in order if find_repo(tickets[tid]) is None]

    v31_rows = {}
    pqc_rows = {}
    fact_diffs = []
    outcome_diffs = []
    for tid in order:
        ticket = tickets[tid]
        row = base_rows[tid]
        repo = find_repo(ticket)
        if repo is None:
            v31_rows[tid] = row
            pqc_rows[tid] = row
            continue
        v31 = finalize_result_with_crypto_fix(
            row, ticket, repo, crypto_fix_rules_version="w5-crypto-fix-v3.1",
            schema_profile="expansion-v1", usage_resolver="evidence_v2")
        pqc = finalize_result_with_crypto_fix(
            row, ticket, repo, crypto_fix_rules_version="w5-pqc-name-fix-v1",
            schema_profile="expansion-v1", usage_resolver="evidence_v2")
        v31_rows[tid] = v31
        pqc_rows[tid] = pqc
        v31_fact = apply_crypto_fix(
            row, ticket, repo, rules_version="w5-crypto-fix-v3.1")["fact"]
        pqc_fixed = apply_crypto_fix(
            row, ticket, repo, rules_version="w5-pqc-name-fix-v1")
        pqc_fact = pqc_fixed["fact"]
        changed = {
            key: {"v31": v31_fact.get(key), "pqc": pqc_fact.get(key)}
            for key in ("primitive", "mode", "curve", "key_size")
            if v31_fact.get(key) != pqc_fact.get(key)
        }
        if changed:
            fact_diffs.append({
                "ticket_id": tid,
                "repo_id": ticket.get("repo_id"),
                "file": ticket.get("file"),
                "line": ticket.get("line"),
                "changed": changed,
                "rules": sorted({
                    str(c.get("rule") or "")
                    for c in (pqc_fixed.get("crypto_fix_audit") or {}).get(
                        "corrections") or []
                    if str(c.get("rule") or "") in {
                        "hybrid_composite_algorithm_name",
                        "slh_dsa_parameter_set_name",
                        "xwing_sibling_mlkem_parameter",
                    }
                }),
            })
        base_score = score_row(row, ticket, labels[tid])
        pqc_score = score_row(pqc, ticket, labels[tid])
        base_correct = correct_outcome(base_score)
        pqc_correct = correct_outcome(pqc_score)
        if (fact_view(row) != fact_view(pqc)
                or row.get("resolution_status") != pqc.get("resolution_status")
                or base_correct != pqc_correct):
            outcome_diffs.append({
                "ticket_id": tid,
                "repo_id": ticket.get("repo_id"),
                "label": {
                    "fact_status": labels[tid].get("fact_status"),
                    "primitive": labels[tid].get("primitive"),
                    "mode_or_curve": labels[tid].get("mode_or_curve"),
                    "usage_context": labels[tid].get("usage_context"),
                },
                "before": {
                    "status": row.get("status"),
                    "resolution_status": row.get("resolution_status"),
                    "fact": fact_view(row),
                    "score": base_score,
                    "correct": base_correct,
                },
                "after": {
                    "status": pqc.get("status"),
                    "resolution_status": pqc.get("resolution_status"),
                    "fact": fact_view(pqc),
                    "score": pqc_score,
                    "correct": pqc_correct,
                },
                "corrections": [
                    {k: c.get(k) for k in ("field", "old", "new", "rule")}
                    for c in (pqc.get("crypto_fix_audit") or {}).get(
                        "corrections") or []
                ],
            })

    base_list = [base_rows[tid] for tid in order]
    v31_list = [v31_rows[tid] for tid in order]
    pqc_list = [pqc_rows[tid] for tid in order]
    metrics = {
        "frozen_v3": aggregate_metrics(base_list, tickets, labels),
        "v3_1_replayed": aggregate_metrics(v31_list, tickets, labels),
        "pqc_name_fix_v1": aggregate_metrics(pqc_list, tickets, labels),
    }
    gains, losses = [], []
    for tid in order:
        ticket = tickets[tid]
        b = correct_outcome(score_row(base_rows[tid], ticket, labels[tid]))
        a = correct_outcome(score_row(pqc_rows[tid], ticket, labels[tid]))
        if a and not b:
            gains.append(tid)
        if b and not a:
            losses.append(tid)
    joint_gains, joint_losses = [], []
    for tid in order:
        ticket = tickets[tid]
        b = score_row(base_rows[tid], ticket, labels[tid])
        a = score_row(pqc_rows[tid], ticket, labels[tid])
        if a["joint_ok"] and not b["joint_ok"]:
            joint_gains.append(tid)
        if b["joint_ok"] and not a["joint_ok"]:
            joint_losses.append(tid)

    out = {
        "version": "w5-pqc-name-fix-v1-replay",
        "note": (
            "Offline projection over frozen v3 A0 rows. Gains are engineering "
            "fixes, not RSI gains; adoption requires full same-code 386 rerun."
        ),
        "inputs": {
            "tickets": str(BATCH.relative_to(ROOT)),
            "labels": str(LABELS.relative_to(ROOT)),
            "results": str(RESULTS.relative_to(ROOT)),
        },
        "missing_repo": missing_repo,
        "metrics": metrics,
        "label_aware_correct_gains": gains,
        "label_aware_correct_losses": losses,
        "joint_gains": joint_gains,
        "joint_losses": joint_losses,
        "fact_diffs": fact_diffs,
        "outcome_diffs": outcome_diffs,
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps({
        "missing_repo": len(missing_repo),
        "metrics": {k: {m: v.get(m) for m in (
            "resolved", "balanced_sufficiency", "under_resolution",
            "over_resolution", "crypto_accuracy", "usage_accuracy",
            "joint_correct_resolved")} for k, v in metrics.items()},
        "label_aware_correct_gains": gains,
        "label_aware_correct_losses": losses,
        "joint_gains": joint_gains,
        "joint_losses": joint_losses,
        "fact_diffs": fact_diffs,
    }, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
