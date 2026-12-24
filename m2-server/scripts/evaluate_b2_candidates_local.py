#!/usr/bin/env python
"""Local pre-trial evaluation of B2 (external teacher) candidate assets.

Implements section 4 of docs/plans/W5-B2-Teacher-FirstRun-Prereg-v1.md:
no GPU, no runtime change. For each candidate it reports
  - retrieved tickets (strict / two_stage retrieval modes),
  - baseline-gap applicability under only_missing=True (the real route hook),
  - allow_pre_abstain applicability on gap-less abstentions,
  - overlap with the 87 canonical failure tickets vs untouched tickets
    (over-resolution exposure),
  - INERT verdict: zero applicable tickets -> rejected before any trial.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.experience import (  # noqa: E402
    ALLOWED_TOOLS, apply_experience_tool_routes, retrieve_assets, ticket_features,
)

ROOT = Path(__file__).resolve().parents[3]
CANDS = Path(__file__).resolve().parents[1] / "data/experience/b2_teacher_v1/b2_first_run_v1_assets.jsonl"
BATCH = Path(__file__).resolve().parents[1] / "data/rsi_batches/seen_expansion_386.jsonl"
RESULTS = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
AUDIT = ROOT / "data-module/expansion/seen_expansion_pool_v1/kb_addressability_audit_v1.json"
ACTIVE_IDS = {"exp_35d24f64e18a", "exp_631bdbf87f5a", "exp_cbba771b402b"}


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> int:
    cands = [a for a in load_jsons() if a["asset_id"] not in ACTIVE_IDS]
    tickets = {t["ticket_id"]: t for t in load_jsonl(BATCH)}
    rows = {r["ticket_id"]: r for r in load_jsonl(RESULTS)}
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    card_ids = {t["ticket_id"] for t in audit["tickets"]}
    fam_by_card = {t["card_id"]: t["family"] for t in audit["tickets"]}

    feats = {tid: ticket_features(t) for tid, t in tickets.items()}
    retrieved: dict[str, dict] = {}
    for tid, t in tickets.items():
        retrieved[tid] = {
            "strict": {a["asset_id"] for a in retrieve_assets(
                cands, feats[tid], top_k=8, statuses=("candidate",),
                retrieval_mode="strict")},
            "two_stage": {a["asset_id"] for a in retrieve_assets(
                cands, feats[tid], top_k=8, statuses=("candidate",),
                retrieval_mode="two_stage")},
        }

    report = []
    for cand in cands:
        cid = cand["asset_id"]
        cand_fams = sorted({fam_by_card.get(fc, "?") for fc in
                            (cand.get("provenance") or {}).get("source_card_ids") or []})
        action = cand.get("action") or {}
        gap_field = str(action.get("when_gap") or "")
        pre_abstain = bool(action.get("allow_pre_abstain"))
        stats = {
            "family": cand.get("title", "")[:48],
            "families_src": cand_fams,
            "when": cand.get("when"),
            "gap": gap_field, "pre_abstain": pre_abstain,
            "retr_strict": 0, "retr_two": 0,
            "apply_gap": 0, "apply_preabstain": 0,
            "hit_fail_cards": 0, "hit_correct": 0, "hit_over": 0,
            "fail_targets": [], "untouched_targets": [],
        }
        over_ids = {t["ticket_id"] for t in audit["tickets"] if t["bucket"] == "over"}
        for tid, t in tickets.items():
            hit_strict = cid in retrieved[tid]["strict"]
            hit_two = cid in retrieved[tid]["two_stage"]
            if not (hit_strict or hit_two):
                continue
            stats["retr_strict"] += hit_strict
            stats["retr_two"] += hit_two
            if tid in over_ids:
                stats["hit_over"] += 1
            elif tid in card_ids:
                stats["hit_fail_cards"] += 1
            else:
                stats["hit_correct"] += 1
            row = rows.get(tid) or {}
            gaps = row.get("gaps") or []
            gap_dicts = []
            for g in gaps:
                if isinstance(g, dict):
                    gap_dicts.append({"field": g.get("field"), "tool": g.get("tool")})
            applied = apply_experience_tool_routes(
                copy.deepcopy(gap_dicts), [cand], t, only_missing=True)
            n_gap_apply = len(applied or [])
            pre_applies = 0
            if pre_abstain and row.get("status") == "abstain" and not gap_dicts:
                pre_applies = 1  # programmatic pre-abstain hook has no prior tool
            stats["apply_gap"] += n_gap_apply
            stats["apply_preabstain"] += pre_applies
            if n_gap_apply or pre_applies:
                (stats["fail_targets"] if tid in card_ids
                 else stats["untouched_targets"]).append(tid)
        stats["actionable"] = stats["apply_gap"] + stats["apply_preabstain"]
        stats["verdict"] = "INERT" if stats["actionable"] == 0 else "NON-INERT"
        report.append((cid, stats))

    fams_seen = set()
    for cid, s in report:
        print(f"--- {cid} [{s['verdict']}] ---")
        print(f"    src families={s['families_src']}")
        print(f"    when={json.dumps(s['when'], ensure_ascii=False)} gap={s['gap']} pre_abstain={s['pre_abstain']}")
        print(f"    retrieved strict={s['retr_strict']} two_stage={s['retr_two']}"
              f" | applies gap={s['apply_gap']} pre_abstain={s['apply_preabstain']}")
        print(f"    fail-card hits={s['hit_fail_cards']} correct hits={s['hit_correct']} over hits={s['hit_over']}")
        if s["fail_targets"]:
            print(f"    actionable failure tickets: {s['fail_targets'][:12]}")
        if s["untouched_targets"]:
            print(f"    actionable untouched tickets (risk): {s['untouched_targets'][:8]}")
    out = ROOT / "data-module/expansion/seen_expansion_pool_v1/b2_candidate_inert_check.json"
    out.write_text(json.dumps({
        "candidates": [{"asset_id": c, **s} for c, s in report],
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


def load_jsons() -> list[dict]:
    return load_jsonl(CANDS)


if __name__ == "__main__":
    raise SystemExit(main())
