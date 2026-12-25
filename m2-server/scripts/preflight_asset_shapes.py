#!/usr/bin/env python
"""Zero-GPU preflight: deterministic shape/actionability gate + inert check.

Runs the new ``shape_gate_violations`` over existing proposal stores:

* B2 first-run (8 candidate assets over 23 de-identified cards),
* 19 LORO v2 fold candidate stores over each fold's training cards.

For B2 candidates it also re-runs the only_missing inert check against the
386-ticket frozen baseline shapes (gap fill / fallback / pre_abstain /
pre_resolution), mirroring ``evaluate_b2_candidates_local.py``.
"""
from __future__ import annotations

import copy
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.experience import (  # noqa: E402
    ALLOWED_TOOLS,
    apply_experience_tool_routes,
    condition_matches,
    retrieve_assets,
    ticket_features,
)
from m2agent.experience_evolution import (  # noqa: E402
    failure_card_shape,
    shape_gate_violations,
)
from m2agent.s0 import _field_applicable  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).resolve().parents[1]
B2_DIR = SERVER / "data/experience/b2_teacher_v1"
LORO_CARDS_ROOT = SERVER / "data/rsi_batches/loro_seen_expansion_v1"
LORO_CAND_ROOT = SERVER / "data/experience/loro_seen_expansion_v2"
TICKETS_J = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_tickets.jsonl"
RESULTS = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
OUT = ROOT / "data-module/expansion/seen_expansion_pool_v1/shape_gate_preflight.json"
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def route_field(asset: dict) -> str:
    when_gap = (asset.get("action") or {}).get("when_gap")
    if isinstance(when_gap, list):
        return str(when_gap[0]) if when_gap else ""
    return str(when_gap or "")


def inert_check(asset: dict, tickets: list[dict], rows: dict[str, dict]) -> dict:
    field = route_field(asset)
    action = asset.get("action") or {}
    pre_abstain = bool(action.get("allow_pre_abstain"))
    pre_resolution = bool(action.get("allow_pre_resolution"))
    feats = {t["ticket_id"]: ticket_features(t) for t in tickets}
    hits = {"strict": 0, "two_stage": 0}
    applies = Counter()
    targets: dict[str, list[str]] = defaultdict(list)
    for t in tickets:
        tid = t["ticket_id"]
        strict = bool(retrieve_assets(
            [asset], feats[tid], top_k=1, statuses=("candidate",),
            retrieval_mode="strict"))
        two = bool(retrieve_assets(
            [asset], feats[tid], top_k=1, statuses=("candidate",),
            retrieval_mode="two_stage"))
        hits["strict"] += int(strict)
        hits["two_stage"] += int(two)
        if not (strict or two):
            continue
        row = rows.get(tid) or {}
        gaps = [g for g in (row.get("gaps") or []) if isinstance(g, dict)]
        tc = int(row.get("tool_calls") or 0)
        rounds = int(row.get("rounds") or 0)
        matched = [g for g in gaps if str(g.get("field") or "") == field]
        if matched:
            phase = ("fill_missing"
                     if not matched[0].get("tool")
                     or matched[0].get("tool") not in ALLOWED_TOOLS
                     else "fallback")
            gap = copy.deepcopy(matched[0])
            gap["tool"] = None if phase == "fill_missing" else gap.get("tool")
            gap["args"] = {}
            if apply_experience_tool_routes([gap], [asset], t, only_missing=True):
                applies[phase] += 1
                targets[phase].append(tid)
        if (pre_abstain and row.get("status") == "abstain" and tc == 0
                and rounds < 3 and field in set(CRYPTO_FIELDS) | {"usage"}):
            applies["pre_abstain"] += 1
            targets["pre_abstain"].append(tid)
        if (pre_resolution and row.get("status") != "abstain" and tc == 0
                and not gaps and rounds < 3 and field in CRYPTO_FIELDS):
            fact = row.get("fact") or {}
            if fact.get(field) is None and (
                    field == "primitive"
                    or _field_applicable(field, fact.get("primitive"),
                                         schema_profile="expansion-v1")):
                applies["pre_resolution"] += 1
                targets["pre_resolution"].append(tid)
    return {
        "retrieved_strict": hits["strict"],
        "retrieved_two_stage": hits["two_stage"],
        "applies": dict(applies),
        "actionable": sum(applies.values()),
        "targets": {k: v[:12] for k, v in targets.items()},
        "verdict": "INERT" if sum(applies.values()) == 0 else "NON-INERT",
    }


def evaluate_assets(assets: list[dict], cards: list[dict]) -> list[dict]:
    out = []
    for asset in assets:
        when = asset.get("when") or {}
        matched = [c for c in cards
                   if condition_matches(when, c.get("structural") or {})]
        shapes = Counter(failure_card_shape(c) for c in matched)
        violations = shape_gate_violations(asset, matched)
        out.append({
            "asset_id": asset.get("asset_id"),
            "asset_type": asset.get("asset_type"),
            "title": asset.get("title"),
            "when": when,
            "when_gap": route_field(asset),
            "allow_pre_abstain": bool(
                (asset.get("action") or {}).get("allow_pre_abstain")),
            "allow_pre_resolution": bool(
                (asset.get("action") or {}).get("allow_pre_resolution")),
            "matched_cards": len(matched),
            "matched_shapes": dict(shapes),
            "gate_pass": not violations,
            "violations": violations,
        })
    return out


def main() -> int:
    tickets = load_jsonl(TICKETS_J)
    rows = {r["ticket_id"]: r for r in load_jsonl(RESULTS)}

    # B2 first run.
    b2_cards = load_jsonl(B2_DIR / "b2_first_run_v1_cards.jsonl")
    b2_assets = [a for a in load_jsonl(B2_DIR / "b2_first_run_v1_assets.jsonl")
                 if str(a.get("status") or "candidate") == "candidate"]
    b2_eval = evaluate_assets(b2_assets, b2_cards)
    for item, asset in zip(b2_eval, b2_assets):
        item["inert_check"] = inert_check(asset, tickets, rows)

    # LORO v2 folds.
    fold_eval: dict[str, dict] = {}
    all_items: list[dict] = []
    for fold_dir in sorted(LORO_CAND_ROOT.iterdir()):
        if not fold_dir.is_dir():
            continue
        fold_id = fold_dir.name
        cards = load_jsonl(LORO_CARDS_ROOT / fold_id / "train_failure_cards.jsonl")
        assets = load_jsonl(fold_dir / "candidates.jsonl")
        items = evaluate_assets(assets, cards)
        for item in items:
            item["fold_id"] = fold_id
            all_items.append(item)
        route_items = [i for i in items if i["asset_type"] == "tool_route"]
        fail_codes = Counter()
        for item in items:
            for violation in item["violations"]:
                fail_codes[violation.split(":", 1)[0]] += 1
        fold_eval[fold_id] = {
            "cards": len(cards),
            "assets": len(items),
            "route_assets": len(route_items),
            "route_pass": sum(1 for i in route_items if i["gate_pass"]),
            "gate_pass": sum(1 for i in items if i["gate_pass"]),
            "violation_counts": dict(fail_codes),
        }
    agg = Counter()
    for item in all_items:
        for violation in item["violations"]:
            agg[violation.split(":", 1)[0]] += 1
    loro_route = [i for i in all_items if i["asset_type"] == "tool_route"]
    loro_route_rejected = [i for i in loro_route if not i["gate_pass"]]
    summary = {
        "b2": {
            "cards": len(b2_cards),
            "assets": len(b2_eval),
            "gate_pass": sum(1 for i in b2_eval if i["gate_pass"]),
            "non_inert": sum(1 for i in b2_eval
                             if (i.get("inert_check") or {}).get("verdict") == "NON-INERT"),
        },
        "loro_v2": {
            "assets": len(all_items),
            "route_assets": len(loro_route),
            "route_pass": sum(1 for i in loro_route if i["gate_pass"]),
            "route_rejected": len(loro_route_rejected),
            "violation_counts": dict(agg),
        },
    }
    out = {
        "version": "w5-shape-gate-preflight-v1",
        "inputs": {
            "b2_dir": str(B2_DIR.relative_to(ROOT)),
            "loro_cards_root": str(LORO_CARDS_ROOT.relative_to(ROOT)),
            "loro_cand_root": str(LORO_CAND_ROOT.relative_to(ROOT)),
        },
        "summary": summary,
        "b2_assets": b2_eval,
        "loro_v2_folds": fold_eval,
        "loro_v2_rejected_examples": [
            {k: i.get(k) for k in (
                "fold_id", "asset_id", "title", "when", "when_gap",
                "matched_shapes", "violations")}
            for i in loro_route_rejected[:30]],
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\nB2 assets (shape gate + inert):")
    for item in b2_eval:
        inert = item.get("inert_check") or {}
        print(f"- {item['asset_id']} gate={'PASS' if item['gate_pass'] else 'FAIL'} "
              f"inert={inert.get('verdict')} actionable={inert.get('actionable')} "
              f"shapes={item['matched_shapes']} violations={item['violations']}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
