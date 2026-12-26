#!/usr/bin/env python
"""Deterministic zero-GPU evaluation of B2 round-2 candidates.

Implements section 5/6 of docs/plans/W5-B2-Teacher-Round2-Prereg-v1.md:
schema, evidence policy, privacy, shape gate, dedupe, only_missing/inert
route actionability on the frozen 386 baseline (plus current-baseline
diagnostic), and retrieval-precision preflight. No GPU, no runtime change.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.experience import (  # noqa: E402
    ALLOWED_TOOLS,
    apply_experience_tool_routes,
    condition_matches,
    evidence_policy_violations,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
    validate_asset,
)
from m2agent.experience_evolution import (  # noqa: E402
    failure_card_shape,
    privacy_scan_assets,
    shape_gate_violations,
)
from m2agent.s0 import _field_applicable  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).resolve().parents[1]
B2_DIR = SERVER / "data/experience/b2_teacher_v1"
BATCH = SERVER / "data/rsi_batches/seen_expansion_386.jsonl"
AUDIT = ROOT / "data-module/expansion/seen_expansion_pool_v1/kb_addressability_audit_v1.json"
# Frozen baseline path used by evaluate_b2_candidates_local.py / prereg v1.
RESULTS_FROZEN = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
RESULTS_CURRENT = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_pqc_name_v1/rep1/results.jsonl"
OUT = ROOT / "data-module/expansion/seen_expansion_pool_v1/b2_round2_local_eval.json"
DEPLOY_OUT = ROOT / "deploy/results/w5_b2_round2_local_eval.json"

ACTIVE_KEPT_IDS = {"exp_35d24f64e18a", "exp_631bdbf87f5a", "exp_cbba771b402b"}
TARGET_FAMILIES = {
    "HKDF|Data_At_Rest",
    "MD5|Password_Hashing",
    "ML-KEM|Key_Exchange",
    "SHA-512|Cache_Key",
    "AES|Data_At_Rest",
}
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")
PRE_ABSTAIN_FIELDS = {"primitive", "mode", "curve", "key_size", "usage"}


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def route_field(asset: dict) -> str:
    when_gap = (asset.get("action") or {}).get("when_gap")
    if isinstance(when_gap, list):
        return str(when_gap[0]) if when_gap else ""
    return str(when_gap or "")


def route_actionability(asset: dict, tickets: list[dict],
                        rows: dict[str, dict]) -> dict:
    """Same only_missing + pre_abstain + pre_resolution shape as
    scripts/preflight_asset_shapes.py / evaluate_b2_candidates_local.py."""
    if asset.get("asset_type") != "tool_route":
        return {"applicable": False, "reason": "evidence_hint_has_no_route_hook"}
    field = route_field(asset)
    action = asset.get("action") or {}
    pre_abstain = bool(action.get("allow_pre_abstain"))
    pre_resolution = bool(action.get("allow_pre_resolution"))
    feats = {t["ticket_id"]: ticket_features(t) for t in tickets}
    applies = Counter()
    targets: dict[str, list[str]] = defaultdict(list)
    hits = {"strict": 0, "two_stage": 0}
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
                and rounds < 3 and field in PRE_ABSTAIN_FIELDS):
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
    actionable = sum(applies.values())
    return {
        "applicable": True,
        "retrieved_strict": hits["strict"],
        "retrieved_two_stage": hits["two_stage"],
        "applies": dict(applies),
        "actionable": actionable,
        "targets": {k: v[:12] for k, v in targets.items()},
        "verdict": "NON-INERT" if actionable else "INERT",
    }


def main() -> int:
    cards = load_jsonl(B2_DIR / "b2_first_run_v1_cards.jsonl")
    all_assets = load_jsonl(B2_DIR / "b2_round2_v1_assets.jsonl")
    rejected = load_jsonl(B2_DIR / "b2_round2_v1_rejected.jsonl")
    first_assets = load_jsonl(B2_DIR / "b2_first_run_v1_assets.jsonl")
    new_assets = [a for a in all_assets if a.get("asset_id") not in ACTIVE_KEPT_IDS]
    first_candidates = [a for a in first_assets
                        if a.get("asset_id") not in ACTIVE_KEPT_IDS]

    tickets = load_jsonl(BATCH)
    feats = {t["ticket_id"]: ticket_features(t) for t in tickets}
    rows_frozen = {r["ticket_id"]: r for r in load_jsonl(RESULTS_FROZEN)}
    rows_current = {r["ticket_id"]: r for r in load_jsonl(RESULTS_CURRENT)}
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    fam_by_card = {t["card_id"]: t["family"] for t in audit["tickets"]}
    fam_by_tid = {t["ticket_id"]: t["family"] for t in audit["tickets"]}
    card_ids = {t["card_id"] for t in audit["tickets"]}

    card_by_id = {c["card_id"]: c for c in cards}
    report = []
    for asset in new_assets:
        aid = asset["asset_id"]
        action = asset.get("action") or {}
        when = asset.get("when") or {}
        source_cards = list((asset.get("provenance") or {}).get("source_card_ids") or [])
        source_families = sorted({fam_by_card.get(cid, "?") for cid in source_cards})
        matched_cards = [card_by_id[cid] for cid in source_cards if cid in card_by_id]
        # Also include all condition-matched cards for the shape gate.
        condition_matched = [c for c in cards
                             if condition_matches(when, c.get("structural") or {})]
        shape_cards = matched_cards or condition_matched
        shapes = Counter(failure_card_shape(c) for c in shape_cards)
        violations = shape_gate_violations(asset, shape_cards)
        validation_errors = validate_asset(asset)
        policy_violations = evidence_policy_violations(asset)

        retrieval = {"strict": [], "two_stage": []}
        rendered = []
        family_dist = Counter()
        for t in tickets:
            tid = t["ticket_id"]
            strict = bool(retrieve_assets(
                [asset], feats[tid], top_k=1, statuses=("candidate",),
                retrieval_mode="strict"))
            two = bool(retrieve_assets(
                [asset], feats[tid], top_k=1, statuses=("candidate",),
                retrieval_mode="two_stage"))
            if strict:
                retrieval["strict"].append(tid)
            if two:
                retrieval["two_stage"].append(tid)
            if not (strict or two):
                continue
            family_dist[fam_by_tid.get(tid, "untouched")] += 1
            hint = dict(asset)
            hint["retrieval_mode"] = "two_stage"
            if render_experience_hints([hint], ticket=t):
                rendered.append(tid)
        # Other-primitive retrieval check: retrieve_assets score is not exposed,
        # so report family-level cross-primitive recalls as a precision flag.
        source_primitives = {fam.split("|", 1)[0] for fam in source_families}
        other_primitive_hits = {
            fam: count for fam, count in family_dist.items()
            if fam != "untouched" and fam.split("|", 1)[0] not in source_primitives
        }
        frozen_check = route_actionability(asset, tickets, rows_frozen)
        current_check = route_actionability(asset, tickets, rows_current)
        if asset.get("asset_type") == "tool_route":
            inert_verdict = frozen_check["verdict"]
        else:
            # Prereg section 5.6 defines inertness via route-executable actions;
            # evidence_hint delivery is recorded separately as a diagnostic.
            inert_verdict = "INERT"
        round1_overlap = []
        for prior in first_candidates:
            prior_cards = set((prior.get("provenance") or {}).get("source_card_ids") or [])
            overlap = sorted(set(source_cards) & prior_cards)
            if overlap:
                round1_overlap.append({
                    "asset_id": prior.get("asset_id"),
                    "title": prior.get("title"),
                    "overlap_card_count": len(overlap),
                    "overlap_cards": overlap,
                })
        item = {
            "asset_id": aid,
            "asset_type": asset.get("asset_type"),
            "title": asset.get("title"),
            "when": when,
            "when_gap": route_field(asset) if asset.get("asset_type") == "tool_route" else None,
            "allow_pre_abstain": bool(action.get("allow_pre_abstain")),
            "allow_pre_resolution": bool(action.get("allow_pre_resolution")),
            "source_cards": source_cards,
            "source_families": source_families,
            "matched_cards": len(condition_matched),
            "shape_cards": len(shape_cards),
            "matched_shapes": dict(shapes),
            "validation_errors": validation_errors,
            "evidence_policy_violations": policy_violations,
            "shape_gate_pass": not violations,
            "shape_gate_violations": violations,
            "dedupe": {
                "id_collision_with_kept": aid in ACTIVE_KEPT_IDS,
                "round1_card_overlaps": round1_overlap,
                "duplicate_review": (
                    bool(round1_overlap) and not violations
                    and any(x["overlap_card_count"] == len(source_cards)
                            for x in round1_overlap)
                ),
            },
            "retrieval": {
                "strict_count": len(retrieval["strict"]),
                "two_stage_count": len(retrieval["two_stage"]),
                "strict_tickets": retrieval["strict"],
                "two_stage_tickets": retrieval["two_stage"],
                "family_distribution": dict(family_dist),
                "rendered_checklist_count": len(rendered),
                "rendered_checklist_tickets": rendered,
                "other_primitive_family_hits": other_primitive_hits,
                "cross_primitive_precision_flag": bool(other_primitive_hits),
            },
            "route_actionability_frozen_386": frozen_check,
            "route_actionability_current_386": current_check,
            "prereg_inert_verdict": inert_verdict,
            "evidence_hint_delivery_diagnostic": (
                {
                    "retrieved_or_rendered": bool(retrieval["strict"] or retrieval["two_stage"]),
                    "rendered_checklist_count": len(rendered),
                    "note": "diagnostic only; section 5.6 route actionability is literal",
                } if asset.get("asset_type") == "evidence_hint" else None
            ),
            "floor_eligible_family": bool(set(source_families) & TARGET_FAMILIES),
        }
        item["all_accept_gates_pass"] = bool(
            not validation_errors and not policy_violations
            and not violations and item["dedupe"]["id_collision_with_kept"] is False
            and not item["retrieval"]["cross_primitive_precision_flag"]
        )
        item["meets_floor"] = bool(
            item["all_accept_gates_pass"]
            and inert_verdict == "NON-INERT"
            and item["floor_eligible_family"]
        )
        report.append(item)

    privacy = privacy_scan_assets(new_assets)
    floor_met = any(item["meets_floor"] for item in report)
    evidence_floor_diagnostic = [
        {
            "asset_id": item["asset_id"],
            "source_families": item["source_families"],
            "gate_pass": item["shape_gate_pass"] and not item["validation_errors"]
            and not item["evidence_policy_violations"],
            "rendered_checklist_count": item["retrieval"]["rendered_checklist_count"],
            "cross_primitive_precision_flag": item["retrieval"]["cross_primitive_precision_flag"],
        }
        for item in report if item["asset_type"] == "evidence_hint"
    ]
    out = {
        "version": "w5-b2-round2-local-eval-v1",
        "inputs": {
            "cards": {"path": str((B2_DIR / "b2_first_run_v1_cards.jsonl").relative_to(ROOT)),
                      "sha256": sha256_file(B2_DIR / "b2_first_run_v1_cards.jsonl"),
                      "count": len(cards)},
            "round2_assets": {"path": str((B2_DIR / "b2_round2_v1_assets.jsonl").relative_to(ROOT)),
                              "sha256": sha256_file(B2_DIR / "b2_round2_v1_assets.jsonl"),
                              "count": len(all_assets)},
            "round2_rejected": {"path": str((B2_DIR / "b2_round2_v1_rejected.jsonl").relative_to(ROOT)),
                                "sha256": sha256_file(B2_DIR / "b2_round2_v1_rejected.jsonl"),
                                "count": len(rejected)},
            "frozen_baseline_results": str(RESULTS_FROZEN.relative_to(ROOT)),
            "current_baseline_results": str(RESULTS_CURRENT.relative_to(ROOT)),
        },
        "privacy_scan": privacy,
        "proposal_counts": {
            "new_assets": len(new_assets),
            "rejected": len(rejected),
            "rejection_reasons": [r.get("reason") for r in rejected],
        },
        "target_families": sorted(TARGET_FAMILIES),
        "candidates": report,
        "evidence_hint_delivery_diagnostic": evidence_floor_diagnostic,
        "floor_decision": {
            "floor_met": floor_met,
            "decision": ("CONTINUE_TO_GPU_PREREG" if floor_met
                         else "B2_TEACHER_LANE_PAUSED_MOVE_TO_P1_TARGETED_DATA"),
            "reason": (
                "At least one gate-pass non-inert candidate covers a target family."
                if floor_met else
                "No gate-pass non-inert candidate covers the 5 B2 families "
                "lacking an active executable kept asset. exp_d7c9545192e8 "
                "(ECDSA) is the only route-actionable candidate on the frozen "
                "386 baseline and is excluded; target-family candidates "
                "exp_12bdb1ad4c68 (ML-KEM usage pre_resolution) is inert because "
                "the runtime pre-resolution hook supports only "
                "primitive/mode/curve/key_size; evidence_hints are inert under "
                "the prereg route-actionability criterion."
            ),
        },
    }
    payload = json.dumps(out, ensure_ascii=False, indent=2) + "\n"
    OUT.write_text(payload, encoding="utf-8")
    DEPLOY_OUT.write_text(payload, encoding="utf-8")
    print(json.dumps(out["floor_decision"], ensure_ascii=False, indent=2))
    for item in report:
        print(f"- {item['asset_id']} [{item['asset_type']}] "
              f"fams={item['source_families']} gate={item['shape_gate_pass']} "
              f"inert={item['prereg_inert_verdict']} "
              f"actionable_frozen={item['route_actionability_frozen_386'].get('actionable')} "
              f"actionable_current={item['route_actionability_current_386'].get('actionable')} "
              f"render={item['retrieval']['rendered_checklist_count']} "
              f"precision_flag={item['retrieval']['cross_primitive_precision_flag']} "
              f"floor={item['meets_floor']}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
