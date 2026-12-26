#!/usr/bin/env python3
"""Zero-GPU preflight for the 2026-12-26 experience-asset fixes.

Compares deterministic two-stage retrieval and system-checklist rendering
against the frozen 3-seed stochastic LORO v1 trial trace without running any
model or modifying historical artifacts.
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import (  # noqa: E402
    _asset_primitive_tokens,
    _ticket_primitive_tokens,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
    validate_asset,
)


def _load_jsonl(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stores", default="data/experience/loro_stat_v1")
    ap.add_argument("--results", default="../results/m4_w5_rsi_stat_protocol_27b_v1")
    ap.add_argument("--folds", default="data/rsi_batches/loro_seen_expansion_pqc_name_v1")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    stores: dict[str, list[dict]] = {}
    asset_by_id: dict[tuple[str, str], dict] = {}
    invalid_rows = 0
    invalid_unique: set[str] = set()
    for store_dir in sorted(glob.glob(os.path.join(args.stores, "fold_*"))):
        fid = os.path.basename(store_dir)
        path = os.path.join(store_dir, "candidates.jsonl")
        if not os.path.exists(path):
            continue
        rows = _load_jsonl(path)
        stores[fid] = rows
        for asset in rows:
            asset_by_id[(fid, asset["asset_id"])] = asset
            errors = validate_asset(asset)
            if any("malformed code-like call_family" in err for err in errors):
                invalid_rows += 1
                invalid_unique.add(asset["asset_id"])

    tickets: dict[str, dict[str, dict]] = {}
    for path in glob.glob(os.path.join(args.folds, "fold_*", "eval_repo.jsonl")):
        fid = Path(path).parent.name
        tickets[fid] = {row["ticket_id"]: row for row in _load_jsonl(path)}

    hist_retrieved: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    for path in glob.glob(os.path.join(args.results, "fold_*", "rep*", "results.jsonl")):
        fid = Path(path).parent.parent.name
        for row in _load_jsonl(path):
            audit = row.get("experience_audit") or {}
            if audit:
                hist_retrieved[(fid, row["ticket_id"])].update(
                    audit.get("retrieved_asset_ids") or [])

    removed_events: list[dict] = []
    added_events: list[dict] = []
    removed_reason_counts: collections.Counter = collections.Counter()
    current_retrieved: dict[tuple[str, str], set[str]] = {}
    for fid, fold_tickets in tickets.items():
        rows = stores.get(fid, [])
        for tid, ticket in sorted(fold_tickets.items()):
            features = ticket_features(ticket)
            retrieved = retrieve_assets(
                rows, features, top_k=3, statuses=("candidate",),
                retrieval_mode="two_stage")
            current = {item["asset_id"] for item in retrieved}
            current_retrieved[(fid, tid)] = current
            historical = hist_retrieved.get((fid, tid), set())
            for aid in sorted(historical - current):
                asset = asset_by_id.get((fid, aid))
                if asset is None:
                    continue
                errors = validate_asset(asset)
                if any("malformed code-like call_family" in err for err in errors):
                    reason = "malformed_call_family"
                else:
                    asset_prim = _asset_primitive_tokens(asset)
                    ticket_prim = _ticket_primitive_tokens(features)
                    if asset_prim and ticket_prim and not (asset_prim & ticket_prim):
                        reason = "primitive_family_conflict"
                    else:
                        reason = "generic_token_anchor_removed"
                removed_reason_counts[reason] += 1
                removed_events.append({
                    "fold_id": fid, "ticket_id": tid,
                    "asset_id": aid, "reason": reason,
                })
            for aid in sorted(current - historical):
                added_events.append({
                    "fold_id": fid, "ticket_id": tid, "asset_id": aid,
                })

    old_injected = 0
    new_injected = 0
    suppressed: collections.Counter = collections.Counter()
    suppressed_events: list[dict] = []
    for (fid, tid), asset_ids in sorted(hist_retrieved.items()):
        ticket = tickets.get(fid, {}).get(tid)
        if ticket is None:
            continue
        items = []
        for aid in sorted(asset_ids):
            asset = asset_by_id.get((fid, aid))
            if asset is not None:
                items.append({**asset, "retrieval_mode": "two_stage"})
        old_rendered = render_experience_hints(items)
        new_rendered = render_experience_hints(items, ticket=ticket)
        old_injected += len(old_rendered)
        new_injected += len(new_rendered)
        old_ids = {item["id"] for item in old_rendered}
        new_ids = {item["id"] for item in new_rendered}
        for aid in sorted(old_ids - new_ids):
            suppressed[aid] += 1
            suppressed_events.append({
                "fold_id": fid, "ticket_id": tid, "asset_id": aid,
            })

    watched = [
        ("fold_08_exp_pyca_cryptography", "T-2027-100018"),
        ("fold_05_exp_bc_java", "T-2027-200061"),
        ("fold_09_exp_tink_java", "T-2027-200006"),
    ]
    watched_rows = []
    for fid, tid in watched:
        watched_rows.append({
            "fold_id": fid, "ticket_id": tid,
            "historical_retrieved": sorted(hist_retrieved.get((fid, tid), set())),
            "current_retrieved": sorted(current_retrieved.get((fid, tid), set())),
        })

    payload = {
        "preflight_version": "zero-gpu-experience-fixes-v1",
        "sources": {
            "candidate_stores": args.stores,
            "results": args.results,
            "folds": args.folds,
        },
        "call_family_validation": {
            "candidate_rows": sum(len(rows) for rows in stores.values()),
            "unique_assets": len({a["asset_id"] for rows in stores.values() for a in rows}),
            "malformed_rows": invalid_rows,
            "malformed_unique_assets": len(invalid_unique),
            "malformed_asset_ids": sorted(invalid_unique),
        },
        "two_stage_retrieval_replay": {
            "fold_tickets": sum(len(rows) for rows in tickets.values()),
            "historical_retrieved_events": sum(
                len(ids) for ids in hist_retrieved.values()),
            "current_retrieved_events": sum(
                len(ids) for ids in current_retrieved.values()),
            "changed_fold_tickets": len({
                (event["fold_id"], event["ticket_id"])
                for event in removed_events + added_events
            }),
            "removed_events": len(removed_events),
            "removed_by_reason": dict(sorted(removed_reason_counts.items())),
            "added_events": len(added_events),
            "removed": removed_events,
            "added": added_events,
        },
        "system_checklist_flagged_route_replay": {
            "historical_injected_events": old_injected,
            "current_injected_events": new_injected,
            "suppressed_events": len(suppressed_events),
            "suppressed_unique_assets": len(suppressed),
            "suppressed_by_asset": dict(sorted(suppressed.items())),
            "suppressed": suppressed_events,
        },
        "three_changed_stochastic_tickets": watched_rows,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary = {
        "malformed_rows": invalid_rows,
        "malformed_unique_assets": len(invalid_unique),
        "removed_events": len(removed_events),
        "removed_by_reason": dict(sorted(removed_reason_counts.items())),
        "added_events": len(added_events),
        "suppressed_injected_events": len(suppressed_events),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
