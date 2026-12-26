#!/usr/bin/env python3
"""Audit allow_pre_abstain assets against the 3-seed stochastic LORO v1 run.

Reads the frozen candidate stores and trial results, replays deterministic
two-stage retrieval, and reports for every unique allow_pre_abstain asset:
whether it was retrieved/injected/executed, which route phase ran, and which
fold-eval tickets it could anchor to at all.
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
    retrieve_assets,
    ticket_features,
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
    asset_folds: dict[str, set[str]] = collections.defaultdict(set)
    assets: dict[str, dict] = {}
    for store_dir in sorted(glob.glob(os.path.join(args.stores, "fold_*"))):
        fid = os.path.basename(store_dir)
        path = os.path.join(store_dir, "candidates.jsonl")
        if not os.path.exists(path):
            continue
        rows = _load_jsonl(path)
        stores[fid] = rows
        for asset in rows:
            action = asset.get("action") or {}
            if (asset.get("asset_type") == "tool_route"
                    and action.get("allow_pre_abstain")):
                assets.setdefault(asset["asset_id"], asset)
                asset_folds[asset["asset_id"]].add(fid)

    tickets: dict[str, dict[str, dict]] = {}
    for path in glob.glob(os.path.join(
            args.folds, "fold_*", "eval_repo.jsonl")):
        fid = Path(path).parent.name
        tickets[fid] = {row["ticket_id"]: row for row in _load_jsonl(path)}

    stats: dict[str, dict] = {
        aid: {
            "retrieved_events": 0,
            "injected_events": 0,
            "route_events": collections.Counter(),
            "tickets": set(),
        }
        for aid in assets
    }
    for path in glob.glob(os.path.join(args.results, "fold_*", "rep*", "results.jsonl")):
        fid = Path(path).parent.parent.name
        for row in _load_jsonl(path):
            audit = row.get("experience_audit") or {}
            if not audit:
                continue
            tid = row["ticket_id"]
            for aid in set(audit.get("retrieved_asset_ids") or []) & set(assets):
                stats[aid]["retrieved_events"] += 1
                stats[aid]["tickets"].add((fid, tid))
            for aid in set(audit.get("injected_asset_ids") or []) & set(assets):
                stats[aid]["injected_events"] += 1
            for route in audit.get("routes_applied") or []:
                aid = route.get("asset_id")
                if aid in stats:
                    stats[aid]["route_events"][str(route.get("phase") or "unknown")] += 1

    per_asset: list[dict] = []
    for aid in sorted(assets):
        asset = assets[aid]
        anchor_hits: list[dict] = []
        for fid in sorted(asset_folds[aid]):
            rows = stores.get(fid, [])
            for tid, ticket in sorted(tickets.get(fid, {}).items()):
                retrieved = retrieve_assets(
                    rows, ticket_features(ticket), top_k=3,
                    statuses=("candidate",), retrieval_mode="two_stage")
                ids = [item["asset_id"] for item in retrieved]
                if aid in ids:
                    anchor_hits.append({
                        "fold_id": fid, "ticket_id": tid,
                        "top_k_rank": ids.index(aid) + 1,
                    })
        st = stats[aid]
        route_events = dict(sorted(st["route_events"].items()))
        if not st["retrieved_events"]:
            classification = "never_retrieved_zero_anchor_match"
        elif route_events.get("pre_abstain", 0) == 0:
            classification = "retrieved_not_executed_as_pre_abstain"
        else:
            classification = "executed_pre_abstain"
        per_asset.append({
            "asset_id": aid,
            "title": asset.get("title"),
            "status": asset.get("status"),
            "folds": sorted(asset_folds[aid]),
            "when": asset.get("when"),
            "action": asset.get("action"),
            "replay_top_k_anchor_hits": anchor_hits,
            "retrieved_events": st["retrieved_events"],
            "injected_events": st["injected_events"],
            "route_events_by_phase": route_events,
            "observed_tickets": [
                {"fold_id": fid, "ticket_id": tid}
                for fid, tid in sorted(st["tickets"])
            ],
            "classification": classification,
        })

    summary = {
        "unique_assets": len(per_asset),
        "asset_fold_rows": sum(len(item["folds"]) for item in per_asset),
        "retrieved_events": sum(item["retrieved_events"] for item in per_asset),
        "injected_events": sum(item["injected_events"] for item in per_asset),
        "pre_abstain_route_events": sum(
            item["route_events_by_phase"].get("pre_abstain", 0)
            for item in per_asset),
        "classifications": dict(collections.Counter(
            item["classification"] for item in per_asset)),
    }
    payload = {
        "audit_version": "pre-abstain-asset-audit-v1",
        "sources": {
            "candidate_stores": args.stores,
            "results": args.results,
            "folds": args.folds,
        },
        "summary": summary,
        "assets": per_asset,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
