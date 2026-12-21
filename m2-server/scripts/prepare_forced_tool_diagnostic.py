#!/usr/bin/env python3
"""Select seen tickets matching one experience asset for a forced-tool diagnostic."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import (  # noqa: E402
    condition_matches,
    load_assets,
    ticket_features,
)
from m2agent.experience_evolution import (  # noqa: E402
    read_jsonl,
    select_seen_tickets,
    sha256_file,
    write_jsonl,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--through-batch", default="batch1")
    ap.add_argument("--assets", required=True)
    ap.add_argument("--asset-id", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest-out", required=True)
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    tickets_path = Path(args.tickets)
    assets_path = Path(args.assets)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tickets = read_jsonl(tickets_path)
    selected, _, batch_names, repos = select_seen_tickets(
        tickets, manifest, args.through_batch)
    assets = {str(asset["asset_id"]): asset for asset in load_assets(assets_path)}
    asset = assets.get(args.asset_id)
    if asset is None:
        raise SystemExit(f"asset not found: {args.asset_id}")
    matched = [
        ticket for ticket in selected
        if condition_matches(asset.get("when") or {}, ticket_features(ticket))
    ]
    if not matched:
        raise SystemExit("no seen tickets match the selected asset")
    write_jsonl(args.out, matched)
    ticket_ids = sorted(str(ticket["ticket_id"]) for ticket in matched)
    ticket_hash = hashlib.sha256(
        json.dumps(ticket_ids, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    summary = {
        "version": "w5-forced-tool-diagnostic-subset-v1",
        "role": "diagnostic_only_not_rsi_trial",
        "through_batch": args.through_batch,
        "batches": batch_names,
        "seen_repos": sorted(repos),
        "asset_id": args.asset_id,
        "asset_sha256": asset.get("sha256"),
        "asset_when": asset.get("when"),
        "tickets": len(matched),
        "ticket_ids_sha256": ticket_hash,
        "inputs": {
            "tickets": {"path": str(tickets_path),
                        "sha256": sha256_file(tickets_path)},
            "manifest": {"path": str(manifest_path),
                         "sha256": sha256_file(manifest_path)},
            "assets": {"path": str(assets_path),
                       "sha256": sha256_file(assets_path)},
        },
        "out": {"path": str(args.out), "sha256": sha256_file(args.out)},
        "unseen_eval_touched": False,
        "heldout_touched": False,
    }
    manifest_out = Path(args.manifest_out)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
