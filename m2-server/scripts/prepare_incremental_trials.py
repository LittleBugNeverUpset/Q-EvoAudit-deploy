#!/usr/bin/env python3
"""Prepare incremental trials that add each candidate to an active asset library."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets, write_assets  # noqa: E402
from m2agent.experience_evolution import sha256_file  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-assets", required=True,
                    help="frozen active asset store (kept/passed assets)")
    ap.add_argument("--candidates", required=True,
                    help="new candidate asset file")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--run-base", required=True)
    ap.add_argument("--through-batch", default="batch2")
    ap.add_argument("--seeds", default="11,22")
    ap.add_argument("--candidate-status", default="candidate")
    args = ap.parse_args(argv)

    seeds = [int(item.strip()) for item in args.seeds.split(",") if item.strip()]
    if not seeds:
        raise SystemExit("at least one seed is required")

    base = [asset for asset in load_assets(args.base_assets)
            if asset.get("status") in {"kept", "passed"}]
    if not base:
        raise SystemExit("base asset store has no kept/passed assets")
    base_ids = {str(asset["asset_id"]) for asset in base}
    candidates = [asset for asset in load_assets(args.candidates)
                  if asset.get("status") == args.candidate_status]
    candidates = [asset for asset in candidates
                  if str(asset["asset_id"]) not in base_ids]
    if not candidates:
        raise SystemExit("no new candidate assets matched the requested status")

    out_dir = Path(args.out_dir)
    store_dir = out_dir / "assets"
    store_dir.mkdir(parents=True, exist_ok=True)
    combined = list(base) + list(candidates)
    combined_path = out_dir / "candidates.jsonl"
    write_assets(combined_path, combined)

    trials = []
    for candidate in candidates:
        candidate_id = str(candidate["asset_id"])
        store_path = store_dir / f"{candidate_id}.jsonl"
        write_assets(store_path, list(base) + [candidate])
        run_name = f"{args.run_base}/{candidate_id}"
        trials.append({
            "trial_id": f"incremental_{candidate_id}",
            "mode": "incremental",
            "asset_ids": [str(asset["asset_id"]) for asset in base] + [candidate_id],
            "asset_store": str(store_path),
            "asset_store_sha256": sha256_file(store_path),
            "run_base": run_name,
            "seeds": seeds,
            "results": [
                f"../results/{run_name}/rep{index}/results.jsonl"
                for index in range(1, len(seeds) + 1)
            ],
        })

    manifest = {
        "version": "w5-rsi-incremental-trial-manifest-v1",
        "through_batch": args.through_batch,
        "candidates": {
            "path": str(combined_path),
            "sha256": sha256_file(combined_path),
        },
        "base_asset_ids": sorted(base_ids),
        "required_env": {"EXPERIENCE_INCLUDE_CANDIDATES": "1"},
        "trials": trials,
    }
    target = out_dir / "trial_manifest.json"
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    print(json.dumps({
        "trial_manifest": str(target),
        "candidates_combined": str(combined_path),
        "base_asset_ids": sorted(base_ids),
        "trials": len(trials),
        "candidate_ids": [str(asset["asset_id"]) for asset in candidates],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
