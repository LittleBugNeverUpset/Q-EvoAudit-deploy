#!/usr/bin/env python3
"""Prepare single-asset trial stores and a compile-compatible trial manifest."""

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
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--run-base", required=True,
                    help="run directory prefix under ../results, e.g. m4_w5_rsi_trials_batch1")
    ap.add_argument("--through-batch", default="batch1")
    ap.add_argument("--seeds", default="11,22",
                    help="comma-separated fixed seeds; one result path per seed")
    ap.add_argument("--statuses", default="candidate",
                    help="comma-separated candidate statuses to prepare")
    args = ap.parse_args(argv)

    statuses = {item.strip() for item in args.statuses.split(",") if item.strip()}
    seeds = [int(item.strip()) for item in args.seeds.split(",") if item.strip()]
    if not seeds:
        raise SystemExit("at least one seed is required")
    assets = [asset for asset in load_assets(args.candidates)
              if asset.get("status") in statuses]
    if not assets:
        raise SystemExit("no assets matched the requested statuses")
    out_dir = Path(args.out_dir)
    store_dir = out_dir / "assets"
    store_dir.mkdir(parents=True, exist_ok=True)
    trials = []
    for asset in assets:
        asset_id = str(asset["asset_id"])
        store_path = store_dir / f"{asset_id}.jsonl"
        write_assets(store_path, [asset])
        run_name = f"{args.run_base}/{asset_id}"
        result_paths = [
            f"../results/{run_name}/rep{index}/results.jsonl"
            for index in range(1, len(seeds) + 1)
        ]
        trials.append({
            "trial_id": f"single_{asset_id}",
            "mode": "single",
            "asset_ids": [asset_id],
            "asset_store": str(store_path),
            "asset_store_sha256": sha256_file(store_path),
            "run_base": run_name,
            "seeds": seeds,
            "results": result_paths,
        })
    manifest = {
        "version": "w5-rsi-trial-manifest-v1",
        "through_batch": args.through_batch,
        "candidates": {"path": str(args.candidates),
                       "sha256": sha256_file(args.candidates)},
        "required_env": {"EXPERIENCE_INCLUDE_CANDIDATES": "1"},
        "trials": trials,
    }
    target = out_dir / "trial_manifest.json"
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    print(json.dumps({
        "trial_manifest": str(target),
        "trials": len(trials),
        "asset_ids": [item["asset_ids"][0] for item in trials],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
