#!/usr/bin/env python3
"""Propose constrained experience assets from de-identified failure cards."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import (  # noqa: E402
    ASSET_PROPOSAL_SCHEMA,
    load_assets,
    write_assets,
)
from m2agent.experience_evolution import (  # noqa: E402
    _dedupe_assets,
    _find_json_object,
    build_proposer_messages,
    load_memory,
    make_memory_entry,
    merge_memory,
    propose_deterministic,
    propose_from_model_payload,
    read_jsonl,
    select_scan_batches,
    sha256_file,
    write_jsonl,
)
from m2agent.models import OllamaModel  # noqa: E402


def _safe_role(value: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]+", "_", value).strip("_")[:48]
    return clean or "local_model"


def _signature(asset: dict) -> str:
    return json.dumps({
        "asset_type": asset.get("asset_type"),
        "when": asset.get("when"),
        "action": asset.get("action"),
    }, ensure_ascii=False, sort_keys=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cards", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", default=None)
    ap.add_argument("--rejected-out", default=None)
    ap.add_argument("--mode", choices=["deterministic", "ollama"], default="deterministic")
    ap.add_argument("--model", default="modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest")
    ap.add_argument("--base-url", default="http://localhost:11434")
    ap.add_argument("--think", choices=["auto", "true", "false"], default="false")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--max-assets", type=int, default=8)
    ap.add_argument("--min-support", type=int, default=2)
    ap.add_argument("--round", type=int, default=0)
    ap.add_argument("--generation", type=int, default=0)
    ap.add_argument("--proposer-role", default=None)
    ap.add_argument("--through-batch", default=None)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--existing-assets", default=None)
    ap.add_argument("--memory", default=None)
    ap.add_argument("--out-memory", default=None)
    args = ap.parse_args(argv)

    cards = read_jsonl(args.cards)
    if args.through_batch:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        batch_names, _ = select_scan_batches(manifest, args.through_batch)
        cards = [card for card in cards if card.get("batch") in set(batch_names)]
        if not cards:
            raise SystemExit("no failure cards remain for the selected scan batches")

    existing = load_assets(args.existing_assets) if args.existing_assets else []
    memory = load_memory(args.memory)
    role = args.proposer_role or (
        "deterministic_v1" if args.mode == "deterministic" else _safe_role(args.model))

    rejected: list[dict] = []
    if args.mode == "deterministic":
        proposed = propose_deterministic(
            cards, max_assets=args.max_assets, min_support=args.min_support,
            round_number=args.round, generation=args.generation)
    else:
        think = None if args.think == "auto" else (args.think == "true")
        model = OllamaModel(
            base_url=args.base_url, model=args.model,
            format_schema=ASSET_PROPOSAL_SCHEMA, think=think,
            seed=args.seed, num_ctx=8192, max_tokens=4096,
            timeout=600,
        )
        messages = build_proposer_messages(
            cards, existing_assets=existing, memory=memory,
            max_assets=args.max_assets)
        raw = model.generate(messages)
        payload = _find_json_object(raw)
        if payload is None:
            raise SystemExit("proposer model returned no valid JSON object")
        proposed, rejected = propose_from_model_payload(
            payload, cards, model_role=role, max_assets=args.max_assets,
            round_number=args.round, generation=args.generation)

    existing_signatures = {_signature(asset) for asset in existing}
    new_assets = [asset for asset in proposed
                  if _signature(asset) not in existing_signatures]
    assets_out = _dedupe_assets(list(existing) + new_assets)
    write_assets(args.out, assets_out)

    proposal_entries = []
    batch_label = args.through_batch or "all_seen"
    for asset in new_assets:
        provenance = asset.get("provenance") or {}
        observed = {
            "support": int(provenance.get("support") or 0),
            "generation": int(asset.get("generation") or 0),
        }
        proposal_entries.append(make_memory_entry(
            round_number=args.round, batch=batch_label,
            split=f"seen:{batch_label}", asset=asset,
            status="proposed", change="propose",
            reason=f"proposed by {role} from {len(cards)} de-identified failure cards",
            observed=observed, trial_id=f"proposal_r{args.round}",
        ))
    if args.out_memory:
        merged = merge_memory(memory, proposal_entries)
        write_jsonl(args.out_memory, merged)

    if args.rejected_out:
        write_jsonl(args.rejected_out, rejected)
    summary = {
        "version": "w5-rsi-proposer-v1",
        "mode": args.mode,
        "proposer_role": role,
        "through_batch": args.through_batch,
        "inputs": {
            "cards": {"path": str(args.cards), "sha256": sha256_file(args.cards),
                      "count": len(cards)},
            "existing_assets": args.existing_assets,
        },
        "outputs": {
            "assets": {"path": str(args.out), "sha256": sha256_file(args.out),
                       "count": len(assets_out)},
            "new_assets": len(new_assets),
            "rejected": len(rejected),
        },
        "new_asset_ids": [asset["asset_id"] for asset in new_assets],
    }
    if args.summary:
        target = Path(args.summary)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
