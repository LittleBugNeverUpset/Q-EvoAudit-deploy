#!/usr/bin/env python3
"""Propose constrained experience assets from de-identified failure cards."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import (  # noqa: E402
    ASSET_PROPOSAL_SCHEMA,
    external_teacher_cards,
    load_assets,
    privacy_scan_failure_cards,
    write_assets,
)
from m2agent.experience_evolution import (  # noqa: E402
    _dedupe_assets,
    _find_json_object,
    build_proposer_messages,
    coverage_ordered_failure_groups,
    failure_card_groups,
    load_memory,
    make_memory_entry,
    merge_memory,
    propose_deterministic,
    propose_from_model_payload,
    read_jsonl,
    select_scan_batches,
    select_coverage_assets,
    sha256_file,
    target_family_coverage,
    write_jsonl,
)
from m2agent.models import DeepSeekModel, ModelError, OllamaModel  # noqa: E402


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
    ap.add_argument("--mode", choices=["deterministic", "ollama", "deepseek"],
                    default="deterministic")
    ap.add_argument("--model", default=None)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--think", choices=["auto", "true", "false"], default=None,
                    help="Ollama thinking (default false); DeepSeek maps true/false to enabled/disabled")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--num-ctx", type=int, default=8192,
                    help="Ollama context window for the proposer")
    ap.add_argument("--max-tokens", type=int, default=2048,
                    help="max generated tokens for the proposer")
    ap.add_argument("--max-clusters", type=int, default=12,
                    help="maximum failure clusters included per proposer call")
    ap.add_argument("--compact-cards", action=argparse.BooleanOptionalAction,
                    default=True,
                    help="compress repeated failure cards into cluster summaries")
    ap.add_argument("--max-prompt-chars", type=int, default=0,
                    help="override automatic prompt char budget (0 = auto)")
    ap.add_argument("--max-assets", type=int, default=8)
    ap.add_argument("--max-hint-assets", type=int, default=None,
                    help="separate evidence_hint quota; defaults to max-assets")
    ap.add_argument("--max-route-assets", type=int, default=None,
                    help="separate tool_route quota; defaults to max-assets")
    ap.add_argument("--min-support", type=int, default=2)
    ap.add_argument("--min-route-support", type=int, default=None,
                    help="minimum support for tool_route proposals (defaults to min-support)")
    ap.add_argument("--prefer-routes", action=argparse.BooleanOptionalAction,
                    default=False,
                    help="prefer a tool_route over an equal-coverage evidence_hint")
    ap.add_argument("--coarse-routes", action=argparse.BooleanOptionalAction,
                    default=False,
                    help="allow route-only clusters aggregated across call families")
    ap.add_argument("--allow-usage-pre-resolution",
                    action=argparse.BooleanOptionalAction, default=False,
                    help="let resolved-without-gap usage clusters set allow_pre_resolution")
    ap.add_argument("--route-shape-coverage",
                    action=argparse.BooleanOptionalAction, default=False,
                    help="select routes by trigger-matched shape/over-resolution coverage")
    ap.add_argument("--proposer-version", default="deterministic_v3",
                    help="provenance proposer label for deterministic assets")
    ap.add_argument("--coverage-aware", action=argparse.BooleanOptionalAction,
                    default=False,
                    help="allocate proposals across distinct target families")
    ap.add_argument("--round", type=int, default=0)
    ap.add_argument("--generation", type=int, default=0)
    ap.add_argument("--proposer-role", default=None)
    ap.add_argument("--through-batch", default=None)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--existing-assets", default=None)
    ap.add_argument("--memory", default=None)
    ap.add_argument("--out-memory", default=None)
    args = ap.parse_args(argv)
    if args.num_ctx < 2048:
        raise SystemExit("--num-ctx must be >= 2048")
    if args.max_tokens < 256 or args.max_tokens >= args.num_ctx:
        raise SystemExit("--max-tokens must be >= 256 and smaller than --num-ctx")

    cards = read_jsonl(args.cards)
    external_privacy = None
    if args.mode == "deepseek":
        external_privacy = privacy_scan_failure_cards(cards)
        if not external_privacy["valid"]:
            preview = external_privacy["violations"][:3]
            raise SystemExit(
                "refusing external teacher: failure-card privacy scan failed "
                f"({len(external_privacy['violations'])} cards): {preview}")
        cards = external_teacher_cards(cards)
    if args.through_batch:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        batch_names, _ = select_scan_batches(manifest, args.through_batch)
        cards = [card for card in cards if card.get("batch") in set(batch_names)]
        if not cards:
            raise SystemExit("no failure cards remain for the selected scan batches")

    existing = load_assets(args.existing_assets) if args.existing_assets else []
    memory = load_memory(args.memory)
    model_name = args.model or (
        "deepseek-v4-pro" if args.mode == "deepseek"
        else "modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest"
    )
    role = args.proposer_role or (
        args.proposer_version if args.mode == "deterministic"
        else _safe_role(model_name)
    )

    rejected: list[dict] = []
    context_audit: dict = {
        "num_ctx": args.num_ctx,
        "max_tokens": args.max_tokens,
        "compact_cards": args.compact_cards,
        "failure_clusters": len(failure_card_groups(cards)),
        "coverage_aware": bool(args.coverage_aware),
        "max_hint_assets": args.max_hint_assets,
        "max_route_assets": args.max_route_assets,
        "route_shape_coverage": bool(args.route_shape_coverage),
        "min_route_support": args.min_route_support,
        "prefer_routes": bool(args.prefer_routes),
        "coarse_routes": bool(args.coarse_routes),
        "allow_usage_pre_resolution": bool(args.allow_usage_pre_resolution),
        "proposer_version": args.proposer_version,
        "target_families": len(target_family_coverage(cards, limit=1000)),
        "chunks": 0,
        "prompt_chars": [],
        "max_prompt_chars": 0,
    }
    if external_privacy is not None:
        context_audit["external_privacy"] = {
            "cards": external_privacy["cards"],
            "valid": external_privacy["valid"],
            "strings_checked": external_privacy["strings_checked"],
            "violations": len(external_privacy["violations"]),
        }
        context_audit["external_memory_omitted"] = True
    if args.mode == "deterministic":
        proposed = propose_deterministic(
            cards, max_assets=args.max_assets, min_support=args.min_support,
            max_hint_assets=args.max_hint_assets,
            max_route_assets=args.max_route_assets,
            min_route_support=args.min_route_support,
            round_number=args.round, generation=args.generation,
            coverage_aware=args.coverage_aware,
            prefer_routes=args.prefer_routes,
            coarse_routes=args.coarse_routes,
            allow_usage_pre_resolution=args.allow_usage_pre_resolution,
            route_shape_coverage=args.route_shape_coverage,
            proposer_version=args.proposer_version)
    else:
        prompt_memory = [] if args.mode == "deepseek" else memory
        if args.mode == "deepseek":
            deepseek_thinking = None
            if args.think in {"true", "false"}:
                deepseek_thinking = "enabled" if args.think == "true" else "disabled"
            try:
                model = DeepSeekModel(
                    base_url=args.base_url or "https://api.deepseek.com",
                    model=model_name,
                    max_tokens=args.max_tokens,
                    timeout=int(os.environ.get("DEEPSEEK_TIMEOUT", "180")),
                    thinking=deepseek_thinking,
                )
            except ModelError as exc:
                raise SystemExit(f"deepseek proposer unavailable: {exc}")
        else:
            think = False if args.think is None else (
                None if args.think == "auto" else (args.think == "true"))
            model = OllamaModel(
                base_url=args.base_url or "http://localhost:11434",
                model=model_name,
                format_schema=ASSET_PROPOSAL_SCHEMA, think=think,
                seed=args.seed, num_ctx=args.num_ctx, max_tokens=args.max_tokens,
                timeout=600,
            )
        max_prompt_chars = args.max_prompt_chars or max(
            4000, int((args.num_ctx - args.max_tokens - 384) * 3))
        context_audit["max_prompt_chars"] = max_prompt_chars

        # Keep repeated cards in the same cluster together, but split clusters
        # across calls if a future batch no longer fits the local context.
        chunks: list[list[dict]] = []
        group_items = (coverage_ordered_failure_groups(cards)
                       if args.coverage_aware else failure_card_groups(cards))
        if not args.compact_cards:
            chunks = [cards]
        else:
            current: list[dict] = []
            current_groups = 0
            remaining_groups = [members for _, members in group_items]
            for members in remaining_groups:
                candidate = current + members
                candidate_messages = build_proposer_messages(
                    candidate, existing_assets=existing, memory=prompt_memory,
                    max_assets=args.max_assets, compact=True,
                    max_clusters=args.max_clusters,
                    coverage_aware=args.coverage_aware)
                candidate_chars = len(json.dumps(candidate_messages, ensure_ascii=False))
                if current and (
                        candidate_chars > max_prompt_chars
                        or current_groups >= args.max_clusters):
                    chunks.append(current)
                    current = list(members)
                    current_groups = 1
                else:
                    current = candidate
                    current_groups += 1
            if current:
                chunks.append(current)
            if not chunks:
                chunks = [cards]

        per_chunk_assets = max(1, math.ceil(args.max_assets / max(1, len(chunks))))
        accepted_all: list[dict] = []
        parse_failures: list[dict] = []
        context_audit["model_calls"] = 0
        context_audit["fallback_splits"] = []

        def _build_chunk_messages(chunk_cards: list[dict], chunk_max_assets: int,
                                  chunk_index: int,
                                  sub_index: int | None = None) -> tuple[list[dict], int]:
            messages = build_proposer_messages(
                chunk_cards, existing_assets=existing, memory=prompt_memory,
                max_assets=chunk_max_assets, compact=args.compact_cards,
                max_clusters=args.max_clusters,
                coverage_aware=args.coverage_aware)
            prompt_chars = len(json.dumps(messages, ensure_ascii=False))
            if prompt_chars > max_prompt_chars:
                messages = build_proposer_messages(
                    chunk_cards, existing_assets=[], memory=[],
                    max_assets=chunk_max_assets, compact=True,
                    max_clusters=args.max_clusters, max_examples=0,
                    coverage_aware=args.coverage_aware)
                prompt_chars = len(json.dumps(messages, ensure_ascii=False))
            if prompt_chars > max_prompt_chars:
                label = (str(chunk_index) if sub_index is None
                         else f"{chunk_index}.{sub_index}")
                raise SystemExit(
                    f"proposer chunk {label}/{len(chunks)} still needs "
                    f"{prompt_chars} chars > budget {max_prompt_chars}; "
                    "increase --num-ctx or reduce the input cards")
            context_audit["prompt_chars"].append(prompt_chars)
            return messages, prompt_chars

        def _call_and_accept(chunk_cards: list[dict], chunk_max_assets: int,
                             chunk_index: int,
                             sub_index: int | None = None) -> tuple[bool, str]:
            messages, prompt_chars = _build_chunk_messages(
                chunk_cards, chunk_max_assets, chunk_index, sub_index)
            context_audit["model_calls"] += 1
            try:
                raw = model.generate(messages)
            except ModelError as exc:
                meta = dict(getattr(model, "last_meta", {}) or {})
                label = (str(chunk_index) if sub_index is None
                         else f"{chunk_index}.{sub_index}")
                raise SystemExit(
                    f"proposer model failed at chunk {label}/{len(chunks)}: {exc}; "
                    f"meta={meta}. Try --num-ctx 16384 or a smaller --max-clusters."
                ) from exc
            raw_text = str(raw or "")
            payload = _find_json_object(raw_text)
            if payload is None:
                meta = dict(getattr(model, "last_meta", {}) or {})
                parse_failures.append({
                    "chunk": chunk_index,
                    "subchunk": sub_index,
                    "cards": len(chunk_cards),
                    "prompt_chars": prompt_chars,
                    "raw_chars": len(raw_text),
                    "raw_preview": raw_text[:500],
                    "meta": meta,
                })
                return False, raw_text
            accepted, chunk_rejected = propose_from_model_payload(
                payload, chunk_cards, model_role=role,
                max_assets=chunk_max_assets,
                round_number=args.round, generation=args.generation)
            for item in chunk_rejected:
                item["chunk"] = chunk_index
                if sub_index is not None:
                    item["subchunk"] = sub_index
            accepted_all.extend(accepted)
            rejected.extend(chunk_rejected)
            return True, raw_text

        for chunk_index, chunk_cards in enumerate(chunks, start=1):
            ok, _ = _call_and_accept(
                chunk_cards, per_chunk_assets, chunk_index)
            if ok:
                continue
            context_audit["fallback_splits"].append({
                "chunk": chunk_index,
                "cards": len(chunk_cards),
                "fallback": "split_single_card",
            })
            print(
                f"WARNING: proposer chunk {chunk_index}/{len(chunks)} returned no valid "
                f"JSON; splitting into {len(chunk_cards)} single-card calls "
                f"(meta={dict(getattr(model, 'last_meta', {}) or {})})",
                file=sys.stderr,
            )
            for sub_index, single_card in enumerate(chunk_cards, start=1):
                sub_ok, sub_raw = _call_and_accept(
                    [single_card], 1, chunk_index, sub_index)
                if sub_ok:
                    continue
                raw_path = Path(args.out).with_suffix(
                    f".chunk{chunk_index}.{sub_index}.raw.txt")
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_text(sub_raw or "", encoding="utf-8")
                meta = dict(getattr(model, "last_meta", {}) or {})
                raise SystemExit(
                    f"proposer model returned no valid JSON object at chunk "
                    f"{chunk_index}.{sub_index}/{len(chunks)} even after single-card "
                    f"fallback; raw saved to {raw_path}; meta={meta}; "
                    f"preview={sub_raw[:300]!r}")

        if args.coverage_aware:
            proposed = select_coverage_assets(
                accepted_all, cards, max_assets=args.max_assets)
        else:
            accepted_all.sort(key=lambda asset: (
                -int((asset.get("provenance") or {}).get("support") or 0),
                str(asset.get("asset_id") or ""),
            ))
            proposed = _dedupe_assets(accepted_all)[:args.max_assets]
        context_audit["chunks"] = len(chunks)
        context_audit["parse_failures"] = parse_failures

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
        "coverage_aware": bool(args.coverage_aware),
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
        "context": context_audit,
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
