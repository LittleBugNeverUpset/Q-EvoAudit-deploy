#!/usr/bin/env python3
"""Zero-GPU candidate/actionability preflight for the 23 v2 LORO folds.

For each fold this script:

1. runs the deterministic coverage-aware proposer on the training failure
   cards with split hint/route quotas and route shape coverage (defaults:
   ``max_hint_assets=12``, ``max_route_assets=16``, ``min_support=2``,
   ``route_shape_coverage=true``);
2. validates candidates and applies the shape/actionability gate;
3. replays strict and two-stage retrieval on the held-out repo using the
   runtime ``top_k=3`` semantics, and counts prompt rendering via
   ``render_experience_hints``;
4. replays the four executable S0 route hooks (gap fill, supplemental
   fallback, pre-abstain, pre-resolution) against the frozen A0 baseline
   row shapes;
5. reports target-family availability/recall and cross-language precision.

This is a deterministic diagnostic only.  It does not call a model, promote
assets, or touch the sealed W4-heldout / unseen-dev / test_v1 sets.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SERVER = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]
if str(SERVER) not in sys.path:
    sys.path.insert(0, str(SERVER))

from m2agent.experience import (  # noqa: E402
    ALLOWED_TOOLS,
    apply_experience_tool_routes,
    condition_matches,
    evidence_policy_violations,
    find_experience_tool_route,
    load_assets,
    privacy_scan_failure_cards,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
)
from m2agent.experience_evolution import (  # noqa: E402
    failure_card_shape,
    privacy_scan_assets,
    read_jsonl,
    score_row,
    shape_gate_violations,
)
from m2agent.s0 import _field_applicable, _field_required  # noqa: E402

DEFAULT_FOLDS = (
    ROOT / "deploy/m2-server/data/rsi_batches/loro_seen_expansion_pqc_name_v2"
)
DEFAULT_LABELS = (
    ROOT
    / "data-module/expansion/seen_expansion_pool_v2/seen_expansion_466_labels.jsonl"
)
DEFAULT_CANDIDATES = (
    ROOT
    / "deploy/m2-server/data/experience/loro_seen_expansion_pqc_name_v2_deterministic_v5"
)
DEFAULT_OUT_JSON = (
    ROOT
    / "data-module/expansion/seen_expansion_pool_v2/"
    "seen_expansion_466_pqc_name_v2_folds_preflight_v5.json"
)
DEFAULT_OUT_MD = (
    ROOT
    / "data-module/expansion/seen_expansion_pool_v2/"
    "seen_expansion_466_pqc_name_v2_folds_preflight_v5.md"
)
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")
PRE_ABSTAIN_GAP_FIELDS = set(CRYPTO_FIELDS) | {"usage"}
PRE_RESOLUTION_FIELDS = set(CRYPTO_FIELDS) | {"usage"}
SCHEMA_PROFILE = "expansion-v1"
RETRIEVAL_POLICY = "two_stage_tool_route_exact_language_v1"
MAX_TASKS_PER_ROUND = 2
PHASES = ("gap_fill", "fallback", "pre_abstain", "pre_resolution")


def _json_load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _rel_to_server(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(SERVER.resolve()))
    except ValueError:
        return str(path)


def _route_field(asset: dict[str, Any]) -> str:
    when_gap = (asset.get("action") or {}).get("when_gap")
    if isinstance(when_gap, list):
        return str(when_gap[0]) if when_gap else ""
    return str(when_gap or "")


def _target_family(label: dict[str, Any]) -> tuple[str, str] | None:
    primitive = str(label.get("primitive") or "").strip()
    usage = str(label.get("usage_context") or "").strip()
    if (not primitive or not usage or primitive.upper() == "UNKNOWN"
            or usage.lower() == "unknown"):
        return None
    return primitive, usage


def _asset_target_families(
    assets: list[dict[str, Any]],
    cards: list[dict[str, Any]],
) -> dict[str, set[tuple[str, str]]]:
    cards_by_id = {
        str(card.get("card_id") or ""): card for card in cards
        if card.get("card_id")
    }
    out: dict[str, set[tuple[str, str]]] = {}
    for asset in assets:
        asset_id = str(asset.get("asset_id") or "")
        if not asset_id:
            continue
        source_ids = (asset.get("provenance") or {}).get("source_card_ids") or []
        matched = [
            cards_by_id[str(cid)] for cid in source_ids
            if str(cid) in cards_by_id
        ]
        if not matched:
            when = asset.get("when") or {}
            matched = [
                card for card in cards
                if condition_matches(when, card.get("structural") or {})
            ]
        families: set[tuple[str, str]] = set()
        for card in matched:
            family = _target_family(card.get("target") or {})
            if family is not None:
                families.add(family)
        out[asset_id] = families
    return out


def _evaluate_assets(
    assets: list[dict[str, Any]],
    cards: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    out = []
    for asset in assets:
        when = asset.get("when") or {}
        matched = [
            card for card in cards
            if condition_matches(when, card.get("structural") or {})
        ]
        shapes = Counter(failure_card_shape(card) for card in matched)
        violations = shape_gate_violations(asset, matched)
        out.append({
            "asset_id": asset.get("asset_id"),
            "asset_type": asset.get("asset_type"),
            "title": asset.get("title"),
            "when": when,
            "when_gap": _route_field(asset),
            "allow_pre_abstain": bool(
                (asset.get("action") or {}).get("allow_pre_abstain")),
            "allow_pre_resolution": bool(
                (asset.get("action") or {}).get("allow_pre_resolution")),
            "status": asset.get("status"),
            "matched_cards": len(matched),
            "matched_shapes": dict(shapes),
            "gate_pass": not violations,
            "violations": violations,
            "evidence_policy_violations": evidence_policy_violations(asset),
        })
    return out


def _phase_events(
    retrieved: list[dict[str, Any]],
    ticket: dict[str, Any],
    row: dict[str, Any],
) -> list[dict[str, Any]]:
    """Replay the S0 runtime hooks against one baseline row shape."""
    events: list[dict[str, Any]] = []
    gaps = [gap for gap in (row.get("gaps") or []) if isinstance(gap, dict)]
    tool_calls = int(row.get("tool_calls") or 0)
    rounds = int(row.get("rounds") or 0)

    # Programmatic gap loop: mirrors S0 per-round execution.
    # 1) a route fills a gap that has no model-selected tool (gap_fill);
    # 2) a route supplements a valid model-selected tool when a per-round
    #    slot remains (fallback; it never overwrites the model tool).
    executed = 0
    for gap in gaps:
        if executed >= MAX_TASKS_PER_ROUND:
            break
        field = str(gap.get("field") or "")
        current_tool = gap.get("tool")
        hint = find_experience_tool_route(retrieved, field)
        route_filled = False
        if hint is not None and current_tool not in ALLOWED_TOOLS:
            gap_copy = copy.deepcopy(gap)
            gap_copy["tool"] = None
            gap_copy["args"] = {}
            applied = apply_experience_tool_routes(
                [gap_copy], [hint], ticket, only_missing=True)
            if applied:
                route_filled = True
                executed += 1
                events.append({
                    "phase": "gap_fill",
                    "asset_id": hint.get("asset_id"),
                    "field": field,
                    "tool": (hint.get("action") or {}).get("tool"),
                })
        if current_tool not in ALLOWED_TOOLS:
            # S0 skips gaps that still have no valid tool (including filled
            # routes, which already ran inside the route-fill branch).
            continue
        executed += 1
        if (hint is not None and not route_filled
                and executed < MAX_TASKS_PER_ROUND):
            route_gap = {
                "field": field,
                "gap_type": str(gap.get("gap_type") or ""),
                "why": str(gap.get("why") or ""),
                "tool": None,
                "args": {},
            }
            applied = apply_experience_tool_routes(
                [route_gap], [hint], ticket, only_missing=True)
            if applied:
                route_tool = (hint.get("action") or {}).get("tool")
                route_args = route_gap.get("args") or {}
                model_args = gap.get("args") or {}
                if route_tool == current_tool and route_args == model_args:
                    continue
                executed += 1
                events.append({
                    "phase": "fallback",
                    "asset_id": hint.get("asset_id"),
                    "field": field,
                    "tool": route_tool,
                })

    # Pre-abstain hook: only fires before accepting an abstain.
    if (row.get("status") == "abstain" and tool_calls == 0 and rounds < 3):
        for hint in retrieved:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_abstain")):
                continue
            when_gap = action.get("when_gap")
            gap_field = (when_gap[0] if isinstance(when_gap, list) and when_gap
                         else when_gap)
            if str(gap_field or "") not in PRE_ABSTAIN_GAP_FIELDS:
                continue
            route_gap = {
                "field": str(gap_field),
                "gap_type": "pre_abstain_route",
                "why": "preflight pre-abstain hook",
                "tool": None,
                "args": {},
            }
            applied = apply_experience_tool_routes(
                [route_gap], [hint], ticket, only_missing=True)
            if applied:
                events.append({
                    "phase": "pre_abstain",
                    "asset_id": hint.get("asset_id"),
                    "field": str(gap_field),
                    "tool": action.get("tool"),
                })
                break

    # Pre-resolution hook: fires only after a non-abstain payload with no gaps.
    fact = row.get("fact") or {}
    if (row.get("status") == "accepted" and tool_calls == 0
            and not gaps and rounds < 3):
        for hint in retrieved:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_resolution")):
                continue
            when_gap = action.get("when_gap")
            fields = when_gap if isinstance(when_gap, list) else [when_gap]
            applied_event = None
            for field in fields:
                field = str(field or "")
                if field not in PRE_RESOLUTION_FIELDS:
                    continue
                if field == "usage":
                    usage_value = str(
                        fact.get("usage") or "").strip().lower()
                    if usage_value not in {"", "unknown"}:
                        continue
                    primitive = str(fact.get("primitive") or "").strip()
                    if not primitive or primitive.upper() == "UNKNOWN":
                        continue
                else:
                    if fact.get(field) is not None:
                        continue
                    if not (field == "primitive" or _field_applicable(
                            field, fact.get("primitive"),
                            schema_profile=SCHEMA_PROFILE)):
                        continue
                    if field != "primitive":
                        candidate = ticket.get("candidate") or {}
                        slots = {
                            str(slot or "").strip().lower()
                            for slot in (candidate.get("unresolved_slots") or [])
                        }
                        if "usage_role" in slots:
                            slots.add("usage")
                        if (not _field_required(
                                field, fact.get("primitive"), ticket,
                                schema_profile=SCHEMA_PROFILE)
                                and field not in slots):
                            continue
                route_gap = {
                    "field": field,
                    "gap_type": "pre_resolution_route",
                    "why": "preflight pre-resolution hook",
                    "tool": None,
                    "args": {},
                }
                applied = apply_experience_tool_routes(
                    [route_gap], [hint], ticket, only_missing=True)
                if applied:
                    applied_event = {
                        "phase": "pre_resolution",
                        "asset_id": hint.get("asset_id"),
                        "field": field,
                        "tool": action.get("tool"),
                    }
                    break
            if applied_event:
                events.append(applied_event)
                break

    return events


def _retrieve_payload(
    assets: list[dict[str, Any]],
    features: dict[str, Any],
    mode: str,
) -> list[dict[str, Any]]:
    return retrieve_assets(
        assets, features, top_k=3, statuses=("candidate",),
        retrieval_mode=mode)


def _simulate_fold(
    assets: list[dict[str, Any]],
    families: dict[str, set[tuple[str, str]]],
    gate_pass_ids: set[str],
    ticket_rows: list[dict[str, Any]],
    rows: dict[str, dict[str, Any]],
    labels: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    asset_by_id = {str(a.get("asset_id")): a for a in assets}
    asset_stats: dict[str, dict[str, Any]] = {}
    for asset in assets:
        aid = str(asset.get("asset_id"))
        asset_stats[aid] = {
            "asset_id": aid,
            "asset_type": asset.get("asset_type"),
            "title": asset.get("title"),
            "when": asset.get("when") or {},
            "when_gap": _route_field(asset),
            "allow_pre_abstain": bool(
                (asset.get("action") or {}).get("allow_pre_abstain")),
            "allow_pre_resolution": bool(
                (asset.get("action") or {}).get("allow_pre_resolution")),
            "target_families": sorted(
                [list(f) for f in families.get(aid, set())]),
            "retrieved_strict": 0,
            "retrieved_two_stage": 0,
            "rendered_strict": 0,
            "rendered_two_stage": 0,
            "action_events_strict": 0,
            "action_events_two_stage": 0,
            "actionable_tickets_strict": set(),
            "actionable_tickets_two_stage": set(),
            "action_phases": Counter(),
        }

    summary = {
        "tickets": len(ticket_rows),
        "under_tickets": 0,
        "under_with_family": 0,
        "retrieved_strict": 0,
        "retrieved_two_stage": 0,
        "under_retrieved_strict": 0,
        "under_retrieved_two_stage": 0,
        "rendered_strict": 0,
        "rendered_two_stage": 0,
        "under_rendered_strict": 0,
        "under_rendered_two_stage": 0,
        "hint_injected_strict": 0,
        "hint_injected_two_stage": 0,
        "hint_injected_under_strict": 0,
        "hint_injected_under_two_stage": 0,
        "route_rendered_strict": 0,
        "route_rendered_two_stage": 0,
        "actionable_strict_tickets": set(),
        "actionable_two_stage_tickets": set(),
        "actionable_under_strict_tickets": set(),
        "actionable_under_two_stage_tickets": set(),
        "phase_events_strict": Counter(),
        "phase_events_two_stage": Counter(),
        "phase_under_events_strict": Counter(),
        "phase_under_events_two_stage": Counter(),
        "cross_language_top1_strict": 0,
        "cross_language_top1_two_stage": 0,
        "top1_asset_language_missing_strict": 0,
        "top1_asset_language_missing_two_stage": 0,
        "semantic_scores": [],
        "family_available_tickets": 0,
        "family_available_gate_pass_tickets": 0,
        "family_recalled_strict_tickets": 0,
        "family_recalled_two_stage_tickets": 0,
        "under_family_available_tickets": 0,
        "under_family_available_gate_pass_tickets": 0,
        "under_family_recalled_strict_tickets": 0,
        "under_family_recalled_two_stage_tickets": 0,
    }
    family_stats: dict[tuple[str, str], dict[str, Any]] = {}
    per_ticket: list[dict[str, Any]] = []

    for ticket in ticket_rows:
        tid = str(ticket.get("ticket_id"))
        row = rows.get(tid) or {}
        label = labels.get(tid) or {}
        score = score_row(row, ticket, label)
        under = bool(score.get("under"))
        family = _target_family(label)
        features = ticket_features(ticket)
        ticket_summary: dict[str, Any] = {
            "ticket_id": tid,
            "baseline_under": int(under),
            "target_family": list(family) if family else None,
            "strict": {},
            "two_stage": {},
        }
        if under:
            summary["under_tickets"] += 1
            if family:
                summary["under_with_family"] += 1
        fstat = None
        family_available = False
        family_gate_pass_available = False
        if family:
            fstat = family_stats.setdefault(family, {
                "tickets": 0,
                "under_tickets": 0,
                "available_tickets": 0,
                "available_gate_pass_tickets": 0,
                "recalled_strict_tickets": 0,
                "recalled_two_stage_tickets": 0,
                "under_available_tickets": 0,
                "under_available_gate_pass_tickets": 0,
                "under_recalled_strict_tickets": 0,
                "under_recalled_two_stage_tickets": 0,
            })
            fstat["tickets"] += 1
            if under:
                fstat["under_tickets"] += 1
            for aid in asset_stats:
                if family in families.get(aid, set()):
                    family_available = True
                    if aid in gate_pass_ids:
                        family_gate_pass_available = True
            if family_available:
                summary["family_available_tickets"] += 1
                fstat["available_tickets"] += 1
                if under:
                    summary["under_family_available_tickets"] += 1
                    fstat["under_available_tickets"] += 1
            if family_gate_pass_available:
                summary["family_available_gate_pass_tickets"] += 1
                fstat["available_gate_pass_tickets"] += 1
                if under:
                    summary[
                        "under_family_available_gate_pass_tickets"] += 1
                    fstat["under_available_gate_pass_tickets"] += 1

        for mode in ("strict", "two_stage"):
            retrieved = _retrieve_payload(assets, features, mode)
            rendered = render_experience_hints(retrieved, ticket=ticket)
            retrieved_ids = [str(item.get("asset_id") or "") for item in retrieved]
            rendered_ids = [str(item.get("id") or "") for item in rendered]
            hint_retrieved = [
                item for item in retrieved
                if item.get("asset_type") == "evidence_hint"
            ]
            route_retrieved = [
                item for item in retrieved
                if item.get("asset_type") == "tool_route"
            ]
            hint_rendered = [
                item for item in rendered
                if item.get("type") == "evidence_hint"
            ]
            route_rendered = [
                item for item in rendered
                if item.get("type") == "tool_route"
            ]
            events = _phase_events(retrieved, ticket, row)
            action_by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for event in events:
                action_by_asset[str(event.get("asset_id"))].append(event)

            if retrieved:
                summary[f"retrieved_{mode}"] += 1
                if under:
                    summary[f"under_retrieved_{mode}"] += 1
            if rendered:
                summary[f"rendered_{mode}"] += 1
                if under:
                    summary[f"under_rendered_{mode}"] += 1
            if hint_retrieved:
                summary[f"hint_injected_{mode}"] += 1
                if under:
                    summary[f"hint_injected_under_{mode}"] += 1
            if route_rendered:
                summary[f"route_rendered_{mode}"] += 1
            if events:
                summary[f"actionable_{mode}_tickets"].add(tid)
                if under:
                    summary[f"actionable_under_{mode}_tickets"].add(tid)
                for event in events:
                    summary[f"phase_events_{mode}"][event["phase"]] += 1
                    if under:
                        summary[f"phase_under_events_{mode}"][event["phase"]] += 1

            top1 = retrieved[0] if retrieved else None
            asset_lang = ""
            if top1 is not None:
                asset = asset_by_id.get(str(top1.get("asset_id"))) or {}
                asset_lang = str((asset.get("when") or {}).get("language") or "")
                if not asset_lang:
                    summary[f"top1_asset_language_missing_{mode}"] += 1
                elif asset_lang != str(ticket.get("language") or ""):
                    summary[f"cross_language_top1_{mode}"] += 1
                if mode == "two_stage" and top1.get("semantic_score") is not None:
                    summary["semantic_scores"].append(
                        float(top1["semantic_score"]))

            # Update per-asset retrieval/rendering/actionability stats.
            for item in retrieved:
                aid = str(item.get("asset_id") or "")
                if aid in asset_stats:
                    asset_stats[aid][f"retrieved_{mode}"] += 1
            for rid in rendered_ids:
                if rid in asset_stats:
                    asset_stats[rid][f"rendered_{mode}"] += 1
            for aid, aid_events in action_by_asset.items():
                if aid not in asset_stats:
                    continue
                asset_stats[aid][f"action_events_{mode}"] += len(aid_events)
                asset_stats[aid][f"actionable_tickets_{mode}"].add(tid)
                for event in aid_events:
                    asset_stats[aid]["action_phases"][event["phase"]] += 1

            # Target-family recall at runtime top-k=3.
            family_recalled = False
            if family is not None:
                recalled_families: set[tuple[str, str]] = set()
                for item in retrieved:
                    aid = str(item.get("asset_id") or "")
                    recalled_families |= families.get(aid, set())
                family_recalled = family in recalled_families
                if family_recalled:
                    summary[f"family_recalled_{mode}_tickets"] += 1
                    fstat[f"recalled_{mode}_tickets"] += 1
                    if under:
                        summary[f"under_family_recalled_{mode}_tickets"] += 1
                        fstat[f"under_recalled_{mode}_tickets"] += 1

            ticket_summary[mode] = {
                "retrieved_ids": retrieved_ids,
                "rendered_ids": rendered_ids,
                "hint_injected": len(hint_rendered),
                "route_rendered": len(route_rendered),
                "action_events": events,
                "top1_asset_id": retrieved_ids[0] if retrieved_ids else None,
                "top1_semantic_score": (
                    retrieved[0].get("semantic_score") if retrieved else None),
                "cross_language_top1": bool(
                    top1 is not None and asset_lang
                    and asset_lang != str(ticket.get("language") or "")),
                "family_available": family_available,
                "family_gate_pass_available": family_gate_pass_available,
                "family_recalled": family_recalled,
            }
        per_ticket.append(ticket_summary)

    # Strip sets/Counter objects to JSON-safe forms.
    for aid, stat in asset_stats.items():
        stat["actionable_tickets_strict"] = sorted(
            stat["actionable_tickets_strict"])
        stat["actionable_tickets_two_stage"] = sorted(
            stat["actionable_tickets_two_stage"])
        stat["action_phases"] = dict(stat["action_phases"])
        route = stat["asset_type"] == "tool_route"
        if route:
            actionable = bool(
                stat["actionable_tickets_strict"]
                or stat["actionable_tickets_two_stage"])
            stat["inert_verdict"] = "NON-INERT" if actionable else "INERT"
        else:
            injected = bool(
                stat["rendered_strict"] or stat["rendered_two_stage"])
            stat["inert_verdict"] = (
                "PROMPT-INJECTED" if injected else "INERT")

    json_summary = dict(summary)
    for key in (
        "actionable_strict_tickets",
        "actionable_two_stage_tickets",
        "actionable_under_strict_tickets",
        "actionable_under_two_stage_tickets",
    ):
        json_summary[key] = sorted(json_summary[key])
    for key in (
        "phase_events_strict",
        "phase_events_two_stage",
        "phase_under_events_strict",
        "phase_under_events_two_stage",
    ):
        json_summary[key] = dict(json_summary[key])
    sem = json_summary.pop("semantic_scores")
    json_summary["semantic_score_count"] = len(sem)
    json_summary["semantic_score_mean"] = (
        round(sum(sem) / len(sem), 4) if sem else None)
    json_summary["semantic_score_sum"] = round(sum(sem), 4) if sem else 0.0
    json_summary["semantic_score_min"] = round(min(sem), 4) if sem else None
    json_summary["semantic_score_lt_025"] = sum(1 for s in sem if s < 0.25)
    json_summary["semantic_score_lt_050"] = sum(1 for s in sem if s < 0.50)

    return {
        "summary": json_summary,
        "families": {
            f"{prim}\u0000{usage}": values
            for (prim, usage), values in sorted(family_stats.items())
        },
        "assets": [asset_stats[aid] for aid in sorted(asset_stats)],
        "tickets": per_ticket,
        "_gate_pass_ids": gate_pass_ids,
    }


def _run_proposer(
    fold_dir: Path,
    cards_path: Path,
    candidates_path: Path,
    summary_path: Path,
    *,
    max_assets: int,
    max_hint_assets: int | None,
    max_route_assets: int | None,
    min_support: int,
    min_route_support: int,
    prefer_routes: bool,
    coarse_routes: bool,
    allow_usage_pre_resolution: bool,
    route_shape_coverage: bool,
) -> dict[str, Any]:
    cmd = [
        sys.executable,
        "scripts/propose_experience_assets.py",
        "--cards", _rel_to_server(cards_path),
        "--out", _rel_to_server(candidates_path),
        "--summary", _rel_to_server(summary_path),
        "--mode", "deterministic",
        "--coverage-aware",
        "--max-assets", str(max_assets),
        "--min-support", str(min_support),
        "--min-route-support", str(min_route_support),
        "--proposer-version", "deterministic_v4",
        "--round", "0",
        "--generation", "0",
    ]
    if max_hint_assets is not None:
        cmd.extend(["--max-hint-assets", str(max_hint_assets)])
    if max_route_assets is not None:
        cmd.extend(["--max-route-assets", str(max_route_assets)])
    if prefer_routes:
        cmd.append("--prefer-routes")
    if coarse_routes:
        cmd.append("--coarse-routes")
    if allow_usage_pre_resolution:
        cmd.append("--allow-usage-pre-resolution")
    if route_shape_coverage:
        cmd.append("--route-shape-coverage")
    proc = subprocess.run(
        cmd, cwd=SERVER, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"proposer failed for {fold_dir.name}: {proc.stderr or proc.stdout}")
    return _json_load(summary_path)


def _new_pool_summary() -> dict[str, Any]:
    return {
        "candidate_rows": 0,
        "candidate_by_type": {},
        "gate_pass_rows": 0,
        "route_rows": 0,
        "route_gate_pass": 0,
        "route_non_inert": 0,
        "route_gate_pass_non_inert": 0,
        "hint_rows": 0,
        "hint_injected_assets": 0,
        "eval_tickets": 0,
        "under_tickets": 0,
        "retrieved_strict": 0,
        "retrieved_two_stage": 0,
        "under_retrieved_strict": 0,
        "under_retrieved_two_stage": 0,
        "rendered_strict": 0,
        "rendered_two_stage": 0,
        "under_rendered_strict": 0,
        "under_rendered_two_stage": 0,
        "hint_injected_strict": 0,
        "hint_injected_two_stage": 0,
        "hint_injected_under_strict": 0,
        "hint_injected_under_two_stage": 0,
        "route_rendered_strict": 0,
        "route_rendered_two_stage": 0,
        "family_available_tickets": 0,
        "family_available_gate_pass_tickets": 0,
        "family_recalled_strict_tickets": 0,
        "family_recalled_two_stage_tickets": 0,
        "under_family_available_tickets": 0,
        "under_family_available_gate_pass_tickets": 0,
        "under_family_recalled_strict_tickets": 0,
        "under_family_recalled_two_stage_tickets": 0,
        "actionable_strict_tickets": 0,
        "actionable_two_stage_tickets": 0,
        "actionable_under_strict_tickets": 0,
        "actionable_under_two_stage_tickets": 0,
        "phase_events_strict": Counter(),
        "phase_events_two_stage": Counter(),
        "phase_under_events_strict": Counter(),
        "phase_under_events_two_stage": Counter(),
        "cross_language_top1_strict": 0,
        "cross_language_top1_two_stage": 0,
        "top1_asset_language_missing_strict": 0,
        "top1_asset_language_missing_two_stage": 0,
        "semantic_score_count": 0,
        "semantic_score_sum": 0.0,
        "semantic_score_min": None,
        "semantic_score_lt_025": 0,
        "semantic_score_lt_050": 0,
        "families": {},
    }


METRIC_SUM_KEYS = (
    "retrieved_strict", "retrieved_two_stage",
    "under_retrieved_strict", "under_retrieved_two_stage",
    "rendered_strict", "rendered_two_stage",
    "under_rendered_strict", "under_rendered_two_stage",
    "hint_injected_strict", "hint_injected_two_stage",
    "hint_injected_under_strict", "hint_injected_under_two_stage",
    "route_rendered_strict", "route_rendered_two_stage",
    "family_available_tickets", "family_available_gate_pass_tickets",
    "family_recalled_strict_tickets",
    "family_recalled_two_stage_tickets",
    "under_family_available_tickets",
    "under_family_available_gate_pass_tickets",
    "under_family_recalled_strict_tickets",
    "under_family_recalled_two_stage_tickets",
    "cross_language_top1_strict", "cross_language_top1_two_stage",
    "top1_asset_language_missing_strict",
    "top1_asset_language_missing_two_stage",
    "semantic_score_count", "semantic_score_lt_025", "semantic_score_lt_050",
)


def _acquire_families(pooled: dict[str, Any],
                      families: dict[str, dict[str, Any]]) -> None:
    for family, fstats in families.items():
        key = family.replace("\u0000", " | ")
        target = pooled.setdefault(key, {
            "tickets": 0,
            "under_tickets": 0,
            "available_tickets": 0,
            "available_gate_pass_tickets": 0,
            "recalled_strict_tickets": 0,
            "recalled_two_stage_tickets": 0,
            "under_available_tickets": 0,
            "under_available_gate_pass_tickets": 0,
            "under_recalled_strict_tickets": 0,
            "under_recalled_two_stage_tickets": 0,
        })
        for field, value in fstats.items():
            target[field] += int(value or 0)


def _acquire_metrics(pooled: dict[str, Any],
                     metrics: dict[str, Any],
                     families: dict[str, dict[str, Any]]) -> None:
    pooled["eval_tickets"] += int(metrics["tickets"])
    pooled["under_tickets"] += int(metrics["under_tickets"])
    for key in METRIC_SUM_KEYS:
        if key in metrics:
            pooled[key] += int(metrics[key] or 0)
    pooled["semantic_score_sum"] = round(
        float(pooled.get("semantic_score_sum") or 0.0)
        + float(metrics.get("semantic_score_sum") or 0.0), 4)
    score_min = metrics.get("semantic_score_min")
    if score_min is not None:
        current = pooled.get("semantic_score_min")
        pooled["semantic_score_min"] = (
            min(current, score_min) if current is not None else score_min)
    for key in (
        "actionable_strict_tickets", "actionable_two_stage_tickets",
        "actionable_under_strict_tickets", "actionable_under_two_stage_tickets",
    ):
        pooled[key] += len(metrics[key])
    pooled["phase_events_strict"].update(metrics["phase_events_strict"])
    pooled["phase_events_two_stage"].update(metrics["phase_events_two_stage"])
    pooled["phase_under_events_strict"].update(
        metrics["phase_under_events_strict"])
    pooled["phase_under_events_two_stage"].update(
        metrics["phase_under_events_two_stage"])
    _acquire_families(pooled["_families"], families)


def _finalize_pool(pooled: dict[str, Any]) -> dict[str, Any]:
    out = dict(pooled)
    out["phase_events_strict"] = dict(pooled["phase_events_strict"])
    out["phase_events_two_stage"] = dict(pooled["phase_events_two_stage"])
    out["phase_under_events_strict"] = dict(
        pooled["phase_under_events_strict"])
    out["phase_under_events_two_stage"] = dict(
        pooled["phase_under_events_two_stage"])
    out["families"] = dict(sorted(pooled["_families"].items()))
    out.pop("_families", None)
    count = int(out.get("semantic_score_count") or 0)
    total = float(out.get("semantic_score_sum") or 0.0)
    out["semantic_score_mean"] = round(total / count, 4) if count else None
    return out


def _format_pct(num: int, den: int) -> str:
    return f"{num}/{den} ({(num / den * 100):.1f}%)" if den else f"{num}/0"


def _base_summary_lines(summary: dict[str, Any]) -> list[str]:
    return [
        f"- Candidate assets: {summary['candidate_rows']} rows, "
        f"{summary['candidate_unique_assets']} unique asset IDs "
        f"({summary['candidate_by_type']})",
        f"- Shape-gate pass: {summary['gate_pass_rows']}/{summary['candidate_rows']}; "
        f"route gate pass {summary['route_gate_pass']}/{summary['route_rows']}",
        f"- Route non-inert: {summary['route_non_inert']}/{summary['route_rows']} "
        f"(gate-pass non-inert "
        f"{summary['route_gate_pass_non_inert']}/{summary['route_gate_pass']})",
        f"- Evidence hints prompt-injected: {summary['hint_injected_assets']}"
        f"/{summary['hint_rows']}",
        f"- Held-out tickets: {summary['eval_tickets']} "
        f"(baseline under {summary['under_tickets']})",
        f"- Any candidate retrieved (strict / two-stage): "
        f"{_format_pct(summary['retrieved_strict'], summary['eval_tickets'])} / "
        f"{_format_pct(summary['retrieved_two_stage'], summary['eval_tickets'])}",
        f"- Baseline-under retrieved (strict / two-stage): "
        f"{_format_pct(summary['under_retrieved_strict'], summary['under_tickets'])} / "
        f"{_format_pct(summary['under_retrieved_two_stage'], summary['under_tickets'])}",
        f"- Target-family available on under tickets (any / gate-pass): "
        f"{_format_pct(summary['under_family_available_tickets'], summary['under_tickets'])} / "
        f"{_format_pct(summary['under_family_available_gate_pass_tickets'], summary['under_tickets'])}",
        f"- Target-family recalled on under tickets (strict / two-stage): "
        f"{_format_pct(summary['under_family_recalled_strict_tickets'], summary['under_tickets'])} / "
        f"{_format_pct(summary['under_family_recalled_two_stage_tickets'], summary['under_tickets'])}",
        f"- Executable route action events (strict / two-stage): "
        f"{summary['actionable_strict_tickets']} / "
        f"{summary['actionable_two_stage_tickets']} tickets "
        f"(under: {summary['actionable_under_strict_tickets']} / "
        f"{summary['actionable_under_two_stage_tickets']})",
        f"- Route phases strict: {summary['phase_events_strict']}; "
        f"two-stage: {summary['phase_events_two_stage']}",
        f"- Route under phases strict: {summary['phase_under_events_strict']}; "
        f"two-stage: {summary['phase_under_events_two_stage']}",
        f"- Cross-language top-1 (strict / two-stage): "
        f"{summary['cross_language_top1_strict']}/{summary['retrieved_strict']} / "
        f"{summary['cross_language_top1_two_stage']}/{summary['retrieved_two_stage']}",
        f"- Two-stage top-1 semantic score: mean "
        f"{summary['semantic_score_mean']}, min {summary['semantic_score_min']}, "
        f"<0.25 {summary['semantic_score_lt_025']}, <0.50 "
        f"{summary['semantic_score_lt_050']}",
    ]


def _render_md(report: dict[str, Any]) -> str:
    summary = report["summary"]
    gate = report["gate_pass_summary"]
    folds = report["folds"]
    lines = [
        f"# {report.get('title', 'Seen Expansion 466 — 23-fold Zero-GPU Preflight')}",
        "",
        f"Version: `{report['version']}`",
        "",
        f"Scope: {report['scope'].get('scope_description', '23 repo-level LORO folds over the frozen seen-expansion v2 pool (466 tickets / 23 repos), using the frozen 466 A0 baseline (`w5-pqc-name-fix-v1`)')}. "
        "Retrieval policy: "
        f"`{report['scope'].get('retrieval_policy')}`. No model/GPU call; "
        "no asset promotion; W4-heldout 152, unseen-dev 154, and test_v1 "
        "untouched.",
        "",
        "## Overall — gate-passing candidates only (primary)",
        "",
        *_base_summary_lines(gate),
        "",
        "## Overall — all deterministic candidates (diagnostic only)",
        "",
        "Diagnostic only: v3 deterministic proposals are filtered by the "
        "shape gate before output, so any remaining violation rows here "
        "indicate a mismatch between proposer and preflight card matching.",
        "",
        *_base_summary_lines(summary),
        f"- Gate violations: {summary['violation_counts']}",
        "",
        "## Per-fold (gate-passing candidate set)",
        "",
        "| fold | repo | eval | under | gate/assets | route gate-pass non-inert/gate-pass | "
        "under retr S/2S | under family avail | under family recall S/2S | "
        "action S/2S (under) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for fold in folds:
        m = fold["metrics_gate_pass"]
        lines.append(
            f"| {fold['fold_id']} | {fold['heldout_repo']} | "
            f"{m['tickets']} | {m['under_tickets']} | "
            f"{fold['gate_pass_rows']}/{fold['candidate_rows']} | "
            f"{fold['route_gate_pass_non_inert']}/{fold['route_gate_pass']} | "
            f"{m['under_retrieved_strict']}/{m['under_retrieved_two_stage']} | "
            f"{m['under_family_available_tickets']} | "
            f"{m['under_family_recalled_strict_tickets']}/"
            f"{m['under_family_recalled_two_stage_tickets']} | "
            f"{len(m['actionable_strict_tickets'])}/"
            f"{len(m['actionable_two_stage_tickets'])} "
            f"({len(m['actionable_under_strict_tickets'])}/"
            f"{len(m['actionable_under_two_stage_tickets'])}) |")

    lines += [
        "",
        "## Target families (pooled across folds, gate-passing candidates)",
        "",
        "| family | tickets | under | under available | under gate-pass avail | "
        "under recall strict | under recall two-stage |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for family, stats in gate["families"].items():
        if not stats["tickets"]:
            continue
        lines.append(
            f"| `{family}` | {stats['tickets']} | {stats['under_tickets']} | "
            f"{stats['under_available_tickets']} | "
            f"{stats['under_available_gate_pass_tickets']} | "
            f"{stats['under_recalled_strict_tickets']} | "
            f"{stats['under_recalled_two_stage_tickets']} |")

    lines += [
        "",
        "## Notes and caveats",
        "",
        "- `under` means the frozen A0 baseline under-resolved a Complete ticket "
        "(`score_row`).",
        "- Actionability is a baseline-shape replay: S0 runtime semantics are "
        "mirrored (top-k=3, `render_experience_hints`, gap fill only when no "
        "model tool is present, supplemental fallback when a per-round slot "
        "remains, `allow_pre_abstain` / `allow_pre_resolution`), but outcome "
        "effects cannot be measured without a model trial.",
        "- Target-family availability uses asset provenance/matched training "
        "cards; recall uses retrieved assets at runtime top-k=3.",
        f"- Deterministic proposer settings: coverage-aware, "
        f"max_assets={report['scope']['proposer']['max_assets']}, "
        f"max_hint_assets="
        f"{report['scope']['proposer']['max_hint_assets']}, "
        f"max_route_assets="
        f"{report['scope']['proposer']['max_route_assets']}, "
        f"min_support={report['scope']['proposer']['min_support']}, "
        f"min_route_support="
        f"{report['scope']['proposer']['min_route_support']}, "
        f"prefer_routes="
        f"{report['scope']['proposer']['prefer_routes']}, "
        f"coarse_routes={report['scope']['proposer']['coarse_routes']}, "
        f"allow_usage_pre_resolution="
        f"{report['scope']['proposer']['allow_usage_pre_resolution']}, "
        f"route_shape_coverage="
        f"{report['scope']['proposer']['route_shape_coverage']}.",
        "- Gate-passing candidate simulation removes shape-gate-invalid assets "
        "before retrieval, matching the model-proposer acceptance path.",
        "",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--folds-dir", type=Path, default=DEFAULT_FOLDS)
    ap.add_argument("--labels", type=Path, default=DEFAULT_LABELS)
    ap.add_argument("--candidates-root", type=Path, default=DEFAULT_CANDIDATES)
    ap.add_argument("--out-json", type=Path, default=DEFAULT_OUT_JSON)
    ap.add_argument("--out-md", type=Path, default=DEFAULT_OUT_MD)
    ap.add_argument("--max-assets", type=int, default=28)
    ap.add_argument("--max-hint-assets", type=int, default=12)
    ap.add_argument("--max-route-assets", type=int, default=16)
    ap.add_argument("--min-support", type=int, default=2)
    ap.add_argument("--min-route-support", type=int, default=1)
    ap.add_argument("--prefer-routes", action=argparse.BooleanOptionalAction,
                    default=False)
    ap.add_argument("--coarse-routes", action=argparse.BooleanOptionalAction,
                    default=True)
    ap.add_argument("--allow-usage-pre-resolution",
                    action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--route-shape-coverage",
                    action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--reuse", action="store_true",
                    help="reuse existing candidates.jsonl without re-proposing")
    ap.add_argument("--report-version",
                    default="seen-expansion-466-v2-folds-preflight-v5")
    ap.add_argument("--folds-version",
                    default="seen-expansion-loro-fold-v2")
    ap.add_argument("--baseline",
                    default=("deploy/results/m4_w5_rsi_27b_a0_seen_expansion466_"
                             "pqc_name_v1/rep1/results.jsonl"))
    ap.add_argument("--title", default=None)
    ap.add_argument("--scope-description", default=None)
    args = ap.parse_args(argv)

    labels = {
        str(row["ticket_id"]): row for row in read_jsonl(args.labels)
    }
    fold_dirs = sorted(
        p for p in args.folds_dir.iterdir()
        if p.is_dir() and p.name.startswith("fold_"))
    if not fold_dirs:
        raise SystemExit(f"no folds found under {args.folds_dir}")

    args.candidates_root.mkdir(parents=True, exist_ok=True)
    fold_reports: list[dict[str, Any]] = []
    pooled_types: Counter = Counter()
    pooled_gate_types: Counter = Counter()
    pooled_violations: Counter = Counter()
    pooled_assets: dict[str, dict[str, Any]] = {}
    pooled_all = _new_pool_summary()
    pooled_all["_families"] = {}
    pooled_gate = _new_pool_summary()
    pooled_gate["_families"] = {}
    privacy_cards_total = 0
    privacy_cards_valid = 0
    schema_errors_total = 0

    for fold_dir in fold_dirs:
        fold_id = fold_dir.name
        manifest = _json_load(fold_dir / "fold_manifest.json")
        cards_path = fold_dir / "train_failure_cards.jsonl"
        eval_path = fold_dir / "eval_repo.jsonl"
        baseline_path = fold_dir / "baseline_A0_rep1.jsonl"
        cards = read_jsonl(cards_path)
        tickets = read_jsonl(eval_path)
        rows = {
            str(row["ticket_id"]): row for row in read_jsonl(baseline_path)
        }
        privacy_cards_total += len(cards)
        privacy_cards_valid += int(
            bool(privacy_scan_failure_cards(cards).get("valid")))

        out_dir = args.candidates_root / fold_id
        out_dir.mkdir(parents=True, exist_ok=True)
        candidates_path = out_dir / "candidates.jsonl"
        summary_path = out_dir / "proposal_summary.json"
        if not (args.reuse and candidates_path.is_file()):
            _run_proposer(
                fold_dir, cards_path, candidates_path, summary_path,
                max_assets=args.max_assets,
                max_hint_assets=args.max_hint_assets,
                max_route_assets=args.max_route_assets,
                min_support=args.min_support,
                min_route_support=args.min_route_support,
                prefer_routes=args.prefer_routes,
                coarse_routes=args.coarse_routes,
                allow_usage_pre_resolution=args.allow_usage_pre_resolution,
                route_shape_coverage=args.route_shape_coverage)
        assets = load_assets(candidates_path)
        privacy_assets = privacy_scan_assets(assets)
        schema_errors_total += sum(
            len(v) for v in (privacy_assets.get("errors") or {}).values())

        asset_eval = _evaluate_assets(assets, cards)
        gate_pass_ids = {
            item["asset_id"] for item in asset_eval if item["gate_pass"]
        }
        gate_assets = [
            asset for asset in assets
            if str(asset.get("asset_id")) in gate_pass_ids
        ]
        families = _asset_target_families(assets, cards)
        sim = _simulate_fold(
            assets, families, gate_pass_ids, tickets, rows, labels)
        sim_gate = _simulate_fold(
            gate_assets, families, gate_pass_ids, tickets, rows, labels)

        eval_by_id = {item["asset_id"]: item for item in asset_eval}
        gate_stats_by_id = {
            stat["asset_id"]: stat for stat in sim_gate["assets"]
        }
        merged_assets = []
        for stat in sim["assets"]:
            ev = eval_by_id.get(stat["asset_id"], {})
            merged = dict(stat)
            merged.update({
                "matched_cards": ev.get("matched_cards", 0),
                "matched_shapes": ev.get("matched_shapes", {}),
                "gate_pass": ev.get("gate_pass", False),
                "violations": ev.get("violations", []),
                "evidence_policy_violations": ev.get(
                    "evidence_policy_violations", []),
            })
            if stat["asset_id"] in gate_stats_by_id:
                gate_stat = gate_stats_by_id[stat["asset_id"]]
                merged["gate_pass_only"] = {
                    key: gate_stat.get(key)
                    for key in (
                        "retrieved_strict", "retrieved_two_stage",
                        "rendered_strict", "rendered_two_stage",
                        "action_events_strict", "action_events_two_stage",
                        "actionable_tickets_strict",
                        "actionable_tickets_two_stage",
                        "action_phases", "inert_verdict",
                    )
                }
            merged_assets.append(merged)
        merged_gate_assets = []
        for stat in sim_gate["assets"]:
            ev = eval_by_id.get(stat["asset_id"], {})
            merged = dict(stat)
            merged.update({
                "matched_cards": ev.get("matched_cards", 0),
                "matched_shapes": ev.get("matched_shapes", {}),
                "gate_pass": ev.get("gate_pass", False),
                "violations": ev.get("violations", []),
                "evidence_policy_violations": ev.get(
                    "evidence_policy_violations", []),
            })
            merged_gate_assets.append(merged)

        metrics = sim["summary"]
        metrics_gate = sim_gate["summary"]
        gate_by_type = Counter(
            str(a.get("asset_type")) for a in gate_assets)
        gate_route_non_inert = sum(
            1 for a in merged_gate_assets
            if a["asset_type"] == "tool_route"
            and a["inert_verdict"] == "NON-INERT")
        gate_hint_injected = sum(
            1 for a in merged_gate_assets
            if a["asset_type"] == "evidence_hint"
            and a["inert_verdict"] == "PROMPT-INJECTED")
        fold_report = {
            "fold_id": fold_id,
            "heldout_repo": manifest.get("heldout_repo"),
            "heldout_tickets": manifest.get("heldout_tickets"),
            "train_tickets": manifest.get("train_tickets"),
            "train_failure_cards": manifest.get("train_failure_cards"),
            "candidate_rows": len(assets),
            "candidate_by_type": dict(Counter(
                str(a.get("asset_type")) for a in assets)),
            "gate_pass_rows": sum(1 for i in asset_eval if i["gate_pass"]),
            "route_rows": sum(
                1 for a in assets if a.get("asset_type") == "tool_route"),
            "route_gate_pass": sum(
                1 for i in asset_eval
                if i["asset_type"] == "tool_route" and i["gate_pass"]),
            "route_non_inert": sum(
                1 for a in merged_assets
                if a["asset_type"] == "tool_route"
                and a["inert_verdict"] == "NON-INERT"),
            "route_gate_pass_non_inert": gate_route_non_inert,
            "hint_rows": sum(
                1 for a in assets if a.get("asset_type") == "evidence_hint"),
            "hint_injected_assets": sum(
                1 for a in merged_assets
                if a["asset_type"] == "evidence_hint"
                and a["inert_verdict"] == "PROMPT-INJECTED"),
            "gate_pass_by_type": dict(gate_by_type),
            "gate_route_rows": int(gate_by_type.get("tool_route", 0)),
            "gate_route_non_inert": gate_route_non_inert,
            "gate_hint_rows": int(gate_by_type.get("evidence_hint", 0)),
            "gate_hint_injected": gate_hint_injected,
            "violation_counts": dict(Counter(
                v.split(":", 1)[0]
                for i in asset_eval for v in i["violations"])),
            "evidence_policy_violation_rows": sum(
                1 for i in asset_eval if i.get("evidence_policy_violations")),
            "metrics": metrics,
            "metrics_gate_pass": metrics_gate,
            "assets": merged_assets,
            "assets_gate_pass": merged_gate_assets,
            "families": sim["families"],
            "families_gate_pass": sim_gate["families"],
            "tickets": sim["tickets"],
            "tickets_gate_pass": sim_gate["tickets"],
        }
        (out_dir / "preflight.json").write_text(
            json.dumps(fold_report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        fold_reports.append(fold_report)

        pooled_all["candidate_rows"] += len(assets)
        pooled_all["gate_pass_rows"] += fold_report["gate_pass_rows"]
        pooled_all["route_rows"] += fold_report["route_rows"]
        pooled_all["route_gate_pass"] += fold_report["route_gate_pass"]
        pooled_all["route_non_inert"] += fold_report["route_non_inert"]
        pooled_all["route_gate_pass_non_inert"] += gate_route_non_inert
        pooled_all["hint_rows"] += fold_report["hint_rows"]
        pooled_all["hint_injected_assets"] += (
            fold_report["hint_injected_assets"])
        _acquire_metrics(pooled_all, metrics, sim["families"])
        pooled_types.update(Counter(
            str(a.get("asset_type")) for a in assets))

        pooled_gate["candidate_rows"] += len(gate_assets)
        pooled_gate["gate_pass_rows"] += len(gate_assets)
        pooled_gate["route_rows"] += fold_report["gate_route_rows"]
        pooled_gate["route_gate_pass"] += fold_report["gate_route_rows"]
        pooled_gate["route_non_inert"] += gate_route_non_inert
        pooled_gate["route_gate_pass_non_inert"] += gate_route_non_inert
        pooled_gate["hint_rows"] += fold_report["gate_hint_rows"]
        pooled_gate["hint_injected_assets"] += gate_hint_injected
        _acquire_metrics(pooled_gate, metrics_gate, sim_gate["families"])
        pooled_gate_types.update(gate_by_type)

        for item in asset_eval:
            for violation in item["violations"]:
                pooled_violations[violation.split(":", 1)[0]] += 1
        for merged in merged_assets:
            aid = str(merged.get("asset_id"))
            if aid not in pooled_assets:
                pooled_assets[aid] = {
                    "asset_id": aid,
                    "asset_type": merged.get("asset_type"),
                    "when": merged.get("when") or {},
                    "title": merged.get("title"),
                    "occurrences": 0,
                    "gate_pass_folds": 0,
                    "gate_fail_folds": 0,
                    "non_inert_folds": 0,
                    "prompt_injected_folds": 0,
                    "target_families": [],
                }
            entry = pooled_assets[aid]
            entry["occurrences"] += 1
            if merged.get("gate_pass"):
                entry["gate_pass_folds"] += 1
            else:
                entry["gate_fail_folds"] += 1
            if merged.get("inert_verdict") == "NON-INERT":
                entry["non_inert_folds"] += 1
            if merged.get("inert_verdict") == "PROMPT-INJECTED":
                entry["prompt_injected_folds"] += 1
            entry["target_families"] = sorted({
                tuple(f) for f in (
                    set(map(tuple, entry["target_families"]))
                    | {tuple(f) for f in (merged.get("target_families") or [])}
                )
            })

    pooled_all = _finalize_pool(pooled_all)
    pooled_gate = _finalize_pool(pooled_gate)
    for entry in pooled_assets.values():
        entry["target_families"] = [
            list(family) for family in entry.get("target_families", [])]
    unique_gate_assets = sum(
        1 for entry in pooled_assets.values()
        if entry.get("gate_pass_folds"))
    pooled_all["candidate_by_type"] = dict(pooled_types)
    pooled_all["candidate_unique_assets"] = len(pooled_assets)
    pooled_all["violation_counts"] = dict(pooled_violations)
    pooled_all["train_cards_privacy"] = {
        "cards": privacy_cards_total,
        "folds_valid": privacy_cards_valid,
    }
    pooled_all["candidate_schema_errors"] = schema_errors_total
    pooled_gate["candidate_by_type"] = dict(pooled_gate_types)
    pooled_gate["candidate_unique_assets"] = unique_gate_assets
    pooled_gate["train_cards_privacy"] = pooled_all["train_cards_privacy"]
    pooled_gate["candidate_schema_errors"] = schema_errors_total

    report = {
        "version": args.report_version,
        "title": args.title or "Seen Expansion 466 — 23-fold Zero-GPU Preflight",
        "scope": {
            "folds_version": args.folds_version,
            "folds_dir": str(args.folds_dir),
            "labels": str(args.labels),
            "candidates_root": str(args.candidates_root),
            "baseline": args.baseline,
            "scope_description": args.scope_description or (
                "23 repo-level LORO folds over the frozen seen-expansion v2 "
                "pool (466 tickets / 23 repos), using the frozen 466 A0 "
                "baseline (`w5-pqc-name-fix-v1`)"),
            "proposer": {
                "mode": "deterministic",
                "version": "deterministic_v4",
                "coverage_aware": True,
                "max_assets": args.max_assets,
                "max_hint_assets": args.max_hint_assets,
                "max_route_assets": args.max_route_assets,
                "route_shape_coverage": bool(args.route_shape_coverage),
                "min_support": args.min_support,
                "min_route_support": args.min_route_support,
                "prefer_routes": bool(args.prefer_routes),
                "coarse_routes": bool(args.coarse_routes),
                "allow_usage_pre_resolution": bool(
                    args.allow_usage_pre_resolution),
            },
            "runtime_top_k": 3,
            "runtime_statuses": ["candidate"],
            "schema_profile": SCHEMA_PROFILE,
            "retrieval_policy": RETRIEVAL_POLICY,
            "gpu_or_model_calls": 0,
            "asset_promotions": 0,
            "w4_heldout_152_touched": False,
            "unseen_dev_154_touched": False,
            "test_v1_touched": False,
        },
        "summary": pooled_all,
        "gate_pass_summary": pooled_gate,
        "unique_assets": list(pooled_assets.values()),
        "folds": fold_reports,
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(_render_md(report), encoding="utf-8")
    print(json.dumps({
        "folds": len(fold_reports),
        "gate_pass": {
            "candidate_rows": pooled_gate["candidate_rows"],
            "candidate_unique_assets": pooled_gate[
                "candidate_unique_assets"],
            "candidate_by_type": pooled_gate["candidate_by_type"],
            "route_rows": pooled_gate["route_rows"],
            "route_non_inert": pooled_gate["route_non_inert"],
            "hint_injected_assets": pooled_gate["hint_injected_assets"],
            "under_retrieved_strict": pooled_gate[
                "under_retrieved_strict"],
            "under_retrieved_two_stage": pooled_gate[
                "under_retrieved_two_stage"],
            "under_family_available_tickets": pooled_gate[
                "under_family_available_tickets"],
            "under_family_recalled_strict_tickets": pooled_gate[
                "under_family_recalled_strict_tickets"],
            "under_family_recalled_two_stage_tickets": pooled_gate[
                "under_family_recalled_two_stage_tickets"],
            "actionable_strict_tickets": pooled_gate[
                "actionable_strict_tickets"],
            "actionable_two_stage_tickets": pooled_gate[
                "actionable_two_stage_tickets"],
            "actionable_under_strict_tickets": pooled_gate[
                "actionable_under_strict_tickets"],
            "actionable_under_two_stage_tickets": pooled_gate[
                "actionable_under_two_stage_tickets"],
            "phase_events_strict": pooled_gate["phase_events_strict"],
            "phase_events_two_stage": pooled_gate[
                "phase_events_two_stage"],
        },
        "all_candidates": {
            "candidate_rows": pooled_all["candidate_rows"],
            "candidate_unique_assets": pooled_all[
                "candidate_unique_assets"],
            "candidate_by_type": pooled_all["candidate_by_type"],
            "gate_pass_rows": pooled_all["gate_pass_rows"],
            "route_gate_pass": pooled_all["route_gate_pass"],
            "route_gate_pass_non_inert": pooled_all[
                "route_gate_pass_non_inert"],
            "violation_counts": pooled_all["violation_counts"],
            "under_retrieved_strict": pooled_all[
                "under_retrieved_strict"],
            "under_retrieved_two_stage": pooled_all[
                "under_retrieved_two_stage"],
            "actionable_under_strict_tickets": pooled_all[
                "actionable_under_strict_tickets"],
            "actionable_under_two_stage_tickets": pooled_all[
                "actionable_under_two_stage_tickets"],
            "phase_events_strict": pooled_all["phase_events_strict"],
            "phase_events_two_stage": pooled_all["phase_events_two_stage"],
        },
        "out_json": str(args.out_json),
        "out_md": str(args.out_md),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
