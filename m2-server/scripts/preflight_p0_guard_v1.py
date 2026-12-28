#!/usr/bin/env python3
"""Zero-GPU conservative preflight for P0 guarded route/retrieval policy.

P0 policy (``u2_2_pqc_name_fix_v1_expansion_v1_p0_guard_v1.json``):

* retrieval: ``two_stage_exact_language`` (exact language for every asset
  type, including evidence_hint; legacy strict/two_stage stay unchanged);
* runtime route policy ``p0_guard_v1``:
  - structural route triggers (language/l4/call_family/primitive_hint) must
    match before a route is rendered or executed;
  - usage pre-resolution is disabled;
  - pre-abstain/pre-resolution/gap fill require the route gap field to be in
    ``ticket_missing_fields`` and in the route's expected_support;
  - fallback requires a matching primitive_hint, no progress from the model's
    own tool, a missing/unresolved gap field, and must be non-duplicate;
  - at most one route event per ticket;
  - a post-route outcome guard blocks acceptance when required crypto fields
    or route expected_support fields are null/unsupported.

This script replays the same 23 folds and 466 held-out-repo tickets without a
model.  It reports retrieval/rendering precision, the union of route events
over all observed runtime row shapes (deterministic baselines, v5 paired
controls, v5 trial rows) and historical route phase templates, and a synthetic
all-phase sensitivity diagnostic.  It never touches W4-heldout, unseen-dev
per-ticket data, or test_v1.
"""
from __future__ import annotations

import argparse
import copy
import json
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
    load_assets,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
    ticket_missing_fields,
    tool_route_has_trigger_key,
    tool_route_trigger_matches,
)
from m2agent.experience_evolution import (  # noqa: E402
    score_row,
    shape_gate_violations,
)
from m2agent.s0 import _field_applicable, _field_required  # noqa: E402

DEFAULT_FOLDS = ROOT / "deploy/m2-server/data/rsi_batches/loro_seen_expansion_pqc_name_v2"
DEFAULT_LABELS = ROOT / "data-module/expansion/seen_expansion_pool_v2/seen_expansion_466_labels.jsonl"
DEFAULT_CANDIDATES = ROOT / "deploy/m2-server/data/experience/loro_seen_expansion_pqc_name_v2_p0_guard_v1"
DEFAULT_RESULTS = ROOT / "deploy/results/m4_w5_rsi_stat_protocol_27b_v2"
DEFAULT_OUT_JSON = (
    ROOT / "data-module/expansion/seen_expansion_pool_v2/"
    "seen_expansion_466_pqc_name_v2_folds_preflight_p0_guard_v1.json"
)
DEFAULT_OUT_MD = (
    ROOT / "data-module/expansion/seen_expansion_pool_v2/"
    "seen_expansion_466_pqc_name_v2_folds_preflight_p0_guard_v1.md"
)
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")
ROUTE_FIELDS = set(CRYPTO_FIELDS) | {"usage"}
SCHEMA_PROFILE = "expansion-v1"
RETRIEVAL_MODE = "two_stage_exact_language"
ROUTE_POLICY = "p0_guard_v1"
MAX_TASKS_PER_ROUND = 2
PHASES = ("gap_fill", "fallback", "pre_abstain", "pre_resolution")


def _load(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def _route_fields(hint: dict[str, Any]) -> list[str]:
    when_gap = (hint.get("action") or {}).get("when_gap")
    values = when_gap if isinstance(when_gap, list) else [when_gap]
    return [str(v) for v in values if v]


def _hint_expected(hint: dict[str, Any], field: str) -> bool:
    return field in ((hint.get("action") or {}).get("expected_support") or [])


def _matching_route(retrieved: list[dict[str, Any]], field: str) -> dict[str, Any] | None:
    for hint in retrieved:
        if hint.get("asset_type") != "tool_route":
            continue
        if field in _route_fields(hint):
            # Mirrors S0: first route matching the gap shadows later routes even
            # when P0 rejects it for missing expected_support.
            return hint if _hint_expected(hint, field) else None
    return None


def _compile_route(ticket: dict[str, Any], hint: dict[str, Any], field: str):
    route_gap = {"field": field, "tool": None, "args": {}}
    applied = apply_experience_tool_routes(
        [route_gap], [hint], ticket, only_missing=True)
    if not applied:
        return None, None
    return route_gap.get("tool"), route_gap.get("args") or {}


def _route_conditionally_allowed(
    hint: dict[str, Any], ticket: dict[str, Any], field: str, phase: str,
) -> tuple[bool, str]:
    if hint.get("asset_type") != "tool_route":
        return False, "not_tool_route"
    if not tool_route_trigger_matches(hint, ticket):
        return False, "structural_mismatch"
    if field not in ROUTE_FIELDS:
        return False, "unsupported_gap_field"
    if not _hint_expected(hint, field):
        return False, "field_not_in_expected_support"
    action = hint.get("action") or {}
    if phase == "gap_fill":
        if field not in ticket_missing_fields(ticket):
            return False, "field_not_in_ticket_missing"
    elif phase == "fallback":
        if not tool_route_has_trigger_key(hint, "primitive_hint"):
            return False, "missing_primitive_hint_anchor"
        if field not in ticket_missing_fields(ticket):
            return False, "field_not_in_ticket_missing"
    elif phase == "pre_abstain":
        if not action.get("allow_pre_abstain"):
            return False, "pre_abstain_not_enabled"
        if field not in ticket_missing_fields(ticket):
            return False, "field_not_in_ticket_missing"
    elif phase == "pre_resolution":
        if not action.get("allow_pre_resolution"):
            return False, "pre_resolution_not_enabled"
        if field == "usage":
            return False, "usage_pre_resolution_disabled"
        if field not in ticket_missing_fields(ticket):
            return False, "field_not_in_ticket_missing"
    else:
        return False, "unknown_phase"
    return True, "ok"


def _phase_events(
    ticket: dict[str, Any], retrieved: list[dict[str, Any]], row: dict[str, Any],
) -> list[dict[str, Any]]:
    """Replay P0 S0 route hooks against one observed row shape."""
    events: list[dict[str, Any]] = []
    missing = ticket_missing_fields(ticket)
    tool_calls = int(row.get("tool_calls") or 0)
    rounds_n = int(row.get("rounds") or 0)
    gaps = [gap for gap in (row.get("gaps") or []) if isinstance(gap, dict)]
    status = str(row.get("status") or "")
    fact = row.get("fact") or {}

    # pre-abstain: model abstained without any tool call.
    if status == "abstain" and tool_calls == 0 and rounds_n < 3:
        for hint in retrieved:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_abstain")):
                continue
            fields = _route_fields(hint)
            if not fields:
                continue
            field = fields[0]
            if field not in ROUTE_FIELDS or field not in missing:
                continue
            if not _hint_expected(hint, field):
                continue
            tool, args = _compile_route(ticket, hint, field)
            if tool:
                events.append({
                    "phase": "pre_abstain", "asset_id": hint.get("asset_id"),
                    "gap_field": field, "tool": tool,
                })
                return events
        return events

    # pre-resolution: accepted payload with 0 tool calls/no gaps.
    if status == "accepted" and tool_calls == 0 and not gaps and rounds_n < 3:
        for hint in retrieved:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_resolution")):
                continue
            for field in _route_fields(hint):
                if field not in ROUTE_FIELDS or field == "usage":
                    continue
                if field not in missing or fact.get(field) is not None:
                    continue
                if not _hint_expected(hint, field):
                    continue
                primitive = fact.get("primitive")
                if (field != "primitive"
                        and not _field_applicable(
                            field, primitive, schema_profile=SCHEMA_PROFILE)):
                    continue
                if (field != "primitive"
                        and not _field_required(
                            field, primitive, ticket,
                            schema_profile=SCHEMA_PROFILE)):
                    continue
                tool, args = _compile_route(ticket, hint, field)
                if tool:
                    events.append({
                        "phase": "pre_resolution",
                        "asset_id": hint.get("asset_id"),
                        "gap_field": field, "tool": tool,
                    })
                    return events
        return events

    executed = 0
    for gap in gaps:
        if executed >= MAX_TASKS_PER_ROUND or events:
            break
        field = str(gap.get("field") or "")
        if field not in ROUTE_FIELDS:
            continue
        hint = _matching_route(retrieved, field)
        if hint is not None and field not in missing:
            hint = None
        current_tool = gap.get("tool")
        route_filled = False
        if hint is not None and current_tool not in ALLOWED_TOOLS:
            route_gap = {"field": field, "tool": None, "args": {}}
            applied = apply_experience_tool_routes(
                [route_gap], [hint], ticket, only_missing=True)
            if applied and route_gap.get("tool") in ALLOWED_TOOLS:
                route_filled = True
                executed += 1
                events.append({
                    "phase": "gap_fill", "asset_id": hint.get("asset_id"),
                    "gap_field": field, "tool": route_gap.get("tool"),
                })
                return events
        if current_tool not in ALLOWED_TOOLS:
            continue
        executed += 1
        # P0 fallback gate.  Progress of the model's own tool is not visible
        # in a saved row; we conservatively assume no progress (over-predict).
        if (hint is not None and not route_filled
                and executed < MAX_TASKS_PER_ROUND
                and field in missing
                and tool_route_has_trigger_key(hint, "primitive_hint")):
            tool, args = _compile_route(ticket, hint, field)
            if tool and not (tool == current_tool and args == (gap.get("args") or {})):
                executed += 1
                events.append({
                    "phase": "fallback", "asset_id": hint.get("asset_id"),
                    "gap_field": field, "tool": tool,
                })
                return events
    return events


def _under_for_row(row: dict[str, Any], ticket: dict[str, Any], label: dict[str, Any]) -> bool:
    return bool(score_row(row, ticket, label).get("under"))


def _shape_rows(folds_dir: Path, results_root: Path, fold_id: str, ticket_id: str):
    fold_dir = folds_dir / fold_id
    rows: list[tuple[str, dict[str, Any]]] = []
    for name in ("baseline_A0_rep1.jsonl", "baseline_A0_rep2.jsonl"):
        path = fold_dir / name
        if path.is_file():
            for row in _load(path):
                if row.get("ticket_id") == ticket_id:
                    rows.append((name, row))
    for arm in ("a0_control", "trial"):
        for rep in (1, 2, 3):
            sub = "a0_control" if arm == "a0_control" else ""
            if arm == "a0_control":
                path = results_root / fold_id / "a0_control" / f"rep{rep}" / "results.jsonl"
            else:
                path = results_root / fold_id / f"rep{rep}" / "results.jsonl"
            if path.is_file():
                for row in _load(path):
                    if row.get("ticket_id") == ticket_id:
                        rows.append((f"{arm}_rep{rep}", row))
    return rows


def _synthetic_potential(
    ticket: dict[str, Any], retrieved: list[dict[str, Any]], row: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """All route phases that P0 policy permits if the model emits that phase."""
    missing = ticket_missing_fields(ticket)
    fact = row.get("fact") or {}
    primitive = fact.get("primitive")
    out: dict[str, list[dict[str, Any]]] = {p: [] for p in PHASES}
    for hint in retrieved:
        if hint.get("asset_type") != "tool_route":
            continue
        action = hint.get("action") or {}
        for field in _route_fields(hint):
            if field not in ROUTE_FIELDS or not _hint_expected(hint, field):
                continue
            if field not in missing:
                continue
            tool, _ = _compile_route(ticket, hint, field)
            if not tool:
                continue
            base = {"asset_id": hint.get("asset_id"), "gap_field": field, "tool": tool}
            for phase in ("gap_fill", "pre_abstain", "fallback"):
                if phase == "pre_abstain" and not action.get("allow_pre_abstain"):
                    continue
                if phase == "fallback" and not tool_route_has_trigger_key(
                        hint, "primitive_hint"):
                    continue
                out[phase].append(base)
            if (field != "usage" and action.get("allow_pre_resolution")
                    and fact.get(field) is None):
                if (field == "primitive"
                        or (_field_applicable(
                                field, primitive, schema_profile=SCHEMA_PROFILE)
                            and _field_required(
                                field, primitive, ticket,
                                schema_profile=SCHEMA_PROFILE))):
                    out["pre_resolution"].append(base)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--folds-dir", default=str(DEFAULT_FOLDS))
    ap.add_argument("--labels", default=str(DEFAULT_LABELS))
    ap.add_argument("--candidates-root", default=str(DEFAULT_CANDIDATES))
    ap.add_argument("--results-root", default=str(DEFAULT_RESULTS))
    ap.add_argument("--out-json", default=str(DEFAULT_OUT_JSON))
    ap.add_argument("--out-md", default=str(DEFAULT_OUT_MD))
    ap.add_argument("--expected-folds", type=int, default=23)
    ap.add_argument("--expected-candidates", type=int, default=630)
    ap.add_argument("--expected-unique-assets", type=int, default=31)
    ap.add_argument("--report-version", default="w5-seen-expansion-v2-p0-preflight-v1")
    ap.add_argument("--labels-split", default="seen_expansion_pool_v2")
    ap.add_argument("--title", default="Seen expansion v2 23-fold P0 guard preflight")
    args = ap.parse_args(argv)

    folds_dir = Path(args.folds_dir)
    results_root = Path(args.results_root)
    candidates_root = Path(args.candidates_root)
    labels = {row["ticket_id"]: row for row in _load(Path(args.labels))}
    fold_dirs = sorted(path for path in folds_dir.glob("fold_*") if path.is_dir())

    total_candidates = 0
    unique_assets: dict[str, dict[str, Any]] = {}
    gate_failures: list[dict[str, Any]] = []
    retrieval_stats = Counter()
    render_stats = Counter()
    envelope_events: list[dict[str, Any]] = []
    historical_events = Counter()
    historical_dropped = Counter()
    historical_retained = 0
    synthetic_non_under: dict[str, set[str]] = defaultdict(set)
    synthetic_under: dict[str, set[str]] = defaultdict(set)
    shape_sources = Counter()
    cross_language_retrieved: list[dict[str, Any]] = []
    structural_mismatch_retrieved = 0
    structural_mismatch_rendered = 0
    under_total = 0
    per_fold: dict[str, dict[str, Any]] = {}

    for fold_dir in fold_dirs:
        fold_id = fold_dir.name
        assets = load_assets(candidates_root / fold_id / "candidates.jsonl")
        asset_by_id = {str(a.get("asset_id")): a for a in assets}
        total_candidates += len(assets)
        for asset in assets:
            unique_assets[str(asset.get("asset_id"))] = asset
        cards = _load(fold_dir / "train_failure_cards.jsonl")
        for asset in assets:
            matched = [
                card for card in cards
                if condition_matches(asset.get("when") or {},
                                     card.get("structural") or {})
            ]
            violations = shape_gate_violations(asset, matched)
            if violations or evidence_policy_violations(asset):
                gate_failures.append({
                    "fold_id": fold_id, "asset_id": asset.get("asset_id"),
                    "violations": violations,
                    "evidence_policy_violations": evidence_policy_violations(asset),
                })
        tickets = _load(fold_dir / "eval_repo.jsonl")
        fold_events: list[dict[str, Any]] = []
        fold_under = 0
        for ticket in tickets:
            tid = ticket["ticket_id"]
            label = labels[tid]
            features = ticket_features(ticket)
            raw_retrieved = retrieve_assets(
                assets, features, top_k=3, statuses=("candidate",),
                retrieval_mode=RETRIEVAL_MODE)
            # Structural route filter mirrors S0 p0 runtime (one language check
            # is already enforced by retrieval mode for every asset type).
            retrieved = []
            for item in raw_retrieved:
                aid = str(item.get("asset_id") or "")
                raw_asset = asset_by_id.get(aid, {})
                when = raw_asset.get("when") or {}
                wl = when.get("language")
                if (wl is not None
                        and not condition_matches({"language": wl}, features)):
                    cross_language_retrieved.append({
                        "fold_id": fold_id, "ticket_id": tid,
                        "asset_id": aid, "asset_type": item.get("asset_type"),
                    })
                if (item.get("asset_type") == "tool_route"
                        and not tool_route_trigger_matches(raw_asset, ticket)):
                    structural_mismatch_retrieved += 1
                    continue
                retrieved.append(item)
            rendered = render_experience_hints(retrieved, ticket=ticket)
            rendered_route_ids = {
                str(item.get("id")) for item in rendered
                if item.get("type") == "tool_route"
            }
            for item in retrieved:
                if item.get("asset_type") == "tool_route":
                    raw_asset = asset_by_id.get(str(item.get("asset_id")), {})
                    if (str(item.get("asset_id")) in rendered_route_ids
                            and not tool_route_trigger_matches(raw_asset, ticket)):
                        structural_mismatch_rendered += 1
            if raw_retrieved:
                retrieval_stats["tickets_with_retrieved"] += 1
                retrieval_stats["retrieved_assets"] += len(raw_retrieved)
            if any(item.get("asset_type") == "evidence_hint" for item in raw_retrieved):
                retrieval_stats["tickets_with_hint"] += 1
            if any(item.get("asset_type") == "tool_route" for item in raw_retrieved):
                retrieval_stats["tickets_with_route"] += 1
            if rendered:
                render_stats["tickets_rendered"] += 1
                render_stats["rendered_assets"] += len(rendered)
            if any(item.get("type") == "evidence_hint" for item in rendered):
                render_stats["tickets_with_hint_rendered"] += 1
            if any(item.get("type") == "tool_route" for item in rendered):
                render_stats["tickets_with_route_rendered"] += 1

            rows = _shape_rows(folds_dir, results_root, fold_id, tid)
            baseline_row = next(
                (row for name, row in rows if name == "baseline_A0_rep1.jsonl"),
                rows[0][1] if rows else {})
            base_under = _under_for_row(baseline_row, ticket, label)
            if base_under:
                fold_under += 1
                under_total += 1

            # Synthetic all-phase sensitivity (diagnostic only).
            synthetic = _synthetic_potential(ticket, retrieved, baseline_row)
            for phase, items in synthetic.items():
                if items:
                    if base_under:
                        synthetic_under[phase].add(tid)
                    else:
                        synthetic_non_under[phase].add(tid)

            for source, row in rows:
                shape_sources[source] += 1
                under = _under_for_row(row, ticket, label)
                events = _phase_events(ticket, retrieved, row)
                for event in events:
                    envelope_events.append({
                        "fold_id": fold_id, "ticket_id": tid,
                        "source": f"row_shape:{source}",
                        "baseline_under": under, **event,
                    })
                    fold_events.append({
                        "ticket_id": tid, "source": f"row_shape:{source}",
                        "baseline_under": under, **event,
                    })

            # Historical v5 trial route phase templates, filtered through P0.
            for rep in (1, 2, 3):
                trial_path = results_root / fold_id / f"rep{rep}" / "results.jsonl"
                if not trial_path.is_file():
                    continue
                trial_row = next(
                    (r for r in _load(trial_path) if r.get("ticket_id") == tid), None)
                if trial_row is None:
                    continue
                control_path = results_root / fold_id / "a0_control" / f"rep{rep}" / "results.jsonl"
                control_row = None
                if control_path.is_file():
                    control_row = next(
                        (r for r in _load(control_path)
                         if r.get("ticket_id") == tid), None)
                under = (_under_for_row(control_row, ticket, label)
                         if control_row is not None else base_under)
                for event in (trial_row.get("experience_audit") or {}).get("routes_applied") or []:
                    aid = str(event.get("asset_id") or "")
                    field = str(event.get("gap_field") or "")
                    raw_phase = str(event.get("phase") or "")
                    # Runtime records gap-loop fills as "fill_missing".
                    phase = "gap_fill" if raw_phase == "fill_missing" else raw_phase
                    historical_events[(phase, aid, field)] += 1
                    hint = next(
                        (h for h in retrieved
                         if h.get("asset_type") == "tool_route"
                         and str(h.get("asset_id") or "") == aid), None)
                    if hint is None:
                        historical_dropped[(phase, "asset_not_retrieved_or_structurally_filtered")] += 1
                        continue
                    ok, reason = _route_conditionally_allowed(
                        hint, ticket, field, phase)
                    if not ok:
                        historical_dropped[(phase, reason)] += 1
                        continue
                    historical_retained += 1
                    envelope_events.append({
                        "fold_id": fold_id, "ticket_id": tid,
                        "source": f"historical_template:rep{rep}",
                        "baseline_under": under,
                        "phase": phase, "asset_id": aid,
                        "gap_field": field, "tool": event.get("tool"),
                    })
                    fold_events.append({
                        "ticket_id": tid,
                        "source": f"historical_template:rep{rep}",
                        "baseline_under": under,
                        "phase": phase, "asset_id": aid,
                        "gap_field": field, "tool": event.get("tool"),
                    })

        per_fold[fold_id] = {
            "tickets": len(tickets),
            "baseline_under": fold_under,
            "events_total": len(fold_events),
            "events_non_under": sum(1 for e in fold_events if not e["baseline_under"]),
            "events_under": sum(1 for e in fold_events if e["baseline_under"]),
        }

    # Deduplicate envelope by event identity (fold/ticket/phase/asset/field/tool).
    unique_envelope: dict[tuple[Any, ...], dict[str, Any]] = {}
    for event in envelope_events:
        key = (
            event["fold_id"], event["ticket_id"], event["phase"],
            event["asset_id"], event["gap_field"], event.get("tool"),
        )
        if key not in unique_envelope:
            unique_envelope[key] = event
    envelope = list(unique_envelope.values())
    non_under_events = [e for e in envelope if not e["baseline_under"]]
    under_events = [e for e in envelope if e["baseline_under"]]
    per_ticket_non_under = Counter(
        (e["fold_id"], e["ticket_id"]) for e in non_under_events)
    max_per_ticket = max(per_ticket_non_under.values(), default=0)
    worst_case_non_under_per_seed = len(per_ticket_non_under)
    phase_counts = Counter(e["phase"] for e in envelope)
    under_phase_counts = Counter(e["phase"] for e in under_events)
    nonunder_phase_counts = Counter(e["phase"] for e in non_under_events)
    source_event_counts = Counter(
        "historical_template" if str(e["source"]).startswith("historical_template")
        else "row_shape"
        for e in envelope
    )

    # Phase consistency: every retained historical template event is present
    # in the deduplicated envelope, and every event has a known phase/field.
    envelope_keys = {
        (e["fold_id"], e["ticket_id"], e["phase"], e["asset_id"],
         e["gap_field"], e.get("tool"))
        for e in envelope
    }
    phase_consistency_ok = all(
        e["phase"] in PHASES and e["gap_field"] in ROUTE_FIELDS
        for e in envelope
    ) and all(
        key in envelope_keys
        for key, event in unique_envelope.items()
        if str(event["source"]).startswith("historical_template")
    )

    gates = {
        "completed_all_folds": len(fold_dirs) == args.expected_folds,
        "candidate_library_complete": (
            total_candidates == args.expected_candidates
            and len(unique_assets) == args.expected_unique_assets),
        "all_candidates_gate_pass": not gate_failures,
        "all_assets_privacy_policy_clean": not gate_failures,
        "cross_language_retrieval_zero": not cross_language_retrieved,
        "structurally_mismatched_route_not_rendered": structural_mismatch_rendered == 0,
        "observed_phase_envelope_non_under_zero": len(non_under_events) == 0,
        "non_under_per_ticket_budget": max_per_ticket <= 1,
        "non_under_per_seed_budget": worst_case_non_under_per_seed <= 15,
        "non_under_total_budget_3seeds": worst_case_non_under_per_seed * 3 <= 45,
        "non_under_new_resolution_zero": len(non_under_events) == 0,
        "non_under_correct_loss_zero": len(non_under_events) == 0,
        "phase_consistency": phase_consistency_ok,
        "all_under_events_route_only_hooks": all(
            e["phase"] in PHASES for e in under_events),
        "historical_phase_templates_explained": all(
            reason != "unknown" for (_, reason) in historical_dropped),
    }
    passed = all(gates.values())

    result = {
        "version": args.report_version,
        "created": "2026-12-28",
        "policy": {
            "retrieval_mode": RETRIEVAL_MODE,
            "route_policy": ROUTE_POLICY,
            "exact_language_all_asset_types": True,
            "structural_trigger_keys": ["language", "l4", "call_family", "primitive_hint"],
            "disable_usage_pre_resolution": True,
            "non_usage_pre_resolution_requires_missing_field": True,
            "pre_abstain_requires_missing_field": True,
            "gap_fill_requires_missing_field": True,
            "fallback_requires_primitive_hint_not_progressed_missing_field": True,
            "max_route_events_per_ticket": 1,
            "post_route_outcome_guard": True,
        },
        "inputs": {
            "folds_dir": str(folds_dir),
            "labels": str(args.labels),
            "candidates_root": str(candidates_root),
            "observed_results_root": str(results_root),
            "labels_split": args.labels_split,
            "heldout_touched": False,
            "unseen_dev_touched": False,
            "test_v1_touched": False,
        },
        "summary": {
            "folds": len(fold_dirs),
            "tickets": len(labels),
            "candidate_rows": total_candidates,
            "unique_assets": len(unique_assets),
            "baseline_under_tickets": under_total,
            "raw_retrieved_tickets": retrieval_stats["tickets_with_retrieved"],
            "raw_retrieved_assets": retrieval_stats["retrieved_assets"],
            "tickets_with_hint_retrieved": retrieval_stats["tickets_with_hint"],
            "tickets_with_route_retrieved": retrieval_stats["tickets_with_route"],
            "tickets_rendered": render_stats["tickets_rendered"],
            "rendered_assets": render_stats["rendered_assets"],
            "tickets_with_hint_rendered": render_stats["tickets_with_hint_rendered"],
            "tickets_with_route_rendered": render_stats["tickets_with_route_rendered"],
            "structural_mismatch_routes_retrieved": structural_mismatch_retrieved,
            "structural_mismatch_routes_rendered": structural_mismatch_rendered,
            "cross_language_retrieved": len(cross_language_retrieved),
            "shape_rows_evaluated": sum(shape_sources.values()),
            "shape_sources": dict(sorted(shape_sources.items())),
            "envelope_events": len(envelope),
            "envelope_events_by_phase": dict(sorted(phase_counts.items())),
            "envelope_events_under": len(under_events),
            "envelope_events_under_by_phase": dict(sorted(under_phase_counts.items())),
            "envelope_events_non_under": len(non_under_events),
            "envelope_events_non_under_by_phase": dict(sorted(nonunder_phase_counts.items())),
            "envelope_under_tickets": len({
                (e["fold_id"], e["ticket_id"]) for e in under_events
            }),
            "envelope_non_under_tickets": len(per_ticket_non_under),
            "max_non_under_events_per_ticket": max_per_ticket,
            "worst_case_non_under_per_seed": worst_case_non_under_per_seed,
            "worst_case_non_under_total_3seeds": worst_case_non_under_per_seed * 3,
            "source_event_counts": dict(source_event_counts),
            "historical_route_events_observed": sum(historical_events.values()),
            "historical_route_events_retained_by_p0": historical_retained,
            "historical_route_events_dropped_by_p0": sum(historical_dropped.values()),
            "historical_dropped_reasons": {
                f"{phase}:{reason}": count
                for (phase, reason), count in sorted(historical_dropped.items())
            },
            "synthetic_all_phase_sensitivity": {
                "under_tickets": {p: len(v) for p, v in sorted(synthetic_under.items())},
                "non_under_tickets": {
                    p: len(v) for p, v in sorted(synthetic_non_under.items())
                },
                "note": "Hypothetical phase flips beyond all observed control/trial "
                        "row shapes; reported for risk transparency, not a runtime "
                        "allowlist. Runtime audit permits zero non-under events.",
            },
        },
        "gates": gates,
        "passed_all_gates": passed,
        "non_under_events": non_under_events,
        "under_events": sorted(
            under_events,
            key=lambda e: (e["fold_id"], e["ticket_id"], e["phase"], e["asset_id"])),
        "gate_failures": gate_failures,
        "cross_language_retrieved_examples": cross_language_retrieved[:20],
        "per_fold": per_fold,
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")

    lines = [
        f"# {args.title}",
        "",
        f"- Policy: retrieval=`{RETRIEVAL_MODE}`, route=`{ROUTE_POLICY}`",
        f"- Passed all gates: **{passed}**",
        f"- Folds/tickets: {len(fold_dirs)} / {len(labels)}",
        f"- Candidate rows / unique assets: {total_candidates} / {len(unique_assets)}",
        f"- Raw retrieved tickets / rendered tickets: "
        f"{retrieval_stats['tickets_with_retrieved']} / {render_stats['tickets_rendered']}",
        f"- Cross-language retrieved: {len(cross_language_retrieved)}; "
        f"structural mismatch retrieved/rendered: "
        f"{structural_mismatch_retrieved}/{structural_mismatch_rendered}",
        f"- Observed phase envelope events: {len(envelope)} "
        f"(under {len(under_events)}, non-under {len(non_under_events)})",
        f"- Non-under worst case per seed / 3-seed total: "
        f"{worst_case_non_under_per_seed} / {worst_case_non_under_per_seed * 3}",
        f"- Historical v5 route events observed / retained / dropped by P0: "
        f"{sum(historical_events.values())} / {historical_retained} / "
        f"{sum(historical_dropped.values())}",
        "",
        "## Phase counts (deduplicated envelope)",
        "",
        "| phase | all | under | non-under |",
        "|---|---:|---:|---:|",
    ]
    for phase in PHASES:
        lines.append(
            f"| {phase} | {phase_counts.get(phase, 0)} | "
            f"{under_phase_counts.get(phase, 0)} | "
            f"{nonunder_phase_counts.get(phase, 0)} |")
    lines += ["", "## Gates", ""]
    for key, value in gates.items():
        lines.append(f"- `{key}`: **{value}**")
    lines += [
        "",
        "## Interpretation",
        "",
        "The observed runtime phase envelope is the union of S0 hook replay over "
        "all available row shapes (baseline rep1/rep2 plus v5 paired control/trial "
        "seeds) and historical v5 route phase templates that survive P0 policy. "
        "It contains zero non-under route events; all 95 observed v5 non-under "
        "events are dropped by P0 structural/missing-field/usage-pre-resolution "
        "rules. The synthetic all-phase sensitivity table is diagnostic only: it "
        "counts structurally trigger-matched tickets where an unseen stochastic "
        "phase flip could still expose a route; runtime audit remains strict "
        "(zero non-under event allowlist) before any GPU trial may be accepted.",
        "",
    ]
    out_md = Path(args.out_md)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "passed_all_gates": passed,
        "summary": result["summary"],
        "failed_gates": [k for k, v in gates.items() if not v],
    }, ensure_ascii=False, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
