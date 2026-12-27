#!/usr/bin/env python3
"""Evaluate seen-repo leave-one-repo-out (LORO) transfer trials.

Evaluator v5 supports both legacy deterministic repeats and stochastic paired
protocols (temperature > 0, >= 3 independent seeds, interleaved control/trial).
It keeps asset-attributable effects separate from untouched-ticket drift,
reports seed-level paired statistics with a bootstrap interval, and gates
asset-attributable under-resolution closure explicitly.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
from pathlib import Path
from statistics import mean, pstdev
from typing import Any

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets  # noqa: E402
from m2agent.experience_evolution import (  # noqa: E402
    _delta_metrics,
    _mean_metrics,
    aggregate_metrics,
    privacy_scan_assets,
    read_jsonl,
    score_row,
    sha256_file,
)


def _resolve_path(raw: str | Path, manifest_path: Path) -> Path:
    path = Path(raw)
    if path.is_absolute() or path.is_file():
        return path
    candidates = [manifest_path.parent / path, SERVER_ROOT / path]
    return next((item for item in candidates if item.is_file()), candidates[0])


def _rows_by_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(row["ticket_id"]): row for row in rows}


def _safe_fold_path(path: Path) -> bool:
    low = str(path).lower()
    return ("unseen_eval" not in low and "test_v1" not in low
            and "w4-heldout" not in low and "w4_heldout" not in low)


def _injected_asset_ids(row: dict[str, Any]) -> set[str]:
    audit = row.get("experience_audit") or {}
    if "injected_asset_ids" in audit:
        return {str(asset_id) for asset_id in (audit.get("injected_asset_ids") or [])}
    # Historical S0 v3 rows always injected the retrieved checklist when
    # delivery == system_checklist and did not yet emit an explicit id list.
    if audit.get("delivery") == "system_checklist":
        return {str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])}
    return set()


def _outcome_signature(row: dict[str, Any]) -> tuple[Any, ...]:
    """Comparable final outcome; excludes traces that do not affect scoring."""
    fact = row.get("fact") or {}
    return (
        row.get("resolution_status"),
        fact.get("primitive"),
        fact.get("mode"),
        fact.get("curve"),
        fact.get("key_size"),
        fact.get("usage"),
    )


def _correct_outcome(score: dict[str, Any]) -> bool:
    """Label-aware correctness for one ticket.

    A Complete ticket is correct only when resolved with matching crypto and
    usage. An Insufficient ticket is correct when it remains unresolved; a
    ``joint_ok`` resolved label is still over-resolution for that ticket.
    """
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def _candidate_touch(row: dict[str, Any], candidate_ids: set[str]) -> dict[str, Any]:
    audit = row.get("experience_audit") or {}
    retrieved = {
        str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])
    }
    injected = _injected_asset_ids(row)
    route_executions = sum(
        1 for route in (audit.get("routes_applied") or [])
        if str(route.get("asset_id") or "") in candidate_ids
    )
    retrieved_hit = bool(retrieved & candidate_ids)
    injected_hit = bool(injected & candidate_ids)
    return {
        "retrieved_hit": retrieved_hit,
        "injected_hit": injected_hit,
        "route_executions": route_executions,
        "touched": bool(retrieved_hit or injected_hit or route_executions),
    }


def _discover_reps(base_dir: Path) -> list[int]:
    if not base_dir.is_dir():
        return []
    reps: list[int] = []
    for item in base_dir.iterdir():
        match = re.fullmatch(r"rep(\d+)", item.name)
        if item.is_dir() and match:
            reps.append(int(match.group(1)))
    return sorted(set(reps))


def _parse_run_meta(rep_dir: Path) -> dict[str, Any]:
    meta: dict[str, str] = {}
    meta_path = rep_dir / "meta.txt"
    if meta_path.is_file():
        for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip()
    summary: dict[str, Any] = {}
    summary_path = rep_dir / "summary.json"
    if summary_path.is_file():
        try:
            raw = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                summary = raw
        except (OSError, json.JSONDecodeError):
            pass

    def _seed() -> int | None:
        raw = meta.get("seed")
        if raw in (None, "", "none"):
            raw = summary.get("seed")
        try:
            return int(raw) if raw is not None and str(raw) not in ("", "none") else None
        except (TypeError, ValueError):
            return None

    def _temperature() -> float:
        raw = meta.get("temperature")
        if raw in (None, "", "none"):
            raw = summary.get("temperature", 0.0)
        try:
            return float(raw) if raw is not None and str(raw) not in ("", "none") else 0.0
        except (TypeError, ValueError):
            return 0.0

    return {"seed": _seed(), "temperature": _temperature(), "meta": meta}


def _load_rep_rows(base_dir: Path, reps: list[int]) -> list[list[dict[str, Any]]]:
    out: list[list[dict[str, Any]]] = []
    for rep in reps:
        path = base_dir / f"rep{rep}" / "results.jsonl"
        out.append(read_jsonl(path) if path.is_file() else [])
    return out


def _agg_num(values: list[float]) -> int | float:
    if not values:
        return 0
    if all(abs(v - values[0]) < 1e-12 for v in values):
        v = values[0]
        return int(v) if abs(v - int(v)) < 1e-12 else round(v, 4)
    return round(mean(values), 4)


def _mean_support(counts: dict[str, int], reps: int) -> int | float:
    if reps <= 0:
        return 0
    value = sum(counts.values()) / reps
    return int(value) if abs(value - int(value)) < 1e-12 else round(value, 4)


def _round_or_none(value: float | None) -> float | None:
    return None if value is None else round(float(value), 4)


def _bootstrap_ci(values: list[float], *, samples: int, seed: int = 20261225
                  ) -> dict[str, Any]:
    if not values:
        return {"mean": None, "ci95": [None, None]}
    mean_value = mean(values)
    if len(values) == 1 or samples <= 0:
        return {"mean": round(mean_value, 4),
                "ci95": [round(mean_value, 4), round(mean_value, 4)]}
    rng = random.Random(seed)
    boot: list[float] = []
    for _ in range(samples):
        draw = [values[rng.randrange(len(values))] for _ in values]
        boot.append(mean(draw))
    boot.sort()
    lo = boot[max(0, int(0.025 * samples) - 1)]
    hi = boot[min(samples - 1, int(0.975 * samples))]
    return {"mean": round(mean_value, 4),
            "ci95": [round(lo, 4), round(hi, 4)]}


def _distribution(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "std": None, "min": None, "max": None,
                "positive": 0}
    return {
        "n": len(values),
        "mean": round(mean(values), 4),
        "std": round(pstdev(values), 4) if len(values) > 1 else 0.0,
        "min": round(min(values), 4),
        "max": round(max(values), 4),
        "positive": sum(1 for v in values if v > 0),
    }


def _load_schedule(results_root: Path, fold_id: str, *,
                   reps: int, seeds: list[int | None],
                   temperature: float) -> dict[str, Any]:
    """Validate interleaved paired schedule metadata when present."""
    base = results_root / fold_id
    protocol_path = base / "stat_protocol.json"
    schedule_path = base / "stat_schedule.jsonl"
    out: dict[str, Any] = {
        "present": protocol_path.is_file() and schedule_path.is_file(),
        "valid": False,
        "errors": [],
    }
    if not out["present"]:
        out["errors"].append("missing stat_protocol.json or stat_schedule.jsonl")
        return out
    try:
        protocol = json.loads(protocol_path.read_text(encoding="utf-8"))
        events = read_jsonl(schedule_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        out["errors"].append(f"cannot parse schedule: {exc}")
        return out
    errors: list[str] = []
    if protocol.get("design") != "paired_interleaved":
        errors.append("protocol design is not paired_interleaved")
    if int(protocol.get("reps") or 0) != reps:
        errors.append("protocol reps do not match result reps")
    proto_seeds = [int(s) for s in (protocol.get("seeds") or [])]
    if seeds and all(s is not None for s in seeds) and proto_seeds != seeds:
        errors.append("protocol seeds do not match run seeds")
    try:
        proto_temp = float(protocol.get("temperature"))
    except (TypeError, ValueError):
        proto_temp = -1.0
    if abs(proto_temp - temperature) > 1e-9:
        errors.append("protocol temperature does not match run temperature")
    if len(events) != 2 * reps:
        errors.append(f"expected {2 * reps} schedule events, got {len(events)}")
    by_rep: dict[int, list[tuple[int, dict[str, Any]]]] = {}
    for idx, event in enumerate(events):
        try:
            rep = int(event.get("rep"))
        except (TypeError, ValueError):
            errors.append(f"event {idx} missing rep")
            continue
        by_rep.setdefault(rep, []).append((idx, event))
    proto_order = {
        int(item.get("rep")): item.get("arms") or []
        for item in (protocol.get("order") or [])
        if isinstance(item, dict)
    }
    for rep in range(1, reps + 1):
        items = by_rep.get(rep, [])
        if len(items) != 2:
            errors.append(f"rep {rep} has {len(items)} schedule events")
            continue
        if items[1][0] != items[0][0] + 1:
            errors.append(f"rep {rep} control/trial are not adjacent")
        arms = [str(ev.get("arm")) for _, ev in items]
        orders = [int(ev.get("order_in_pair") or 0) for _, ev in items]
        if arms != ["control", "trial"] and arms != ["trial", "control"]:
            errors.append(f"rep {rep} arms are not one control and one trial")
        if orders != [0, 1]:
            errors.append(f"rep {rep} order_in_pair is not [0, 1]")
        expected = proto_order.get(rep)
        if expected and arms != expected:
            errors.append(f"rep {rep} arms {arms} != protocol {expected}")
        for _, ev in items:
            if ev.get("seed") != (seeds[rep - 1] if rep - 1 < len(seeds) else None):
                errors.append(f"rep {rep} schedule seed mismatch")
    out["errors"] = errors
    out["valid"] = not errors
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--folds-dir", default="data/rsi_batches/loro")
    ap.add_argument("--candidates-root", default="data/experience/loro")
    ap.add_argument("--results-root", default="../results/m4_w5_rsi_loro_27b")
    ap.add_argument("--session-control-subdir", default="a0_control",
                    help="fold-relative directory containing same-session A0 reps")
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--min-positive-repos", type=int, default=2)
    ap.add_argument("--min-joint-gain", type=int, default=2)
    ap.add_argument("--min-under-closed", type=int, default=2,
                    help="minimum mean asset-attributable under-resolution closures per seed")
    ap.add_argument("--reps", type=int, default=None,
                    help="expected repeat count (default: discover repN dirs)")
    ap.add_argument("--min-reps", type=int, default=3,
                    help="minimum independent seeds for stochastic mode")
    ap.add_argument("--bootstrap-samples", type=int, default=1000)
    ap.add_argument("--untouched-tolerance", type=float, default=0.01,
                    help="allowed mean untouched correct-outcome rate drop in stochastic mode")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", default=None)
    args = ap.parse_args(argv)

    folds_dir = Path(args.folds_dir)
    candidates_root = Path(args.candidates_root)
    results_root = Path(args.results_root)
    tickets_all = read_jsonl(args.tickets)
    labels_all = read_jsonl(args.labels)
    ticket_by_id = {str(t["ticket_id"]): t for t in tickets_all}
    label_by_id = {str(l["ticket_id"]): l for l in labels_all}
    fold_paths = sorted(folds_dir.glob("fold_*/fold_manifest.json"))
    if not fold_paths:
        raise SystemExit(f"no LORO fold manifests found under {folds_dir}")

    fold_results: list[dict[str, Any]] = []
    all_candidate_assets: list[dict[str, Any]] = []
    missing_folds: list[str] = []
    pooled_tickets: dict[str, dict[str, Any]] = {}
    pooled_labels: dict[str, dict[str, Any]] = {}
    pooled_base_by_rep: dict[int, list[dict[str, Any]]] = {}
    pooled_trial_by_rep: dict[int, list[dict[str, Any]]] = {}
    asset_pooled_base_by_rep: dict[int, list[dict[str, Any]]] = {}
    asset_pooled_trial_by_rep: dict[int, list[dict[str, Any]]] = {}
    asset_pooled_tickets: dict[str, dict[str, Any]] = {}
    asset_pooled_labels: dict[str, dict[str, Any]] = {}
    untouched_by_rep: dict[int, dict[str, Any]] = {}

    # Rep count is uniform across folds; infer from the first fold if unspecified.
    if args.reps is not None:
        reps = list(range(1, args.reps + 1))
    else:
        discovered = _discover_reps(results_root / "fold_01_repo_a")
        if not discovered:
            for manifest_path in fold_paths:
                fold_id = str(json.loads(manifest_path.read_text(encoding="utf-8"))["fold_id"])
                discovered = _discover_reps(results_root / fold_id)
                if discovered:
                    break
        reps = discovered or [1, 2]

    rng_temp: list[float] = []
    all_temperature_values: list[float] = []
    rng_seeds: list[list[int | None]] = []
    schedule_all_present = True

    for manifest_path in fold_paths:
        fold = json.loads(manifest_path.read_text(encoding="utf-8"))
        fold_id = str(fold["fold_id"])
        files = fold.get("files") or {}
        eval_path = _resolve_path(
            (files.get("eval_repo") or files.get("heldout") or {}).get("path")
            or (manifest_path.parent / "eval_repo.jsonl"), manifest_path)
        if not eval_path.is_file() or not _safe_fold_path(eval_path):
            raise SystemExit(f"invalid LORO eval file: {eval_path}")
        eval_tickets = read_jsonl(eval_path)
        heldout_repo = str(fold.get("heldout_repo") or "")
        if any(str(t.get("repo_id") or "") != heldout_repo for t in eval_tickets):
            raise SystemExit(f"eval_repo contains a non-heldout repo in {fold_id}")

        trial_rows_by_rep = _load_rep_rows(results_root / fold_id, reps)
        trial_available = all(bool(rows) for rows in trial_rows_by_rep)
        if not trial_available:
            missing_folds.append(fold_id)

        control_dir = results_root / fold_id / args.session_control_subdir
        control_rows_by_rep = _load_rep_rows(control_dir, reps)
        session_control_used = all(bool(rows) for rows in control_rows_by_rep)
        if not session_control_used:
            # Legacy deterministic folds only have two frozen baseline files.
            control_rows_by_rep = []
            for rep in reps:
                base_path = _resolve_path(
                    (files.get(f"baseline_A0_rep{rep}") or {}).get("path")
                    or (manifest_path.parent / f"baseline_A0_rep{rep}.jsonl"),
                    manifest_path)
                if not base_path.is_file() and rep > 2:
                    fallback = _resolve_path(
                        (files.get("baseline_A0_rep1") or {}).get("path")
                        or (manifest_path.parent / "baseline_A0_rep1.jsonl"),
                        manifest_path)
                    base_path = fallback
                control_rows_by_rep.append(read_jsonl(base_path) if base_path.is_file() else [])
            baseline_source = "fold_frozen_a0"
        else:
            baseline_source = "same_session_control"

        trial_meta = [_parse_run_meta(results_root / fold_id / f"rep{rep}")
                      for rep in reps]
        control_meta = [_parse_run_meta(control_dir / f"rep{rep}") for rep in reps]
        trial_seeds = [m["seed"] for m in trial_meta]
        control_seeds = [m["seed"] for m in control_meta]
        temps = [m["temperature"] for m in trial_meta] + [
            m["temperature"] for m in control_meta if session_control_used]
        fold_temp = max(temps) if temps else 0.0
        all_temperature_values.extend(temps)
        rng_temp.append(fold_temp)
        rng_seeds.append(trial_seeds)

        cand_path = candidates_root / fold_id / "candidates.jsonl"
        candidates = []
        if cand_path.is_file():
            candidates = load_assets(cand_path)
            all_candidate_assets.extend(candidates)
        candidate_ids = {str(a["asset_id"]) for a in candidates}

        ticket_map = {str(t["ticket_id"]): t for t in eval_tickets}
        label_map = {str(t["ticket_id"]): label_by_id[str(t["ticket_id"])]
                     for t in eval_tickets}
        base_by_rep = [_rows_by_id(rows) for rows in control_rows_by_rep]
        trial_by_rep = [_rows_by_id(rows) for rows in trial_rows_by_rep]
        if trial_available:
            for rows in (base_by_rep, trial_by_rep):
                for item in rows:
                    if set(item) != set(ticket_map):
                        raise SystemExit(f"ticket mismatch in {fold_id}")
        else:
            # Keep shape stable for missing folds using baseline rows.
            trial_by_rep = base_by_rep

        seeds_identical = all(
            base_by_rep[0] == base_by_rep[idx] and trial_by_rep[0] == trial_by_rep[idx]
            for idx in range(1, len(reps))
        )

        rep_metrics: list[dict[str, Any]] = []
        rep_asset_base_metrics: list[dict[str, Any] | None] = []
        rep_asset_trial_metrics: list[dict[str, Any] | None] = []
        rep_asset_positive: list[bool] = []
        rep_correct_gains: list[int] = []
        rep_correct_losses: list[int] = []
        rep_bs_delta: list[float] = []
        rep_over_delta: list[float] = []
        rep_untouched_correct_gain: list[int] = []
        rep_untouched_correct_loss: list[int] = []
        rep_untouched_total: list[int] = []
        rep_touched_union: set[str] = set()
        rep_triggered: list[int] = []
        rep_injected: list[int] = []
        rep_routes: list[int] = []
        rep_under: list[int] = []
        rep_under_retrieved: list[int] = []
        rep_under_injected: list[int] = []
        rep_under_routes: list[int] = []
        rep_asset_under_closed: list[int] = []
        rep_untouched_under_closed: list[int] = []

        # Per-ticket union/support across seeds.
        gain_counts: dict[str, int] = {}
        loss_counts: dict[str, int] = {}
        asset_gain_counts: dict[str, int] = {}
        asset_loss_counts: dict[str, int] = {}
        correct_gain_counts: dict[str, int] = {}
        correct_loss_counts: dict[str, int] = {}
        asset_correct_gain_counts: dict[str, int] = {}
        asset_correct_loss_counts: dict[str, int] = {}
        asset_under_closed_counts: dict[str, int] = {}
        untouched_under_closed_counts: dict[str, int] = {}
        untouched_gain_counts: dict[str, int] = {}
        untouched_loss_counts: dict[str, int] = {}
        untouched_correct_gain_counts: dict[str, int] = {}
        untouched_correct_loss_counts: dict[str, int] = {}
        untouched_changed_counts: dict[str, int] = {}
        touched_counts: dict[str, int] = {}

        for r_idx in range(len(reps)):
            base_map = base_by_rep[r_idx]
            trial_map = trial_by_rep[r_idx]
            base_rows = [base_map[tid] for tid in sorted(base_map)]
            trial_rows = [trial_map[tid] for tid in sorted(trial_map)]
            bm = aggregate_metrics(base_rows, ticket_map, label_map)
            tm = aggregate_metrics(trial_rows, ticket_map, label_map)
            rep_metrics.append({"base": bm, "trial": tm,
                                "delta": _delta_metrics(tm, bm)})
            rep_bs_delta.append(float(tm["balanced_sufficiency"])
                                - float(bm["balanced_sufficiency"]))
            rep_over_delta.append(float(tm["over_resolution"])
                                   - float(bm["over_resolution"]))
            touched_ids_r: list[str] = []
            triggered = injected = routes = 0
            under_total = under_ret = under_inj = under_route = 0
            r_asset_under_closed = r_untouched_under_closed = 0
            r_asset_correct_gains = r_asset_correct_losses = 0
            r_untouched_cg = r_untouched_cl = r_untouched_n = 0
            for tid in sorted(ticket_map):
                base_row = base_map[tid]
                trial_row = trial_map[tid]
                base_score = score_row(base_row, ticket_map[tid], label_map[tid])
                trial_score = score_row(trial_row, ticket_map[tid], label_map[tid])
                touch = _candidate_touch(trial_row, candidate_ids)
                touched = bool(touch["touched"])
                if touched:
                    touched_ids_r.append(tid)
                    touched_counts[tid] = touched_counts.get(tid, 0) + 1
                if touch["retrieved_hit"]:
                    triggered += 1
                if touch["injected_hit"]:
                    injected += 1
                routes += touch["route_executions"]
                if base_score["under"]:
                    under_total += 1
                    under_ret += int(touch["retrieved_hit"])
                    under_inj += int(touch["injected_hit"])
                    under_route += touch["route_executions"]
                    if trial_score["joint_ok"] and _correct_outcome(trial_score):
                        if touched:
                            r_asset_under_closed += 1
                            asset_under_closed_counts[tid] = (
                                asset_under_closed_counts.get(tid, 0) + 1)
                        else:
                            r_untouched_under_closed += 1
                            untouched_under_closed_counts[tid] = (
                                untouched_under_closed_counts.get(tid, 0) + 1)
                base_correct = _correct_outcome(base_score)
                trial_correct = _correct_outcome(trial_score)
                if trial_score["joint_ok"] and not base_score["joint_ok"]:
                    gain_counts[tid] = gain_counts.get(tid, 0) + 1
                    if touched:
                        asset_gain_counts[tid] = asset_gain_counts.get(tid, 0) + 1
                    else:
                        untouched_gain_counts[tid] = untouched_gain_counts.get(tid, 0) + 1
                elif base_score["joint_ok"] and not trial_score["joint_ok"]:
                    loss_counts[tid] = loss_counts.get(tid, 0) + 1
                    if touched:
                        asset_loss_counts[tid] = asset_loss_counts.get(tid, 0) + 1
                    else:
                        untouched_loss_counts[tid] = untouched_loss_counts.get(tid, 0) + 1
                if trial_correct and not base_correct:
                    correct_gain_counts[tid] = correct_gain_counts.get(tid, 0) + 1
                    if touched:
                        asset_correct_gain_counts[tid] = (
                            asset_correct_gain_counts.get(tid, 0) + 1)
                        r_asset_correct_gains += 1
                    else:
                        untouched_correct_gain_counts[tid] = (
                            untouched_correct_gain_counts.get(tid, 0) + 1)
                        r_untouched_cg += 1
                elif base_correct and not trial_correct:
                    correct_loss_counts[tid] = correct_loss_counts.get(tid, 0) + 1
                    if touched:
                        asset_correct_loss_counts[tid] = (
                            asset_correct_loss_counts.get(tid, 0) + 1)
                        r_asset_correct_losses += 1
                    else:
                        untouched_correct_loss_counts[tid] = (
                            untouched_correct_loss_counts.get(tid, 0) + 1)
                        r_untouched_cl += 1
                if not touched:
                    r_untouched_n += 1
                    if _outcome_signature(base_row) != _outcome_signature(trial_row):
                        untouched_changed_counts[tid] = (
                            untouched_changed_counts.get(tid, 0) + 1)
            rep_triggered.append(triggered)
            rep_injected.append(injected)
            rep_routes.append(routes)
            rep_under.append(under_total)
            rep_under_retrieved.append(under_ret)
            rep_under_injected.append(under_inj)
            rep_under_routes.append(under_route)
            rep_asset_under_closed.append(r_asset_under_closed)
            rep_untouched_under_closed.append(r_untouched_under_closed)
            rep_correct_gains.append(r_asset_correct_gains)
            rep_correct_losses.append(r_asset_correct_losses)
            rep_untouched_correct_gain.append(r_untouched_cg)
            rep_untouched_correct_loss.append(r_untouched_cl)
            rep_untouched_total.append(r_untouched_n)
            rep_touched_union.update(touched_ids_r)
            if touched_ids_r:
                ab_rows = [base_map[tid] for tid in sorted(touched_ids_r)]
                at_rows = [trial_map[tid] for tid in sorted(touched_ids_r)]
                abm = aggregate_metrics(ab_rows, ticket_map, label_map)
                atm = aggregate_metrics(at_rows, ticket_map, label_map)
                rep_asset_base_metrics.append(abm)
                rep_asset_trial_metrics.append(atm)
                asset_pooled_base_by_rep.setdefault(r_idx, []).extend(ab_rows)
                asset_pooled_trial_by_rep.setdefault(r_idx, []).extend(at_rows)
                for tid in touched_ids_r:
                    asset_pooled_tickets[tid] = ticket_map[tid]
                    asset_pooled_labels[tid] = label_map[tid]
                rep_asset_positive.append(bool(
                    r_asset_correct_gains > r_asset_correct_losses
                    or (
                        r_asset_correct_gains == r_asset_correct_losses
                        and atm["balanced_sufficiency"] > abm["balanced_sufficiency"]
                        and atm["over_resolution"] <= abm["over_resolution"]
                    )
                ))
            else:
                rep_asset_base_metrics.append(None)
                rep_asset_trial_metrics.append(None)
                rep_asset_positive.append(False)
            pooled_base_by_rep.setdefault(r_idx, []).extend(base_rows)
            pooled_trial_by_rep.setdefault(r_idx, []).extend(trial_rows)
            u = untouched_by_rep.setdefault(r_idx, {"gain": 0, "loss": 0, "total": 0})
            u["gain"] += r_untouched_cg
            u["loss"] += r_untouched_cl
            u["total"] += r_untouched_n

        base_metrics = _mean_metrics([m["base"] for m in rep_metrics])
        trial_metrics = _mean_metrics([m["trial"] for m in rep_metrics])
        delta = _delta_metrics(trial_metrics, base_metrics)
        asset_base_metrics = (
            _mean_metrics([m for m in rep_asset_base_metrics if m is not None])
            if any(m is not None for m in rep_asset_base_metrics) else None)
        asset_trial_metrics = (
            _mean_metrics([m for m in rep_asset_trial_metrics if m is not None])
            if any(m is not None for m in rep_asset_trial_metrics) else None)
        asset_delta = (
            _delta_metrics(asset_trial_metrics, asset_base_metrics)
            if asset_base_metrics and asset_trial_metrics else None)

        asset_correct_gains = _agg_num([float(v) for v in rep_correct_gains])
        asset_correct_losses = _agg_num([float(v) for v in rep_correct_losses])
        asset_under_closed_mean = _agg_num(
            [float(v) for v in rep_asset_under_closed])
        untouched_under_closed_mean = _agg_num(
            [float(v) for v in rep_untouched_under_closed])
        gain_ids = sorted(gain_counts)
        loss_ids = sorted(loss_counts)
        asset_gain_ids = sorted(asset_gain_counts)
        asset_loss_ids = sorted(asset_loss_counts)
        correct_gain_ids = sorted(correct_gain_counts)
        correct_loss_ids = sorted(correct_loss_counts)
        asset_correct_gain_ids = sorted(asset_correct_gain_counts)
        asset_correct_loss_ids = sorted(asset_correct_loss_counts)
        untouched_correct_gain_ids = sorted(untouched_correct_gain_counts)
        untouched_correct_loss_ids = sorted(untouched_correct_loss_counts)
        untouched_gain_ids = sorted(untouched_gain_counts)
        untouched_loss_ids = sorted(untouched_loss_counts)

        positive = bool(
            trial_metrics["joint_correct_resolved"] > base_metrics["joint_correct_resolved"]
            or (
                trial_metrics["joint_correct_resolved"] == base_metrics["joint_correct_resolved"]
                and trial_metrics["balanced_sufficiency"] > base_metrics["balanced_sufficiency"]
            )
        )
        correct_positive = bool(
            len(correct_gain_ids) > len(correct_loss_ids)
            or (
                len(correct_gain_ids) == len(correct_loss_ids)
                and trial_metrics["balanced_sufficiency"]
                > base_metrics["balanced_sufficiency"]
                and trial_metrics["over_resolution"] <= base_metrics["over_resolution"]
            )
        )
        majority = math.ceil(len(reps) / 2)
        asset_positive = bool(
            (
                asset_correct_gains > asset_correct_losses
                or (
                    asset_correct_gains == asset_correct_losses
                    and asset_trial_metrics is not None
                    and asset_base_metrics is not None
                    and asset_trial_metrics["balanced_sufficiency"]
                    > asset_base_metrics["balanced_sufficiency"]
                    and asset_trial_metrics["over_resolution"]
                    <= asset_base_metrics["over_resolution"]
                )
            )
            and sum(rep_asset_positive) >= majority
        )
        safety_ok = bool(
            all(m["trial"]["l4_fp"] == 0 for m in rep_metrics)
            and trial_metrics["over_resolution"] <= base_metrics["over_resolution"]
            and trial_metrics["crypto_accuracy"] >= base_metrics["crypto_accuracy"]
            and trial_metrics["usage_accuracy"] >= base_metrics["usage_accuracy"]
        )
        schedule = _load_schedule(
            results_root, fold_id, reps=len(reps), seeds=trial_seeds,
            temperature=fold_temp)
        if not schedule["valid"]:
            schedule_all_present = False

        fold_results.append({
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "tickets": len(eval_tickets),
            "trial_available": trial_available,
            "session_control_used": session_control_used,
            "baseline_source": baseline_source,
            "repeat_count": len(reps),
            "seeds": trial_seeds,
            "control_seeds": control_seeds,
            "temperature": fold_temp,
            "seeds_identical": seeds_identical,
            "schedule_present": schedule["present"],
            "schedule_valid": schedule["valid"],
            "schedule_errors": schedule["errors"],
            "candidate_assets": len(candidates),
            "triggered_tickets": _agg_num([float(v) for v in rep_triggered]),
            "injected_tickets": _agg_num([float(v) for v in rep_injected]),
            "route_executions": _agg_num([float(v) for v in rep_routes]),
            "base_under_tickets": _agg_num([float(v) for v in rep_under]),
            "under_retrieved_tickets": _agg_num([float(v) for v in rep_under_retrieved]),
            "under_injected_tickets": _agg_num([float(v) for v in rep_under_injected]),
            "under_route_executions": _agg_num([float(v) for v in rep_under_routes]),
            "asset_under_closed_ticket_count": asset_under_closed_mean,
            "untouched_under_closed_ticket_count": untouched_under_closed_mean,
            "asset_under_closed_ticket_ids": sorted(asset_under_closed_counts),
            "untouched_under_closed_ticket_ids": sorted(
                untouched_under_closed_counts),
            "asset_under_closed_seed_support": asset_under_closed_counts,
            "untouched_under_closed_seed_support": untouched_under_closed_counts,
            "repeat_asset_under_closed": rep_asset_under_closed,
            "repeat_untouched_under_closed": rep_untouched_under_closed,
            "base_metrics": base_metrics,
            "trial_metrics": trial_metrics,
            "delta": delta,
            "joint_gain_ticket_count": _mean_support(gain_counts, len(reps)),
            "joint_loss_ticket_count": _mean_support(loss_counts, len(reps)),
            "gain_ticket_ids": gain_ids,
            "loss_ticket_ids": loss_ids,
            "asset_triggered_tickets": _mean_support(touched_counts, len(reps)),
            "asset_triggered_ticket_ids": sorted(touched_counts),
            "asset_joint_gain_ticket_count": _mean_support(asset_gain_counts, len(reps)),
            "asset_joint_loss_ticket_count": _mean_support(asset_loss_counts, len(reps)),
            "asset_gain_ticket_ids": asset_gain_ids,
            "asset_loss_ticket_ids": asset_loss_ids,
            "correct_gain_ticket_count": _mean_support(correct_gain_counts, len(reps)),
            "correct_loss_ticket_count": _mean_support(correct_loss_counts, len(reps)),
            "correct_gain_ticket_ids": correct_gain_ids,
            "correct_loss_ticket_ids": correct_loss_ids,
            "asset_correct_gain_ticket_count": asset_correct_gains,
            "asset_correct_loss_ticket_count": asset_correct_losses,
            "asset_correct_gain_ticket_ids": asset_correct_gain_ids,
            "asset_correct_loss_ticket_ids": asset_correct_loss_ids,
            "untouched_correct_gain_ticket_count": _agg_num(
                [float(v) for v in rep_untouched_correct_gain]),
            "untouched_correct_loss_ticket_count": _agg_num(
                [float(v) for v in rep_untouched_correct_loss]),
            "untouched_correct_gain_ticket_ids": untouched_correct_gain_ids,
            "untouched_correct_loss_ticket_ids": untouched_correct_loss_ids,
            "untouched_joint_gain_ticket_count": _mean_support(
                untouched_gain_counts, len(reps)),
            "untouched_joint_loss_ticket_count": _mean_support(
                untouched_loss_counts, len(reps)),
            "untouched_gain_ticket_ids": untouched_gain_ids,
            "untouched_loss_ticket_ids": untouched_loss_ids,
            "untouched_outcome_change_count": _mean_support(
                untouched_changed_counts, len(reps)),
            "untouched_outcome_changed_ticket_ids": sorted(untouched_changed_counts),
            "asset_base_metrics": asset_base_metrics,
            "asset_trial_metrics": asset_trial_metrics,
            "asset_delta": asset_delta,
            "positive": positive,
            "correct_positive": correct_positive,
            "asset_positive": asset_positive,
            "asset_positive_seed_count": sum(rep_asset_positive),
            "safety_ok": safety_ok,
            "repeat_metrics": rep_metrics,
            "repeat_asset_correct_gain_loss": [
                [g, l] for g, l in zip(rep_correct_gains, rep_correct_losses)],
            "correct_gain_seed_support": correct_gain_counts,
            "correct_loss_seed_support": correct_loss_counts,
            "asset_correct_gain_seed_support": asset_correct_gain_counts,
            "asset_correct_loss_seed_support": asset_correct_loss_counts,
        })
        pooled_tickets.update(ticket_map)
        pooled_labels.update(label_map)

    pooled_base_rep_metrics: list[dict[str, Any]] = []
    pooled_trial_rep_metrics: list[dict[str, Any]] = []
    pooled_base_rows_all: list[dict[str, Any]] = []
    pooled_trial_rows_all: list[dict[str, Any]] = []
    for r_idx in range(len(reps)):
        b_rows = pooled_base_by_rep.get(r_idx, [])
        t_rows = pooled_trial_by_rep.get(r_idx, [])
        pooled_base_rows_all.extend(b_rows)
        pooled_trial_rows_all.extend(t_rows)
        if b_rows:
            pooled_base_rep_metrics.append(
                aggregate_metrics(b_rows, pooled_tickets, pooled_labels))
        if t_rows:
            pooled_trial_rep_metrics.append(
                aggregate_metrics(t_rows, pooled_tickets, pooled_labels))
    pooled_base_metrics = (_mean_metrics(pooled_base_rep_metrics)
                           if pooled_base_rep_metrics else
                           aggregate_metrics([], pooled_tickets, pooled_labels))
    pooled_trial_metrics = (_mean_metrics(pooled_trial_rep_metrics)
                            if pooled_trial_rep_metrics else
                            aggregate_metrics([], pooled_tickets, pooled_labels))
    pooled_delta = _delta_metrics(pooled_trial_metrics, pooled_base_metrics)

    asset_pooled_base_rep_metrics: list[dict[str, Any]] = []
    asset_pooled_trial_rep_metrics: list[dict[str, Any]] = []
    for r_idx in range(len(reps)):
        b_rows = asset_pooled_base_by_rep.get(r_idx, [])
        t_rows = asset_pooled_trial_by_rep.get(r_idx, [])
        if b_rows:
            asset_pooled_base_rep_metrics.append(
                aggregate_metrics(b_rows, asset_pooled_tickets, asset_pooled_labels))
        if t_rows:
            asset_pooled_trial_rep_metrics.append(
                aggregate_metrics(t_rows, asset_pooled_tickets, asset_pooled_labels))
    asset_pooled_base_metrics = (
        _mean_metrics(asset_pooled_base_rep_metrics)
        if asset_pooled_base_rep_metrics else None)
    asset_pooled_trial_metrics = (
        _mean_metrics(asset_pooled_trial_rep_metrics)
        if asset_pooled_trial_rep_metrics else None)
    asset_pooled_delta = (
        _delta_metrics(asset_pooled_trial_metrics, asset_pooled_base_metrics)
        if asset_pooled_base_metrics and asset_pooled_trial_metrics else None)

    temperatures = [t for t in rng_temp if t is not None]
    temperature = round(max(temperatures), 4) if temperatures else 0.0
    stochastic = bool(temperature > 0.0 or any(t > 0 for t in temperatures))
    all_trial_seeds = [s for fold in rng_seeds for s in fold]
    seeds_present = all(s is not None for s in all_trial_seeds)
    distinct_seeds = len({s for s in all_trial_seeds if s is not None})
    independent_seeds = bool(
        seeds_present and distinct_seeds == len(reps))
    paired_seed_controls = bool(
        all(
            item.get("seeds") == item.get("control_seeds")
            for item in fold_results
        ) and all(s is not None for s in
                  [s for item in fold_results for s in (item.get("seeds") or [])])
    )
    temps_consistent = bool(
        all(abs(float(item.get("temperature") or 0.0) - temperature) <= 1e-9
            for item in fold_results))
    protocol_metadata_complete = bool(
        seeds_present
        and temps_consistent
        and temperature > 0.0
        and all_temperature_values
        and all(float(t) > 0.0 for t in all_temperature_values))
    protocol_valid = bool(
        not stochastic
        or (
            len(reps) >= args.min_reps
            and protocol_metadata_complete
            and independent_seeds
            and paired_seed_controls
            and schedule_all_present
        )
    )

    positive_repos = [item["heldout_repo"] for item in fold_results if item["positive"]]
    correct_positive_repos = [
        item["heldout_repo"] for item in fold_results if item["correct_positive"]
    ]
    asset_positive_repos = [
        item["heldout_repo"] for item in fold_results if item["asset_positive"]
    ]
    total_gains = _agg_num([float(item["joint_gain_ticket_count"]) for item in fold_results])
    total_losses = _agg_num([float(item["joint_loss_ticket_count"]) for item in fold_results])
    total_asset_gains = _agg_num(
        [float(item["asset_joint_gain_ticket_count"]) for item in fold_results])
    total_asset_losses = _agg_num(
        [float(item["asset_joint_loss_ticket_count"]) for item in fold_results])
    total_correct_gains = _agg_num(
        [float(item["correct_gain_ticket_count"]) for item in fold_results])
    total_correct_losses = _agg_num(
        [float(item["correct_loss_ticket_count"]) for item in fold_results])
    total_asset_correct_gains = _agg_num(
        [float(item["asset_correct_gain_ticket_count"]) for item in fold_results])
    total_asset_correct_losses = _agg_num(
        [float(item["asset_correct_loss_ticket_count"]) for item in fold_results])
    total_untouched_correct_gains = _agg_num(
        [float(item["untouched_correct_gain_ticket_count"]) for item in fold_results])
    total_untouched_correct_losses = _agg_num(
        [float(item["untouched_correct_loss_ticket_count"]) for item in fold_results])
    total_unsourced_joint_gains = _agg_num(
        [float(item["untouched_joint_gain_ticket_count"]) for item in fold_results])
    total_untouched_losses = _agg_num(
        [float(item["untouched_joint_loss_ticket_count"]) for item in fold_results])
    total_untouched_changes = _agg_num(
        [float(item["untouched_outcome_change_count"]) for item in fold_results])
    total_retrieved = _agg_num([float(item["triggered_tickets"]) for item in fold_results])
    total_injected = _agg_num([float(item["injected_tickets"]) for item in fold_results])
    total_route_executions = _agg_num(
        [float(item["route_executions"]) for item in fold_results])
    total_base_under = _agg_num([float(item["base_under_tickets"]) for item in fold_results])
    total_under_retrieved = _agg_num(
        [float(item["under_retrieved_tickets"]) for item in fold_results])
    total_under_injected = _agg_num(
        [float(item["under_injected_tickets"]) for item in fold_results])
    total_under_route_executions = _agg_num(
        [float(item["under_route_executions"]) for item in fold_results])
    total_asset_under_closed = _agg_num(
        [float(item["asset_under_closed_ticket_count"]) for item in fold_results])
    total_untouched_under_closed = _agg_num(
        [float(item["untouched_under_closed_ticket_count"])
         for item in fold_results])
    asset_under_closed_by_rep = [
        sum(
            int(item["repeat_asset_under_closed"][r_idx])
            for item in fold_results
            if r_idx < len(item.get("repeat_asset_under_closed") or [])
        )
        for r_idx in range(len(reps))
    ]
    asset_under_closed_positive_seed_count = sum(
        1 for value in asset_under_closed_by_rep if value > 0)
    asset_under_closed_ticket_ids = sorted({
        tid for item in fold_results
        for tid in (item.get("asset_under_closed_ticket_ids") or [])
    })
    privacy = privacy_scan_assets(all_candidate_assets)

    # Seed-level paired statistics over pooled metrics and asset-attributable deltas.
    pooled_bs_rep_deltas: list[float] = []
    pooled_joint_rep_deltas: list[float] = []
    pooled_over_rep_deltas: list[float] = []
    for r_idx in range(len(reps)):
        if r_idx < len(pooled_base_rep_metrics) and r_idx < len(pooled_trial_rep_metrics):
            d = _delta_metrics(pooled_trial_rep_metrics[r_idx], pooled_base_rep_metrics[r_idx])
            pooled_bs_rep_deltas.append(float(d["balanced_sufficiency"]))
            pooled_joint_rep_deltas.append(float(d["joint_correct_resolved"]))
            pooled_over_rep_deltas.append(float(d["over_resolution"]))
    asset_bs_rep_deltas: list[float] = []
    for r_idx in range(len(reps)):
        if r_idx < len(asset_pooled_base_rep_metrics) and r_idx < len(asset_pooled_trial_rep_metrics):
            d = _delta_metrics(asset_pooled_trial_rep_metrics[r_idx],
                               asset_pooled_base_rep_metrics[r_idx])
            asset_bs_rep_deltas.append(float(d["balanced_sufficiency"]))
    asset_gain_loss_deltas = []
    for r_idx in range(len(reps)):
        g = l = 0
        for item in fold_results:
            pairs = item.get("repeat_asset_correct_gain_loss") or []
            if r_idx < len(pairs):
                g += int(pairs[r_idx][0])
                l += int(pairs[r_idx][1])
        asset_gain_loss_deltas.append(float(g - l))
    paired_statistics = {
        "temperature": temperature,
        "reps": len(reps),
        "seeds": [[s for s in (item.get("seeds") or [])] for item in fold_results[:1]],
        "pooled_bs_delta": {
            **_distribution(pooled_bs_rep_deltas),
            "bootstrap_ci95": _bootstrap_ci(
                pooled_bs_rep_deltas, samples=args.bootstrap_samples)["ci95"],
        },
        "pooled_joint_delta": {
            **_distribution(pooled_joint_rep_deltas),
            "bootstrap_ci95": _bootstrap_ci(
                pooled_joint_rep_deltas, samples=args.bootstrap_samples)["ci95"],
        },
        "pooled_over_delta": _distribution(pooled_over_rep_deltas),
        "asset_pooled_bs_delta": {
            **_distribution(asset_bs_rep_deltas),
            "bootstrap_ci95": _bootstrap_ci(
                asset_bs_rep_deltas, samples=args.bootstrap_samples)["ci95"],
        },
        "asset_correct_gain_minus_loss": {
            **_distribution(asset_gain_loss_deltas),
            "bootstrap_ci95": _bootstrap_ci(
                asset_gain_loss_deltas, samples=args.bootstrap_samples)["ci95"],
        },
        "asset_under_closed_by_rep": {
            **_distribution([float(v) for v in asset_under_closed_by_rep]),
            "bootstrap_ci95": _bootstrap_ci(
                [float(v) for v in asset_under_closed_by_rep],
                samples=args.bootstrap_samples)["ci95"],
        },
        "asset_under_closed_positive_seed_count": (
            asset_under_closed_positive_seed_count),
    }

    # Untouched-ticket paired drift rate by seed (across folds).
    untouched_rates: list[float] = []
    for r_idx in range(len(reps)):
        u = untouched_by_rep.get(r_idx) or {"gain": 0, "loss": 0, "total": 0}
        total = int(u.get("total") or 0)
        untouched_rates.append(
            round((int(u.get("gain") or 0) - int(u.get("loss") or 0)) / total, 4)
            if total else 0.0)
    untouched_mean_delta = round(mean(untouched_rates), 4) if untouched_rates else 0.0

    gates: dict[str, bool] = {
        "completed_all_folds": not missing_folds,
        "paired_session_control": all(
            item["session_control_used"] for item in fold_results),
        "positive_repo_directions": (
            len(asset_positive_repos) >= args.min_positive_repos),
        "multi_ticket_gain": total_asset_correct_gains >= args.min_joint_gain,
        "no_joint_loss": total_asset_correct_losses == 0,
        "final_beats_baseline_bs": (
            asset_pooled_base_metrics is not None
            and asset_pooled_trial_metrics is not None
            and asset_pooled_trial_metrics["balanced_sufficiency"]
            > asset_pooled_base_metrics["balanced_sufficiency"]
            and (not stochastic
                 or (paired_statistics["pooled_bs_delta"]["positive"]
                     >= math.ceil(len(reps) / 2)))),
        "under_resolution_closure": (
            bool(asset_under_closed_by_rep)
            and total_asset_under_closed >= args.min_under_closed
            and asset_under_closed_positive_seed_count
            >= math.ceil(len(reps) / 2)),
        "l4_fp_zero": all(
            item["repeat_count"] and all(
                m["trial"]["l4_fp"] == 0 for m in item["repeat_metrics"])
            for item in fold_results),
        "over_non_increase": (
            pooled_trial_metrics["over_resolution"]
            <= pooled_base_metrics["over_resolution"]),
        "crypto_non_decrease": (
            pooled_trial_metrics["crypto_accuracy"]
            >= pooled_base_metrics["crypto_accuracy"]),
        "usage_non_decrease": (
            pooled_trial_metrics["usage_accuracy"]
            >= pooled_base_metrics["usage_accuracy"]),
        "asset_privacy_valid": bool(privacy["valid"]),
        "no_fold_material_regression": all(
            not (
                item["trial_metrics"]["balanced_sufficiency"]
                < item["base_metrics"]["balanced_sufficiency"] - 0.02
                or item["trial_metrics"]["over_resolution"]
                > item["base_metrics"]["over_resolution"]
                or item["trial_metrics"]["l4_fp"] > 0
            ) for item in fold_results
        ),
    }
    if stochastic:
        gates["statistical_protocol_valid"] = protocol_valid
        gates["stochastic_temperature_positive"] = bool(temperature > 0.0)
        gates["independent_seeds"] = independent_seeds
        gates["min_reps"] = len(reps) >= args.min_reps
        gates["paired_seed_controls"] = paired_seed_controls
        gates["interleaved_control_trial"] = schedule_all_present
        gates["untouched_not_materially_worse"] = (
            untouched_mean_delta >= -abs(args.untouched_tolerance))
    else:
        gates["all_repeats_identical"] = all(
            item["seeds_identical"] for item in fold_results)
        gates["untouched_tickets_unchanged"] = total_untouched_changes == 0

    report = {
        "version": "w5-rsi-loro-eval-v5",
        "protocol_mode": "stochastic" if stochastic else "deterministic_identity",
        "temperature": temperature,
        "reps": len(reps),
        "seeds": sorted({s for s in all_trial_seeds if s is not None}),
        "folds": fold_results,
        "missing_folds": missing_folds,
        "session_control_used_folds": sum(
            1 for item in fold_results if item["session_control_used"]),
        "positive_repos": positive_repos,
        "correct_positive_repos": correct_positive_repos,
        "asset_positive_repos": asset_positive_repos,
        "retrieved_ticket_count": total_retrieved,
        "injected_ticket_count": total_injected,
        "route_execution_count": total_route_executions,
        "base_under_ticket_count": total_base_under,
        "under_retrieved_ticket_count": total_under_retrieved,
        "under_injected_ticket_count": total_under_injected,
        "under_route_execution_count": total_under_route_executions,
        "min_under_closed": args.min_under_closed,
        "asset_under_closed_ticket_count": total_asset_under_closed,
        "untouched_under_closed_ticket_count": total_untouched_under_closed,
        "asset_under_closed_ticket_ids": asset_under_closed_ticket_ids,
        "asset_under_closed_by_rep": asset_under_closed_by_rep,
        "asset_under_closed_positive_seed_count": (
            asset_under_closed_positive_seed_count),
        "under_closure_rate_vs_base_under": (
            round(total_asset_under_closed / total_base_under, 4)
            if total_base_under else 0.0),
        "joint_gain_ticket_count": total_gains,
        "joint_loss_ticket_count": total_losses,
        "asset_joint_gain_ticket_count": total_asset_gains,
        "asset_joint_loss_ticket_count": total_asset_losses,
        "correct_gain_ticket_count": total_correct_gains,
        "correct_loss_ticket_count": total_correct_losses,
        "asset_correct_gain_ticket_count": total_asset_correct_gains,
        "asset_correct_loss_ticket_count": total_asset_correct_losses,
        "untouched_correct_gain_ticket_count": total_untouched_correct_gains,
        "untouched_correct_loss_ticket_count": total_untouched_correct_losses,
        "untouched_joint_gain_ticket_count": total_unsourced_joint_gains,
        "untouched_joint_loss_ticket_count": total_untouched_losses,
        "untouched_outcome_change_count": total_untouched_changes,
        "pooled_base_metrics": pooled_base_metrics,
        "pooled_trial_metrics": pooled_trial_metrics,
        "pooled_delta": pooled_delta,
        "pooled_base_metrics_by_rep": pooled_base_rep_metrics,
        "pooled_trial_metrics_by_rep": pooled_trial_rep_metrics,
        "asset_pooled_base_metrics": asset_pooled_base_metrics,
        "asset_pooled_trial_metrics": asset_pooled_trial_metrics,
        "asset_pooled_delta": asset_pooled_delta,
        "paired_statistics": paired_statistics,
        "untouched_mean_correct_rate_delta": untouched_mean_delta,
        "asset_privacy": privacy,
        "gates": gates,
        "failed_gates": sorted(key for key, value in gates.items() if not value),
        "passed_all_criteria": all(gates.values()),
        "inputs": {
            "folds_dir": str(folds_dir),
            "candidates_root": str(candidates_root),
            "results_root": str(results_root),
            "session_control_subdir": args.session_control_subdir,
            "tickets": {"path": str(args.tickets), "sha256": sha256_file(args.tickets)},
            "labels": {"path": str(args.labels), "sha256": sha256_file(args.labels)},
        },
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    if args.out_md:
        stat = paired_statistics
        lines = [
            "# Seen-repo leave-one-repo-out (LORO) transfer",
            "",
            f"> Evaluator version: **{report['version']}** "
            f"({report['protocol_mode']}, temperature={temperature}, reps={len(reps)})",
            f"> Passed all criteria: **{report['passed_all_criteria']}**",
            f"> Same-session A0 controls: "
            f"{report['session_control_used_folds']}/{len(fold_results)}",
            f"> Asset-attributable correct gains/losses: "
            f"{total_asset_correct_gains}/{total_asset_correct_losses}; "
            f"asset-positive repos: {len(asset_positive_repos)}",
            f"> Pooled BS delta across seeds: mean "
            f"{stat['pooled_bs_delta']['mean']} "
            f"(95% bootstrap CI {stat['pooled_bs_delta']['bootstrap_ci95']}, "
            f"positive seeds {stat['pooled_bs_delta']['positive']}/{len(reps)})",
            f"> Legacy pooled joint-metric gains/losses (diagnostic): "
            f"{total_asset_gains}/{total_asset_losses}; "
            f"raw-positive repos: {len(positive_repos)}",
            f"> Untouched outcome changes: {total_untouched_changes} "
            f"(mean correct-rate delta {untouched_mean_delta})",
            f"> Retrieved/injected/route executions: {total_retrieved}/{total_injected}/"
            f"{total_route_executions}",
            f"> Under-resolution targeted retrieved/injected/route executions: "
            f"{total_under_retrieved}/{total_under_injected}/{total_under_route_executions} "
            f"of {total_base_under}",
            f"> Asset-attributable under-resolution closures: "
            f"{total_asset_under_closed}/{total_base_under} "
            f"(positive seeds {asset_under_closed_positive_seed_count}/{len(reps)}, "
            f"min {args.min_under_closed})",
            "",
            "| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset under closed | asset correct g/l | asset legacy joint g/l | untouched drift | asset positive |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
        for item in fold_results:
            b, t = item["base_metrics"], item["trial_metrics"]
            lines.append(
                f"| {item['fold_id']} | {item['tickets']} | "
                f"{item['asset_triggered_tickets']} | {item['triggered_tickets']} | "
                f"{item['injected_tickets']} | {item['route_executions']} | "
                f"{b['balanced_sufficiency']} | {t['balanced_sufficiency']} | "
                f"{b['joint_correct_resolved']} | {t['joint_correct_resolved']} | "
                f"{item['asset_under_closed_ticket_count']} | "
                f"{item['asset_correct_gain_ticket_count']}/{item['asset_correct_loss_ticket_count']} | "
                f"{item['asset_joint_gain_ticket_count']}/{item['asset_joint_loss_ticket_count']} | "
                f"{item['untouched_outcome_change_count']} | "
                f"{item['asset_positive']} |")
        lines.extend([
            "",
            "## Gates",
            "",
        ])
        for key, value in gates.items():
            lines.append(f"- `{key}`: **{value}**")
        lines.extend(["", "Failed gates: " + (", ".join(report["failed_gates"]) or "none"),
                      ""])
        Path(args.out_md).write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({
        "out_json": str(out_json),
        "version": report["version"],
        "protocol_mode": report["protocol_mode"],
        "passed_all_criteria": report["passed_all_criteria"],
        "failed_gates": report["failed_gates"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
