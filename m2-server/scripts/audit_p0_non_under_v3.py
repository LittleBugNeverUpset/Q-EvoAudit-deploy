#!/usr/bin/env python3
"""Audit the pre-registered v3 P0 guarded stochastic LORO run at runtime.

The v3 P0 policy has an empty non-under allowlist: any non-under route event
fails the run, even if it is structurally trigger-matched. The audit also
verifies that:

* every trial/control arm is present for all folds and reps;
* runtime retrieval and system-checklist injection match the deterministic
  preflight reconstruction from the frozen candidates;
* no cross-language retrieval or route action occurs;
* no structurally mismatched, usage-pre-resolution, or duplicate-per-ticket
  route executes;
* no baseline non-under ticket gains a new resolution or loses a correct
  outcome under the paired same-session control.

This script is frozen before the GPU run. It never changes labels or gates.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import (  # noqa: E402
    condition_matches,
    load_assets,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
    tool_route_trigger_matches,
)
from m2agent.experience_evolution import (  # noqa: E402
    read_jsonl,
    score_row,
    sha256_file,
)

EXPECTED_FOLDS = 23
EXPECTED_TICKETS = 566
EXPECTED_ROWS = 644
EXPECTED_ENVELOPE_EVENTS = 8
RETRIEVAL_MODE = "two_stage_exact_language"
TOP_K = 3


def _resolve_path(raw: str | Path, fold_dir: Path) -> Path:
    path = Path(raw)
    if path.is_absolute() or path.is_file():
        return path
    for candidate in (fold_dir / path, SERVER_ROOT / path):
        if candidate.is_file():
            return candidate
    return fold_dir / path


def _rows_by_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(row["ticket_id"]): row for row in rows}


def _discover_reps(base_dir: Path) -> list[int]:
    if not base_dir.is_dir():
        return []
    reps = []
    for item in base_dir.iterdir():
        match = re.fullmatch(r"rep(\d+)", item.name)
        if item.is_dir() and match:
            reps.append(int(match.group(1)))
    return sorted(set(reps))


def _read_meta_seed(rep_dir: Path) -> int | None:
    meta_path = rep_dir / "meta.txt"
    if meta_path.is_file():
        for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                if key.strip() == "seed":
                    try:
                        return int(value.strip())
                    except ValueError:
                        return None
    summary_path = rep_dir / "summary.json"
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(summary, dict) and summary.get("seed") is not None:
                return int(summary["seed"])
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return None


def _retrieved_ids(row: dict[str, Any]) -> list[str]:
    audit = row.get("experience_audit") or {}
    return [str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])]


def _injected_ids(row: dict[str, Any]) -> list[str]:
    audit = row.get("experience_audit") or {}
    if "injected_asset_ids" in audit:
        return [str(asset_id) for asset_id in (audit.get("injected_asset_ids") or [])]
    if audit.get("delivery") == "system_checklist":
        return [str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])]
    return []


def _correct_outcome(score: dict[str, Any]) -> bool:
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def _expected_runtime_delivery(
    assets: list[dict[str, Any]],
    asset_by_id: dict[str, dict[str, Any]],
    ticket: dict[str, Any],
) -> tuple[list[str], list[str], int, int]:
    """Mirror S0 runtime retrieval + P0 structural filter + checklist render."""
    features = ticket_features(ticket)
    raw_retrieved = retrieve_assets(
        assets, features, top_k=TOP_K, statuses=("candidate",),
        retrieval_mode=RETRIEVAL_MODE)
    structural_mismatch_count = 0
    cross_language_count = 0
    filtered: list[dict[str, Any]] = []
    ticket_language = str(ticket.get("language") or "")
    for item in raw_retrieved:
        asset_id = str(item.get("asset_id") or "")
        raw_asset = asset_by_id.get(asset_id, {})
        when = raw_asset.get("when") or {}
        asset_language = when.get("language")
        if (asset_language is not None
                and not condition_matches(
                    {"language": asset_language}, features)):
            cross_language_count += 1
        if (item.get("asset_type") == "tool_route"
                and not tool_route_trigger_matches(raw_asset, ticket)):
            structural_mismatch_count += 1
            continue
        filtered.append(item)
    rendered = render_experience_hints(filtered, ticket=ticket)
    expected_retrieved = [
        str(item.get("asset_id") or "") for item in raw_retrieved]
    expected_injected = [str(item.get("id") or "") for item in rendered]
    return (
        expected_retrieved,
        expected_injected,
        structural_mismatch_count,
        cross_language_count,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--policy", required=True,
                    help="frozen v3 non_under_policy.json")
    ap.add_argument("--results-root", required=True)
    ap.add_argument("--folds-dir", required=True)
    ap.add_argument("--candidates-root", required=True)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--preflight", required=True,
                    help="frozen v3 P0 preflight JSON")
    ap.add_argument("--reps", type=int, default=None)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", default=None)
    args = ap.parse_args(argv)

    policy_path = Path(args.policy)
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy_body = policy.get("policy") or {}
    budget = policy.get("budget") or {}
    max_per_seed = int(budget.get("max_non_under_events_per_seed") or 15)
    max_per_ticket = int(
        budget.get("max_non_under_events_per_ticket_per_seed") or 1)
    max_total = int(
        budget.get("max_non_under_events_total_across_3_seeds") or 45)
    preflight_path = Path(args.preflight)
    preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
    preflight_summary = preflight.get("summary") or {}

    labels_by_id = {
        str(label["ticket_id"]): label
        for label in read_jsonl(Path(args.labels))
    }
    folds_dir = Path(args.folds_dir)
    candidates_root = Path(args.candidates_root)
    results_root = Path(args.results_root)
    fold_manifest_paths = sorted(folds_dir.glob("fold_*/fold_manifest.json"))
    if not fold_manifest_paths:
        raise SystemExit(f"no fold manifests under {folds_dir}")

    if args.reps is not None:
        reps = list(range(1, int(args.reps) + 1))
    else:
        reps = []
        for manifest_path in fold_manifest_paths:
            fold = json.loads(manifest_path.read_text(encoding="utf-8"))
            candidate_reps = _discover_reps(
                results_root / str(fold["fold_id"]))
            if candidate_reps:
                reps = candidate_reps
                break
        if not reps:
            raise SystemExit(f"no repN directories under {results_root}")

    violations: list[dict[str, Any]] = []

    def add_violation(kind: str, **payload: Any) -> None:
        violations.append({"kind": kind, **payload})

    if policy.get("version") != "w5-rsi-p0-non-under-policy-v3":
        add_violation("unexpected_policy_version", version=policy.get("version"))
    if policy.get("allowlist_tuples") != []:
        add_violation("non_empty_allowlist", allowlist=policy.get("allowlist_tuples"))
    if policy_body.get("retrieval_mode") != RETRIEVAL_MODE:
        add_violation(
            "unexpected_retrieval_mode",
            retrieval_mode=policy_body.get("retrieval_mode"))
    if policy_body.get("route_policy") != "p0_guard_v1":
        add_violation(
            "unexpected_route_policy", route_policy=policy_body.get("route_policy"))
    if int(preflight_summary.get("envelope_events_non_under", -1)) != 0:
        add_violation(
            "preflight_non_under_not_zero",
            count=preflight_summary.get("envelope_events_non_under"))
    if int(preflight_summary.get("envelope_events") or -1) != EXPECTED_ENVELOPE_EVENTS:
        add_violation(
            "preflight_envelope_event_count_mismatch",
            count=preflight_summary.get("envelope_events"))
    if int(preflight_summary.get("folds") or -1) != EXPECTED_FOLDS:
        add_violation("preflight_fold_count_mismatch", folds=preflight_summary.get("folds"))
    if int(preflight_summary.get("tickets") or -1) != EXPECTED_TICKETS:
        add_violation("preflight_ticket_count_mismatch", tickets=preflight_summary.get("tickets"))
    if int(preflight_summary.get("candidate_rows") or -1) != EXPECTED_ROWS:
        add_violation("preflight_candidate_rows_mismatch", rows=preflight_summary.get("candidate_rows"))

    observed_non_under_events: list[dict[str, Any]] = []
    non_under_events_by_rep: dict[int, int] = {rep: 0 for rep in reps}
    per_ticket_rep_events: Counter[tuple[int, str, str]] = Counter()
    per_ticket_rep_routes: Counter[tuple[int, str, str]] = Counter()
    cross_language_retrievals: list[dict[str, Any]] = []
    cross_language_routes: list[dict[str, Any]] = []
    structural_mismatch_route_events: list[dict[str, Any]] = []
    usage_pre_resolution_events: list[dict[str, Any]] = []
    new_resolutions: list[dict[str, Any]] = []
    correct_losses: list[dict[str, Any]] = []
    non_under_outcomes_checked = 0
    retrieval_mismatches: list[dict[str, Any]] = []
    injected_mismatches: list[dict[str, Any]] = []
    rows_checked = 0
    ticket_rows_checked = 0
    ticket_rows_missing = 0

    reconstruction = Counter()
    reconstruction_examples: dict[str, list[dict[str, Any]]] = {}

    def mismatch(kind: str, **payload: Any) -> None:
        bucket = reconstruction_examples.setdefault(kind, [])
        if len(bucket) < 10:
            bucket.append(payload)

    for manifest_path in fold_manifest_paths:
        fold = json.loads(manifest_path.read_text(encoding="utf-8"))
        fold_id = str(fold["fold_id"])
        files = fold.get("files") or {}
        eval_path = _resolve_path(
            (files.get("eval_repo") or files.get("heldout") or {}).get("path")
            or (manifest_path.parent / "eval_repo.jsonl"), manifest_path.parent)
        eval_tickets = read_jsonl(eval_path)
        ticket_map = {str(t["ticket_id"]): t for t in eval_tickets}
        label_map = {
            str(t["ticket_id"]): labels_by_id[str(t["ticket_id"])]
            for t in eval_tickets
        }
        candidate_path = candidates_root / fold_id / "candidates.jsonl"
        try:
            assets = load_assets(candidate_path)
        except (OSError, ValueError) as exc:
            add_violation("missing_or_invalid_candidates", fold_id=fold_id,
                          error=str(exc))
            assets = []
        asset_by_id = {
            str(asset.get("asset_id") or ""): asset for asset in assets}
        asset_languages = {
            str(asset.get("asset_id") or ""): {
                str((asset.get("when") or {}).get("language"))}
            for asset in assets if (asset.get("when") or {}).get("language")
        }

        expected_delivery: dict[str, tuple[list[str], list[str]]] = {}
        for tid, ticket in ticket_map.items():
            expected_retrieved, expected_injected, structural_mismatch, \
                cross_language = _expected_runtime_delivery(
                    assets, asset_by_id, ticket)
            expected_delivery[tid] = (expected_retrieved, expected_injected)
            if expected_retrieved:
                reconstruction["raw_retrieved_tickets"] += 1
                reconstruction["raw_retrieved_assets"] += len(expected_retrieved)
            if structural_mismatch:
                reconstruction["structural_mismatch_routes_retrieved"] += structural_mismatch
            if cross_language:
                reconstruction["cross_language_retrieved"] += cross_language
            if expected_injected:
                reconstruction["tickets_rendered"] += 1
                reconstruction["rendered_assets"] += len(expected_injected)
            for aid in expected_retrieved:
                asset = asset_by_id.get(aid, {})
                if asset.get("asset_type") == "evidence_hint":
                    reconstruction["tickets_with_hint_retrieved"] += 1
                    break
            for aid in expected_retrieved:
                asset = asset_by_id.get(aid, {})
                if asset.get("asset_type") == "tool_route":
                    reconstruction["tickets_with_route_retrieved"] += 1
                    break
            for aid in expected_injected:
                asset = asset_by_id.get(aid, {})
                if asset.get("asset_type") == "evidence_hint":
                    reconstruction["tickets_with_hint_rendered"] += 1
                    break
            for aid in expected_injected:
                asset = asset_by_id.get(aid, {})
                if asset.get("asset_type") == "tool_route":
                    reconstruction["tickets_with_route_rendered"] += 1
                    break

        for rep in reps:
            trial_path = results_root / fold_id / f"rep{rep}" / "results.jsonl"
            control_path = (
                results_root / fold_id / "a0_control" / f"rep{rep}" / "results.jsonl")
            if not trial_path.is_file() or not control_path.is_file():
                add_violation(
                    "missing_arm_rows", fold_id=fold_id, rep=rep,
                    trial_present=trial_path.is_file(),
                    control_present=control_path.is_file())
                continue
            trial_map = _rows_by_id(read_jsonl(trial_path))
            control_map = _rows_by_id(read_jsonl(control_path))
            seed = _read_meta_seed(results_root / fold_id / f"rep{rep}")
            if set(trial_map) != set(ticket_map) or set(control_map) != set(ticket_map):
                add_violation("ticket_set_mismatch", fold_id=fold_id, rep=rep)
                continue
            rows_checked += 2 * len(ticket_map)

            for tid in sorted(ticket_map):
                ticket_rows_checked += 1
                ticket = ticket_map[tid]
                label = label_map[tid]
                trial_row = trial_map[tid]
                control_row = control_map[tid]
                expected_retrieved, expected_injected = expected_delivery[tid]
                ticket_language = str(ticket.get("language") or "")
                observed_retrieved = _retrieved_ids(trial_row)
                observed_injected = _injected_ids(trial_row)
                if observed_retrieved != expected_retrieved:
                    retrieval_mismatches.append({
                        "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                        "expected": expected_retrieved,
                        "observed": observed_retrieved,
                    })
                if observed_injected != expected_injected:
                    injected_mismatches.append({
                        "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                        "expected": expected_injected,
                        "observed": observed_injected,
                    })
                for aid in observed_retrieved:
                    langs = asset_languages.get(aid) or set()
                    if not langs:
                        continue
                    if ticket_language not in langs:
                        cross_language_retrievals.append({
                            "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                            "asset_id": aid, "ticket_language": ticket_language,
                            "asset_languages": sorted(langs),
                        })

                base_score = score_row(control_row, ticket, label)
                trial_score = score_row(trial_row, ticket, label)
                base_under = bool(base_score["under"])
                non_under = not base_under
                if non_under:
                    non_under_outcomes_checked += 1
                    resolved_new = bool(
                        trial_score["resolved"] and not base_score["resolved"])
                    base_correct = _correct_outcome(base_score)
                    trial_correct = _correct_outcome(trial_score)
                    outcome = {
                        "fold_id": fold_id, "rep": rep, "seed": seed,
                        "ticket_id": tid,
                        "label_fact_status": label.get("fact_status"),
                        "base_resolved": bool(base_score["resolved"]),
                        "trial_resolved": bool(trial_score["resolved"]),
                        "base_correct": base_correct,
                        "trial_correct": trial_correct,
                        "new_resolution": resolved_new,
                        "correct_loss": bool(base_correct and not trial_correct),
                    }
                    if resolved_new:
                        new_resolutions.append(outcome)
                        add_violation(
                            "non_under_new_resolution", fold_id=fold_id,
                            rep=rep, seed=seed, ticket_id=tid,
                            base_resolved=bool(base_score["resolved"]),
                            trial_resolved=bool(trial_score["resolved"]))
                    if base_correct and not trial_correct:
                        correct_losses.append(outcome)
                        add_violation(
                            "non_under_correct_loss", fold_id=fold_id,
                            rep=rep, seed=seed, ticket_id=tid)

                routes = (trial_row.get("experience_audit") or {}).get("routes_applied") or []
                per_ticket_rep_routes[(rep, fold_id, tid)] += len(routes)
                if per_ticket_rep_routes[(rep, fold_id, tid)] > 1:
                    add_violation(
                        "multiple_route_events_per_ticket", fold_id=fold_id,
                        rep=rep, ticket_id=tid,
                        count=per_ticket_rep_routes[(rep, fold_id, tid)])
                for route in routes:
                    asset_id = str(route.get("asset_id") or "")
                    route_phase = str(route.get("phase") or "")
                    gap_field = str(route.get("gap_field") or route.get("field") or "")
                    tool = str(route.get("tool") or "")
                    asset = asset_by_id.get(asset_id)
                    asset_langs = asset_languages.get(asset_id) or set()
                    same_language = bool(
                        asset_langs and ticket_language in asset_langs)
                    if not same_language:
                        cross_language_routes.append({
                            "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                            "asset_id": asset_id, "phase": route_phase,
                            "ticket_language": ticket_language,
                            "asset_languages": sorted(asset_langs),
                        })
                    if asset is None:
                        add_violation(
                            "route_asset_not_in_frozen_candidates",
                            fold_id=fold_id, rep=rep, ticket_id=tid,
                            asset_id=asset_id)
                    elif (asset.get("asset_type") == "tool_route"
                          and not tool_route_trigger_matches(asset, ticket)):
                        structural_mismatch_route_events.append({
                            "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                            "asset_id": asset_id, "phase": route_phase,
                        })
                    if route_phase == "pre_resolution" and gap_field == "usage":
                        usage_pre_resolution_events.append({
                            "fold_id": fold_id, "rep": rep, "ticket_id": tid,
                            "asset_id": asset_id, "phase": route_phase,
                            "gap_field": gap_field,
                        })
                    if not non_under:
                        continue
                    event = {
                        "fold_id": fold_id,
                        "ticket_id": tid,
                        "asset_id": asset_id,
                        "phase": route_phase,
                        "gap_field": gap_field,
                        "tool": tool,
                    }
                    observed_non_under_events.append({
                        **event,
                        "rep": rep,
                        "seed": seed,
                        "same_language": same_language,
                        "ticket_language": ticket_language,
                        "asset_languages": sorted(asset_langs),
                    })
                    non_under_events_by_rep[rep] = (
                        non_under_events_by_rep.get(rep, 0) + 1)
                    per_ticket_rep_events[(rep, fold_id, tid)] += 1
                    if per_ticket_rep_events[(rep, fold_id, tid)] > max_per_ticket:
                        add_violation(
                            "per_ticket_non_under_budget_exceeded",
                            fold_id=fold_id, rep=rep, ticket_id=tid,
                            asset_id=asset_id,
                            observed=per_ticket_rep_events[(rep, fold_id, tid)],
                            limit=max_per_ticket)
                    add_violation(
                        "unexpected_non_under_event", fold_id=fold_id,
                        rep=rep, seed=seed, ticket_id=tid, asset_id=asset_id,
                        phase=route_phase, gap_field=gap_field, tool=tool,
                        same_language=same_language)

    for rep, count in sorted(non_under_events_by_rep.items()):
        if count > max_per_seed:
            add_violation(
                "per_seed_budget_exceeded", rep=rep, observed=count,
                limit=max_per_seed)
    total_non_under = sum(non_under_events_by_rep.values())
    if total_non_under > max_total:
        add_violation(
            "total_budget_exceeded", observed=total_non_under, limit=max_total)

    for key, label in (
        ("raw_retrieved_tickets", "raw_retrieved_tickets"),
        ("raw_retrieved_assets", "raw_retrieved_assets"),
        ("tickets_with_hint_retrieved", "tickets_with_hint_retrieved"),
        ("tickets_with_route_retrieved", "tickets_with_route_retrieved"),
        ("tickets_rendered", "tickets_rendered"),
        ("rendered_assets", "rendered_assets"),
        ("tickets_with_hint_rendered", "tickets_with_hint_rendered"),
        ("tickets_with_route_rendered", "tickets_with_route_rendered"),
        ("structural_mismatch_routes_retrieved", "structural_mismatch_routes_retrieved"),
        ("cross_language_retrieved", "cross_language_retrieved"),
    ):
        expected_value = int(preflight_summary.get(label) or 0)
        actual_value = int(reconstruction.get(key) or 0)
        if actual_value != expected_value:
            mismatch(
                "preflight_reconstruction_mismatch",
                metric=key, expected=expected_value, actual=actual_value)

    if ticket_rows_checked != EXPECTED_TICKETS * len(reps):
        add_violation(
            "ticket_rows_checked_mismatch",
            expected=EXPECTED_TICKETS * len(reps),
            actual=ticket_rows_checked)
    if int(preflight_summary.get("folds") or 0) != len(fold_manifest_paths):
        add_violation(
            "fold_count_mismatch", expected=preflight_summary.get("folds"),
            actual=len(fold_manifest_paths))

    preflight_reconstruction_ok = not reconstruction_examples
    if not preflight_reconstruction_ok:
        add_violation(
            "preflight_reconstruction_mismatch",
            details=reconstruction_examples)

    gates = {
        "empty_non_under_allowlist_frozen": (
            policy.get("allowlist_tuples") == []
            and policy_body.get("retrieval_mode") == RETRIEVAL_MODE
            and policy_body.get("route_policy") == "p0_guard_v1"
        ),
        "policy_and_preflight_valid": not any(
            item["kind"] in {
                "unexpected_policy_version",
                "non_empty_allowlist",
                "unexpected_retrieval_mode",
                "unexpected_route_policy",
                "preflight_non_under_not_zero",
                "preflight_envelope_event_count_mismatch",
                "preflight_fold_count_mismatch",
                "preflight_ticket_count_mismatch",
                "preflight_candidate_rows_mismatch",
            }
            for item in violations
        ),
        "all_folds_reps_present": not any(
            item["kind"] in {
                "missing_arm_rows",
                "ticket_set_mismatch",
                "ticket_rows_checked_mismatch",
                "fold_count_mismatch",
                "route_asset_not_in_frozen_candidates",
            }
            for item in violations
        ),
        "runtime_retrieved_matches_preflight": not retrieval_mismatches,
        "runtime_injected_matches_preflight": not injected_mismatches,
        "preflight_reconstruction_matches": preflight_reconstruction_ok,
        "non_under_route_events_zero": not observed_non_under_events,
        "non_under_event_budget_valid": not any(
            item["kind"] in {
                "per_ticket_non_under_budget_exceeded",
                "per_seed_budget_exceeded",
                "total_budget_exceeded",
            } for item in violations
        ),
        "cross_language_routes_zero": not cross_language_routes,
        "cross_language_retrieval_zero": not cross_language_retrievals,
        "structurally_mismatched_routes_not_executed": (
            not structural_mismatch_route_events),
        "usage_pre_resolution_routes_zero": not usage_pre_resolution_events,
        "at_most_one_route_event_per_ticket": not any(
            item["kind"] == "multiple_route_events_per_ticket"
            for item in violations),
        "non_under_outcomes_unchanged": (
            not new_resolutions and not correct_losses),
    }

    report = {
        "version": "w5-rsi-p0-non-under-audit-v3",
        "policy_version": policy.get("version"),
        "inputs": {
            "policy": {"path": str(policy_path), "sha256": sha256_file(policy_path)},
            "results_root": str(results_root),
            "folds_dir": str(folds_dir),
            "candidates_root": str(args.candidates_root),
            "labels": {"path": str(args.labels), "sha256": sha256_file(args.labels)},
            "preflight": {
                "path": str(preflight_path),
                "sha256": sha256_file(preflight_path),
            },
        },
        "summary": {
            "folds_checked": len(fold_manifest_paths),
            "reps": reps,
            "rows_checked": rows_checked,
            "ticket_rows_checked": ticket_rows_checked,
            "ticket_rows_missing": ticket_rows_missing,
            "observed_non_under_event_count": len(observed_non_under_events),
            "non_under_events_by_rep": {
                str(rep): count for rep, count in sorted(non_under_events_by_rep.items())
            },
            "non_under_events": observed_non_under_events,
            "non_under_outcomes_checked": non_under_outcomes_checked,
            "new_resolution_count": len(new_resolutions),
            "correct_loss_count": len(correct_losses),
            "new_resolutions": new_resolutions,
            "correct_losses": correct_losses,
            "cross_language_retrieval_count": len(cross_language_retrievals),
            "cross_language_route_count": len(cross_language_routes),
            "structural_mismatch_route_event_count": len(structural_mismatch_route_events),
            "usage_pre_resolution_event_count": len(usage_pre_resolution_events),
            "retrieval_mismatch_count": len(retrieval_mismatches),
            "injected_mismatch_count": len(injected_mismatches),
            "reconstruction": dict(reconstruction),
            "reconstruction_examples": reconstruction_examples,
            "violation_count": len(violations),
        },
        "gates": gates,
        "violations": violations,
        "passed_all_constraints": all(gates.values()),
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    if args.out_md:
        lines = [
            "# P0 v3 non-under runtime audit",
            "",
            f"> Version: **{report['version']}**",
            f"> Passed all constraints: **{report['passed_all_constraints']}**",
            f"> Observed non-under route events: {len(observed_non_under_events)} "
            f"(empty allowlist; every non-under event is a violation)",
            f"> Non-under new resolutions/correct losses: "
            f"{len(new_resolutions)}/{len(correct_losses)}",
            f"> Cross-language retrieval/routes: "
            f"{len(cross_language_retrievals)}/{len(cross_language_routes)}",
            f"> Runtime retrieval/injection mismatches: "
            f"{len(retrieval_mismatches)}/{len(injected_mismatches)}",
            "",
            "## Gates",
            "",
        ]
        for key, value in gates.items():
            lines.append(f"- `{key}`: **{value}**")
        lines.extend(["", "## Violations", ""])
        for item in violations:
            lines.append(
                f"- `{item['kind']}`: `{json.dumps(item, ensure_ascii=False)}`")
        if not violations:
            lines.append("- none")
        lines.append("")
        Path(args.out_md).write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({
        "out_json": str(out_json),
        "version": report["version"],
        "passed_all_constraints": report["passed_all_constraints"],
        "gates": gates,
        "violation_count": len(violations),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
