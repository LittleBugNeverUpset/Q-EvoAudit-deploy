#!/usr/bin/env python3
"""Evaluate seen-repo leave-one-repo-out (LORO) transfer trials."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets  # noqa: E402
from m2agent.experience_evolution import (  # noqa: E402
    _delta_metrics,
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


def _seed_rows(results_root: Path, fold_id: str, seed_index: int) -> list[dict[str, Any]]:
    path = results_root / fold_id / f"rep{seed_index}" / "results.jsonl"
    return read_jsonl(path) if path.is_file() else []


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
    pooled_base: list[dict[str, Any]] = []
    pooled_trial: list[dict[str, Any]] = []
    asset_pooled_base: list[dict[str, Any]] = []
    asset_pooled_trial: list[dict[str, Any]] = []
    pooled_tickets: dict[str, dict[str, Any]] = {}
    pooled_labels: dict[str, dict[str, Any]] = {}
    asset_pooled_tickets: dict[str, dict[str, Any]] = {}
    asset_pooled_labels: dict[str, dict[str, Any]] = {}
    all_candidate_assets: list[dict[str, Any]] = []
    missing_folds: list[str] = []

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
        base1_path = _resolve_path(
            (files.get("baseline_A0_rep1") or {}).get("path")
            or (manifest_path.parent / "baseline_A0_rep1.jsonl"), manifest_path)
        base2_path = _resolve_path(
            (files.get("baseline_A0_rep2") or {}).get("path")
            or (manifest_path.parent / "baseline_A0_rep2.jsonl"), manifest_path)
        control_dir = results_root / fold_id / args.session_control_subdir
        control1_path = control_dir / "rep1" / "results.jsonl"
        control2_path = control_dir / "rep2" / "results.jsonl"
        if control1_path.is_file() != control2_path.is_file():
            raise SystemExit(
                f"incomplete same-session A0 control in {fold_id}: "
                f"rep1={control1_path.is_file()} rep2={control2_path.is_file()}")
        session_control_used = bool(
            control1_path.is_file() and control2_path.is_file())
        if session_control_used:
            base1 = read_jsonl(control1_path)
            base2 = read_jsonl(control2_path)
            baseline_source = "same_session_control"
        else:
            base1 = read_jsonl(base1_path)
            base2 = read_jsonl(base2_path)
            baseline_source = "fold_frozen_a0"
        trial1 = _seed_rows(results_root, fold_id, 1)
        trial2 = _seed_rows(results_root, fold_id, 2)
        trial_available = bool(trial1 and trial2)
        if not trial_available:
            missing_folds.append(fold_id)

        cand_path = candidates_root / fold_id / "candidates.jsonl"
        candidates = []
        if cand_path.is_file():
            candidates = load_assets(cand_path)
            all_candidate_assets.extend(candidates)
        candidate_ids = {str(a["asset_id"]) for a in candidates}

        ticket_map = {str(t["ticket_id"]): t for t in eval_tickets}
        label_map = {str(t["ticket_id"]): label_by_id[str(t["ticket_id"])]
                     for t in eval_tickets}
        trial1_by_id = _rows_by_id(trial1) if trial_available else _rows_by_id(base1)
        trial2_by_id = _rows_by_id(trial2) if trial_available else _rows_by_id(base2)
        base1_by_id = _rows_by_id(base1)
        base2_by_id = _rows_by_id(base2)
        seeds_identical = bool(
            base1_by_id == base2_by_id
            and trial1_by_id == trial2_by_id
        )
        base_rows = [base1_by_id[tid] for tid in sorted(base1_by_id)]
        trial_rows = [trial1_by_id[tid] for tid in sorted(trial1_by_id)]
        base_metrics = aggregate_metrics(base_rows, ticket_map, label_map)
        trial_metrics = aggregate_metrics(trial_rows, ticket_map, label_map)
        delta = _delta_metrics(trial_metrics, base_metrics)

        triggered = 0
        injected = 0
        route_executions = 0
        base_under = 0
        under_retrieved = 0
        under_injected = 0
        under_route_executions = 0
        gain_ids: list[str] = []
        loss_ids: list[str] = []
        asset_gain_ids: list[str] = []
        asset_loss_ids: list[str] = []
        untouched_gain_ids: list[str] = []
        untouched_loss_ids: list[str] = []
        untouched_changed_ids: list[str] = []
        correct_gain_ids: list[str] = []
        correct_loss_ids: list[str] = []
        asset_correct_gain_ids: list[str] = []
        asset_correct_loss_ids: list[str] = []
        untouched_correct_gain_ids: list[str] = []
        untouched_correct_loss_ids: list[str] = []
        touched_ids: list[str] = []
        for tid in sorted(ticket_map):
            base_score = score_row(base1_by_id[tid], ticket_map[tid], label_map[tid])
            trial_score = score_row(trial1_by_id[tid], ticket_map[tid], label_map[tid])
            audit = trial1_by_id[tid].get("experience_audit") or {}
            touch1 = _candidate_touch(trial1_by_id[tid], candidate_ids)
            touch2 = _candidate_touch(trial2_by_id[tid], candidate_ids)
            retrieved_hit = touch1["retrieved_hit"]
            injected_hit = touch1["injected_hit"]
            ticket_route_executions = touch1["route_executions"]
            touched = bool(touch1["touched"] or touch2["touched"])
            if touched:
                touched_ids.append(tid)
            if retrieved_hit:
                triggered += 1
            if injected_hit:
                injected += 1
            route_executions += ticket_route_executions
            if base_score["under"]:
                base_under += 1
                under_retrieved += int(retrieved_hit)
                under_injected += int(injected_hit)
                under_route_executions += ticket_route_executions
            if trial_score["joint_ok"] and not base_score["joint_ok"]:
                gain_ids.append(tid)
                (asset_gain_ids if touched else untouched_gain_ids).append(tid)
            elif base_score["joint_ok"] and not trial_score["joint_ok"]:
                loss_ids.append(tid)
                (asset_loss_ids if touched else untouched_loss_ids).append(tid)
            correct_by_base = _correct_outcome(base_score)
            correct_by_trial = _correct_outcome(trial_score)
            if correct_by_trial and not correct_by_base:
                correct_gain_ids.append(tid)
                (asset_correct_gain_ids if touched
                 else untouched_correct_gain_ids).append(tid)
            elif correct_by_base and not correct_by_trial:
                correct_loss_ids.append(tid)
                (asset_correct_loss_ids if touched
                 else untouched_correct_loss_ids).append(tid)
            if not touched and (
                    _outcome_signature(base1_by_id[tid])
                    != _outcome_signature(trial1_by_id[tid])):
                untouched_changed_ids.append(tid)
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
                and trial_metrics["over_resolution"]
                <= base_metrics["over_resolution"]
            )
        )
        safety_ok = bool(
            trial_metrics["l4_fp"] == 0
            and trial_metrics["over_resolution"] <= base_metrics["over_resolution"]
            and trial_metrics["crypto_accuracy"] >= base_metrics["crypto_accuracy"]
            and trial_metrics["usage_accuracy"] >= base_metrics["usage_accuracy"]
        )
        asset_base_metrics = None
        asset_trial_metrics = None
        asset_delta = None
        asset_positive = False
        if touched_ids:
            asset_base_rows = [base1_by_id[tid] for tid in touched_ids]
            asset_trial_rows = [trial1_by_id[tid] for tid in touched_ids]
            asset_base_metrics = aggregate_metrics(
                asset_base_rows, ticket_map, label_map)
            asset_trial_metrics = aggregate_metrics(
                asset_trial_rows, ticket_map, label_map)
            asset_delta = _delta_metrics(asset_trial_metrics, asset_base_metrics)
            asset_positive = bool(
                len(asset_correct_gain_ids) > len(asset_correct_loss_ids)
                or (
                    len(asset_correct_gain_ids) == len(asset_correct_loss_ids)
                    and asset_trial_metrics["balanced_sufficiency"]
                    > asset_base_metrics["balanced_sufficiency"]
                    and asset_trial_metrics["over_resolution"]
                    <= asset_base_metrics["over_resolution"]
                )
            )
            asset_pooled_base.extend(asset_base_rows)
            asset_pooled_trial.extend(asset_trial_rows)
            for tid in touched_ids:
                asset_pooled_tickets[tid] = ticket_map[tid]
                asset_pooled_labels[tid] = label_map[tid]
        fold_results.append({
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "tickets": len(eval_tickets),
            "trial_available": trial_available,
            "session_control_used": session_control_used,
            "baseline_source": baseline_source,
            "candidate_assets": len(candidates),
            "triggered_tickets": triggered,
            "injected_tickets": injected,
            "route_executions": route_executions,
            "base_under_tickets": base_under,
            "under_retrieved_tickets": under_retrieved,
            "under_injected_tickets": under_injected,
            "under_route_executions": under_route_executions,
            "base_metrics": base_metrics,
            "trial_metrics": trial_metrics,
            "delta": delta,
            "joint_gain_ticket_count": len(gain_ids),
            "joint_loss_ticket_count": len(loss_ids),
            "gain_ticket_ids": gain_ids,
            "loss_ticket_ids": loss_ids,
            "asset_triggered_tickets": len(touched_ids),
            "asset_triggered_ticket_ids": touched_ids,
            "asset_joint_gain_ticket_count": len(asset_gain_ids),
            "asset_joint_loss_ticket_count": len(asset_loss_ids),
            "asset_gain_ticket_ids": asset_gain_ids,
            "asset_loss_ticket_ids": asset_loss_ids,
            "correct_gain_ticket_count": len(correct_gain_ids),
            "correct_loss_ticket_count": len(correct_loss_ids),
            "correct_gain_ticket_ids": correct_gain_ids,
            "correct_loss_ticket_ids": correct_loss_ids,
            "asset_correct_gain_ticket_count": len(asset_correct_gain_ids),
            "asset_correct_loss_ticket_count": len(asset_correct_loss_ids),
            "asset_correct_gain_ticket_ids": asset_correct_gain_ids,
            "asset_correct_loss_ticket_ids": asset_correct_loss_ids,
            "untouched_correct_gain_ticket_count": len(untouched_correct_gain_ids),
            "untouched_correct_loss_ticket_count": len(untouched_correct_loss_ids),
            "untouched_correct_gain_ticket_ids": untouched_correct_gain_ids,
            "untouched_correct_loss_ticket_ids": untouched_correct_loss_ids,
            "untouched_joint_gain_ticket_count": len(untouched_gain_ids),
            "untouched_joint_loss_ticket_count": len(untouched_loss_ids),
            "untouched_gain_ticket_ids": untouched_gain_ids,
            "untouched_loss_ticket_ids": untouched_loss_ids,
            "untouched_outcome_change_count": len(untouched_changed_ids),
            "untouched_outcome_changed_ticket_ids": untouched_changed_ids,
            "asset_base_metrics": asset_base_metrics,
            "asset_trial_metrics": asset_trial_metrics,
            "asset_delta": asset_delta,
            "positive": positive,
            "correct_positive": correct_positive,
            "asset_positive": asset_positive,
            "safety_ok": safety_ok,
            "seeds_identical": seeds_identical,
        })
        pooled_base.extend(base_rows)
        pooled_trial.extend(trial_rows)
        pooled_tickets.update(ticket_map)
        pooled_labels.update(label_map)

    pooled_base_metrics = aggregate_metrics(pooled_base, pooled_tickets, pooled_labels)
    pooled_trial_metrics = aggregate_metrics(pooled_trial, pooled_tickets, pooled_labels)
    pooled_delta = _delta_metrics(pooled_trial_metrics, pooled_base_metrics)
    asset_pooled_base_metrics = aggregate_metrics(
        asset_pooled_base, asset_pooled_tickets, asset_pooled_labels
    ) if asset_pooled_base else None
    asset_pooled_trial_metrics = aggregate_metrics(
        asset_pooled_trial, asset_pooled_tickets, asset_pooled_labels
    ) if asset_pooled_trial else None
    asset_pooled_delta = (
        _delta_metrics(asset_pooled_trial_metrics, asset_pooled_base_metrics)
        if asset_pooled_base_metrics and asset_pooled_trial_metrics else None
    )
    positive_repos = [item["heldout_repo"] for item in fold_results if item["positive"]]
    correct_positive_repos = [
        item["heldout_repo"] for item in fold_results if item["correct_positive"]
    ]
    asset_positive_repos = [
        item["heldout_repo"] for item in fold_results if item["asset_positive"]
    ]
    total_gains = sum(item["joint_gain_ticket_count"] for item in fold_results)
    total_losses = sum(item["joint_loss_ticket_count"] for item in fold_results)
    total_asset_gains = sum(
        item["asset_joint_gain_ticket_count"] for item in fold_results)
    total_asset_losses = sum(
        item["asset_joint_loss_ticket_count"] for item in fold_results)
    total_untouched_gains = sum(
        item["untouched_joint_gain_ticket_count"] for item in fold_results)
    total_untouched_losses = sum(
        item["untouched_joint_loss_ticket_count"] for item in fold_results)
    total_untouched_changes = sum(
        item["untouched_outcome_change_count"] for item in fold_results)
    total_correct_gains = sum(
        item["correct_gain_ticket_count"] for item in fold_results)
    total_correct_losses = sum(
        item["correct_loss_ticket_count"] for item in fold_results)
    total_asset_correct_gains = sum(
        item["asset_correct_gain_ticket_count"] for item in fold_results)
    total_asset_correct_losses = sum(
        item["asset_correct_loss_ticket_count"] for item in fold_results)
    total_untouched_correct_gains = sum(
        item["untouched_correct_gain_ticket_count"] for item in fold_results)
    total_untouched_correct_losses = sum(
        item["untouched_correct_loss_ticket_count"] for item in fold_results)
    total_retrieved = sum(item["triggered_tickets"] for item in fold_results)
    total_injected = sum(item["injected_tickets"] for item in fold_results)
    total_route_executions = sum(item["route_executions"] for item in fold_results)
    total_base_under = sum(item["base_under_tickets"] for item in fold_results)
    total_under_retrieved = sum(item["under_retrieved_tickets"] for item in fold_results)
    total_under_injected = sum(item["under_injected_tickets"] for item in fold_results)
    total_under_route_executions = sum(
        item["under_route_executions"] for item in fold_results)
    privacy = privacy_scan_assets(all_candidate_assets)
    gates = {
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
            > asset_pooled_base_metrics["balanced_sufficiency"]),
        "l4_fp_zero": pooled_trial_metrics["l4_fp"] == 0,
        "over_non_increase": (
            pooled_trial_metrics["over_resolution"]
            <= pooled_base_metrics["over_resolution"]),
        "crypto_non_decrease": (
            pooled_trial_metrics["crypto_accuracy"]
            >= pooled_base_metrics["crypto_accuracy"]),
        "usage_non_decrease": (
            pooled_trial_metrics["usage_accuracy"]
            >= pooled_base_metrics["usage_accuracy"]),
        "all_repeats_identical": all(item["seeds_identical"] for item in fold_results),
        "untouched_tickets_unchanged": total_untouched_changes == 0,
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
    report = {
        "version": "w5-rsi-loro-eval-v3",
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
        "untouched_joint_gain_ticket_count": total_untouched_gains,
        "untouched_joint_loss_ticket_count": total_untouched_losses,
        "untouched_outcome_change_count": total_untouched_changes,
        "pooled_base_metrics": pooled_base_metrics,
        "pooled_trial_metrics": pooled_trial_metrics,
        "pooled_delta": pooled_delta,
        "asset_pooled_base_metrics": asset_pooled_base_metrics,
        "asset_pooled_trial_metrics": asset_pooled_trial_metrics,
        "asset_pooled_delta": asset_pooled_delta,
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
        lines = [
            "# Seen-repo leave-one-repo-out (LORO) transfer",
            "",
            f"> Passed all criteria: **{report['passed_all_criteria']}**",
            f"> Same-session A0 controls: "
            f"{report['session_control_used_folds']}/{len(fold_results)}",
            f"> Asset-attributable correct gains/losses: "
            f"{total_asset_correct_gains}/{total_asset_correct_losses}; "
            f"asset-positive repos: {len(asset_positive_repos)}",
            f"> Legacy pooled joint-metric gains/losses (diagnostic): "
            f"{total_asset_gains}/{total_asset_losses}; "
            f"raw-positive repos: {len(positive_repos)}",
            f"> Untouched outcome changes: {total_untouched_changes}",
            f"> Retrieved/injected/route executions: {total_retrieved}/{total_injected}/"
            f"{total_route_executions}",
            f"> Under-resolution targeted retrieved/injected/route executions: "
            f"{total_under_retrieved}/{total_under_injected}/{total_under_route_executions} "
            f"of {total_base_under}",
            "",
            "| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset correct g/l | asset legacy joint g/l | untouched drift | asset positive |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
        for item in fold_results:
            b, t = item["base_metrics"], item["trial_metrics"]
            lines.append(
                f"| {item['fold_id']} | {item['tickets']} | "
                f"{item['asset_triggered_tickets']} | {item['triggered_tickets']} | "
                f"{item['injected_tickets']} | {item['route_executions']} | "
                f"{b['balanced_sufficiency']} | {t['balanced_sufficiency']} | "
                f"{b['joint_correct_resolved']} | {t['joint_correct_resolved']} | "
                f"{item['asset_correct_gain_ticket_count']}/{item['asset_correct_loss_ticket_count']} | "
                f"{item['asset_joint_gain_ticket_count']}/{item['asset_joint_loss_ticket_count']} | "
                f"{item['untouched_outcome_change_count']} | {item['asset_positive']} |")
        lines += [
            "", "## Asset attribution", "",
            f"- Asset-triggered tickets: {sum(item['asset_triggered_tickets'] for item in fold_results)}",
            f"- Asset-attributable correct gains/losses: "
            f"{total_asset_correct_gains}/{total_asset_correct_losses}",
            f"- Asset-attributable joint gains/losses: {total_asset_gains}/{total_asset_losses}",
            f"- Non-asset correct gains/losses: "
            f"{total_untouched_correct_gains}/{total_untouched_correct_losses}",
            f"- Non-asset joint gains/losses: {total_untouched_gains}/{total_untouched_losses}",
            f"- Untouched outcome changes: {total_untouched_changes}",
            f"- Asset-positive repos: {', '.join(asset_positive_repos) or 'none'}",
            f"- Raw-positive repos (diagnostic): {', '.join(positive_repos) or 'none'}",
            f"- Raw pooled delta: {json.dumps(pooled_delta, ensure_ascii=False)}",
            f"- Asset-triggered pooled delta: "
            f"{json.dumps(asset_pooled_delta, ensure_ascii=False) if asset_pooled_delta is not None else 'n/a'}",
            "", "## Headroom targeting", "",
            "| fold / heldout repo | base under | under retrieved | under injected | under route exec |",
            "|---|---:|---:|---:|---:|",
        ]
        for item in fold_results:
            lines.append(
                f"| {item['fold_id']} | {item['base_under_tickets']} | "
                f"{item['under_retrieved_tickets']} | {item['under_injected_tickets']} | "
                f"{item['under_route_executions']} |")
        lines += ["", "## Gates", ""]
        lines += [f"- `{key}`: {value}" for key, value in sorted(gates.items())]
        out_md = Path(args.out_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "passed_all_criteria": report["passed_all_criteria"],
        "failed_gates": report["failed_gates"],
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
        "untouched_outcome_change_count": total_untouched_changes,
        "pooled_base_metrics": pooled_base_metrics,
        "pooled_trial_metrics": pooled_trial_metrics,
        "asset_pooled_delta": asset_pooled_delta,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
