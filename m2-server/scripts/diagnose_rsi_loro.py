#!/usr/bin/env python3
"""Per-fold diagnostics for paired LORO experiments.

This is a local, post-run analysis tool. It checks same-session A0 controls,
separates asset-triggered effects from untouched drift, measures target-family
recall, and reports route execution rates. It never calls a model or reads
unseen/heldout inputs.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import condition_matches, load_assets  # noqa: E402
from m2agent.experience_evolution import (  # noqa: E402
    _delta_metrics,
    aggregate_metrics,
    read_jsonl,
    score_row,
    sha256_file,
)


def _rows_by_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(row["ticket_id"]): row for row in rows}


def _outcome_signature(row: dict[str, Any]) -> tuple[Any, ...]:
    fact = row.get("fact") or {}
    return (
        row.get("resolution_status"),
        fact.get("primitive"), fact.get("mode"), fact.get("curve"),
        fact.get("key_size"), fact.get("usage"),
    )


def _correct_outcome(score: dict[str, Any]) -> bool:
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def _target_family(label: dict[str, Any]) -> tuple[str, str] | None:
    primitive = str(label.get("primitive") or "").strip()
    usage = str(label.get("usage_context") or "").strip()
    if not primitive or not usage or primitive.upper() == "UNKNOWN" or usage.lower() == "unknown":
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
        matched = [cards_by_id[str(card_id)] for card_id in source_ids
                   if str(card_id) in cards_by_id]
        if not matched:
            when = asset.get("when") or {}
            matched = [card for card in cards
                       if condition_matches(when, card.get("structural") or {})]
        families: set[tuple[str, str]] = set()
        for card in matched:
            target = card.get("target") or {}
            family = _target_family(target)
            if family is not None:
                families.add(family)
        out[asset_id] = families
    return out


def _candidate_touch(
    row: dict[str, Any],
    candidate_ids: set[str],
) -> dict[str, Any]:
    audit = row.get("experience_audit") or {}
    retrieved = {str(item) for item in (audit.get("retrieved_asset_ids") or [])}
    injected = {str(item) for item in (audit.get("injected_asset_ids") or [])}
    routes = [route for route in (audit.get("routes_applied") or [])
              if str(route.get("asset_id") or "") in candidate_ids]
    retrieved_hit = retrieved & candidate_ids
    injected_hit = injected & candidate_ids
    return {
        "retrieved": retrieved_hit,
        "injected": injected_hit,
        "route_executions": len(routes),
        "touched": bool(retrieved_hit or injected_hit or routes),
    }


def _load_seed_rows(results_root: Path, fold_id: str, subdir: str | None = None) -> tuple[list[dict[str, Any]], bool]:
    base = results_root / fold_id
    if subdir:
        base = base / subdir
    rep_dirs = sorted(
        item.name for item in base.glob("rep*")
        if item.is_dir() and item.name[3:].isdigit()) if base.is_dir() else []
    if len(rep_dirs) > 2:
        raise SystemExit(
            f"{base} has {len(rep_dirs)} repeats; this deterministic 2-repeat "
            "diagnostic cannot summarize a stochastic protocol run. Use "
            "evaluate_rsi_loro.py v4 for stochastic paired statistics.")
    paths = [base / "rep1" / "results.jsonl", base / "rep2" / "results.jsonl"]
    if not paths[0].is_file() or not paths[1].is_file():
        return [], False
    return read_jsonl(paths[0]), read_jsonl(paths[1])


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--folds-dir", required=True)
    ap.add_argument("--candidates-root", required=True)
    ap.add_argument("--results-root", required=True)
    ap.add_argument("--tickets", required=True)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--session-control-subdir", default="a0_control")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", required=True)
    args = ap.parse_args(argv)

    folds_dir = Path(args.folds_dir)
    candidates_root = Path(args.candidates_root)
    results_root = Path(args.results_root)
    tickets = {str(t["ticket_id"]): t for t in read_jsonl(args.tickets)}
    labels = {str(l["ticket_id"]): l for l in read_jsonl(args.labels)}
    fold_manifests = sorted(folds_dir.glob("fold_*/fold_manifest.json"))
    if not fold_manifests:
        raise SystemExit(f"no fold manifests under {folds_dir}")

    fold_results: list[dict[str, Any]] = []
    missing: list[str] = []
    family_rows: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pooled_metrics_base: list[dict[str, Any]] = []
    pooled_metrics_trial: list[dict[str, Any]] = []
    pooled_ticket_map: dict[str, dict[str, Any]] = {}
    pooled_label_map: dict[str, dict[str, Any]] = {}

    for manifest_path in fold_manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        fold_id = str(manifest["fold_id"])
        heldout_repo = str(manifest.get("heldout_repo") or "")
        fold_dir = manifest_path.parent
        eval_tickets = read_jsonl(fold_dir / "eval_repo.jsonl")
        ticket_map = {str(t["ticket_id"]): t for t in eval_tickets}
        label_map = {str(t["ticket_id"]): labels[str(t["ticket_id"])] for t in eval_tickets}
        trial1, trial2 = _load_seed_rows(results_root, fold_id)
        control1, control2 = _load_seed_rows(
            results_root, fold_id, args.session_control_subdir)
        control_complete = bool(control1 and control2)
        trial_complete = bool(trial1 and trial2)
        if not trial_complete:
            missing.append(fold_id)
            if not args.allow_partial:
                raise SystemExit(f"missing trial results for {fold_id}")
            continue

        frozen_base1 = read_jsonl(fold_dir / "baseline_A0_rep1.jsonl")
        frozen_base2 = read_jsonl(fold_dir / "baseline_A0_rep2.jsonl")
        base1_rows = control1 if control_complete else frozen_base1
        base2_rows = control2 if control_complete else frozen_base2
        baseline_source = "same_session_control" if control_complete else "fold_frozen_a0"
        base1 = _rows_by_id(base1_rows)
        base2 = _rows_by_id(base2_rows)
        t1 = _rows_by_id(trial1)
        t2 = _rows_by_id(trial2)
        if set(base1) != set(ticket_map) or set(t1) != set(ticket_map):
            raise SystemExit(f"ticket mismatch in {fold_id}")

        train_cards = read_jsonl(fold_dir / "train_failure_cards.jsonl")
        cand_path = candidates_root / fold_id / "candidates.jsonl"
        candidates = load_assets(cand_path) if cand_path.is_file() else []
        candidate_ids = {str(asset.get("asset_id") or "") for asset in candidates}
        asset_families = _asset_target_families(candidates, train_cards)

        touched_ids: list[str] = []
        route_executions = 0
        route_tickets = 0
        under_total = 0
        under_any_retrieved = 0
        under_any_injected = 0
        under_family_available = 0
        under_family_retrieved = 0
        under_family_injected = 0
        under_route_tickets = 0
        asset_gain = asset_loss = 0
        asset_correct_gain = asset_correct_loss = 0
        untouched_gain = untouched_loss = 0
        untouched_correct_gain = untouched_correct_loss = 0
        untouched_changes = 0
        per_ticket_rows: list[dict[str, Any]] = []

        for tid in sorted(ticket_map):
            ticket = ticket_map[tid]
            label = label_map[tid]
            touch1 = _candidate_touch(t1[tid], candidate_ids)
            touch2 = _candidate_touch(t2[tid], candidate_ids)
            touched = bool(touch1["touched"] or touch2["touched"])
            if touched:
                touched_ids.append(tid)
            route_executions += touch1["route_executions"]
            if touch1["route_executions"]:
                route_tickets += 1
            base_score = score_row(base1[tid], ticket, label)
            trial_score = score_row(t1[tid], ticket, label)
            raw_gain = trial_score["joint_ok"] and not base_score["joint_ok"]
            raw_loss = base_score["joint_ok"] and not trial_score["joint_ok"]
            correct_base = _correct_outcome(base_score)
            correct_trial = _correct_outcome(trial_score)
            if raw_gain:
                if touched:
                    asset_gain += 1
                else:
                    untouched_gain += 1
            elif raw_loss:
                if touched:
                    asset_loss += 1
                else:
                    untouched_loss += 1
            if correct_trial and not correct_base:
                if touched:
                    asset_correct_gain += 1
                else:
                    untouched_correct_gain += 1
            elif correct_base and not correct_trial:
                if touched:
                    asset_correct_loss += 1
                else:
                    untouched_correct_loss += 1
            if not touched and _outcome_signature(base1[tid]) != _outcome_signature(t1[tid]):
                untouched_changes += 1

            family = _target_family(label)
            if family is not None:
                available = any(family in asset_families.get(asset_id, set())
                                for asset_id in candidate_ids)
                retrieved_family = any(family in asset_families.get(asset_id, set())
                                       for asset_id in touch1["retrieved"])
                injected_family = any(family in asset_families.get(asset_id, set())
                                      for asset_id in touch1["injected"])
                if base_score["under"]:
                    under_total += 1
                    under_any_retrieved += int(bool(touch1["retrieved"]))
                    under_any_injected += int(bool(touch1["injected"]))
                    under_family_available += int(available)
                    under_family_retrieved += int(retrieved_family)
                    under_family_injected += int(injected_family)
                    under_route_tickets += int(bool(touch1["route_executions"]))
                family_rows[family].append({
                    "fold_id": fold_id,
                    "repo_id": heldout_repo,
                    "ticket_id": tid,
                    "base_under": int(base_score["under"]),
                    "available": available,
                    "retrieved": retrieved_family,
                    "injected": injected_family,
                    "route": int(bool(touch1["route_executions"])),
                    "asset_gain": int(raw_gain and touched),
                    "asset_loss": int(raw_loss and touched),
                    "asset_correct_gain": int(correct_trial and not correct_base and touched),
                    "asset_correct_loss": int(correct_base and not correct_trial and touched),
                })
            per_ticket_rows.append({
                "ticket_id": tid,
                "target_family": list(family) if family else None,
                "base_under": int(base_score["under"]),
                "touched": touched,
                "retrieved": bool(touch1["retrieved"]),
                "injected": bool(touch1["injected"]),
                "route_executions": touch1["route_executions"],
                "asset_gain": int(raw_gain and touched),
                "asset_loss": int(raw_loss and touched),
                "asset_correct_gain": int(correct_trial and not correct_base and touched),
                "asset_correct_loss": int(correct_base and not correct_trial and touched),
            })

        base_metrics = aggregate_metrics(
            [base1[tid] for tid in sorted(ticket_map)], ticket_map, label_map)
        trial_metrics = aggregate_metrics(
            [t1[tid] for tid in sorted(ticket_map)], ticket_map, label_map)
        control_same = base1 == base2
        trial_same = t1 == t2
        fold_results.append({
            "fold_id": fold_id,
            "heldout_repo": heldout_repo,
            "tickets": len(eval_tickets),
            "session_control_complete": control_complete,
            "baseline_source": baseline_source,
            "control_repeats_identical": control_same,
            "trial_repeats_identical": trial_same,
            "asset_triggered_tickets": len(touched_ids),
            "route_executions": route_executions,
            "route_execution_tickets": route_tickets,
            "base_under_tickets": under_total,
            "under_any_retrieved": under_any_retrieved,
            "under_any_injected": under_any_injected,
            "under_family_available": under_family_available,
            "under_family_retrieved": under_family_retrieved,
            "under_family_injected": under_family_injected,
            "under_route_execution_tickets": under_route_tickets,
            "asset_joint_gain_tickets": asset_gain,
            "asset_joint_loss_tickets": asset_loss,
            "asset_correct_gain_tickets": asset_correct_gain,
            "asset_correct_loss_tickets": asset_correct_loss,
            "untouched_joint_gain_tickets": untouched_gain,
            "untouched_joint_loss_tickets": untouched_loss,
            "untouched_correct_gain_tickets": untouched_correct_gain,
            "untouched_correct_loss_tickets": untouched_correct_loss,
            "untouched_outcome_changes": untouched_changes,
            "base_metrics": base_metrics,
            "trial_metrics": trial_metrics,
            "delta": _delta_metrics(trial_metrics, base_metrics),
            "tickets_detail": per_ticket_rows,
        })
        pooled_metrics_base.extend([base1[tid] for tid in sorted(ticket_map)])
        pooled_metrics_trial.extend([t1[tid] for tid in sorted(ticket_map)])
        pooled_ticket_map.update(ticket_map)
        pooled_label_map.update(label_map)

    totals = {
        "folds": len(fold_results),
        "session_control_complete_folds": sum(
            1 for item in fold_results if item["session_control_complete"]),
        "asset_triggered_tickets": sum(item["asset_triggered_tickets"] for item in fold_results),
        "route_executions": sum(item["route_executions"] for item in fold_results),
        "route_execution_tickets": sum(item["route_execution_tickets"] for item in fold_results),
        "base_under_tickets": sum(item["base_under_tickets"] for item in fold_results),
        "under_any_retrieved": sum(item["under_any_retrieved"] for item in fold_results),
        "under_any_injected": sum(item["under_any_injected"] for item in fold_results),
        "under_family_available": sum(item["under_family_available"] for item in fold_results),
        "under_family_retrieved": sum(item["under_family_retrieved"] for item in fold_results),
        "under_family_injected": sum(item["under_family_injected"] for item in fold_results),
        "under_route_execution_tickets": sum(
            item["under_route_execution_tickets"] for item in fold_results),
        "asset_joint_gain_tickets": sum(item["asset_joint_gain_tickets"] for item in fold_results),
        "asset_joint_loss_tickets": sum(item["asset_joint_loss_tickets"] for item in fold_results),
        "asset_correct_gain_tickets": sum(item["asset_correct_gain_tickets"] for item in fold_results),
        "asset_correct_loss_tickets": sum(item["asset_correct_loss_tickets"] for item in fold_results),
        "untouched_joint_gain_tickets": sum(item["untouched_joint_gain_tickets"] for item in fold_results),
        "untouched_joint_loss_tickets": sum(item["untouched_joint_loss_tickets"] for item in fold_results),
        "untouched_correct_gain_tickets": sum(item["untouched_correct_gain_tickets"] for item in fold_results),
        "untouched_correct_loss_tickets": sum(item["untouched_correct_loss_tickets"] for item in fold_results),
        "untouched_outcome_changes": sum(item["untouched_outcome_changes"] for item in fold_results),
    }
    totals.update({
        "under_retrieval_rate": _rate(totals["under_any_retrieved"], totals["base_under_tickets"]),
        "target_family_recall_rate": _rate(totals["under_family_retrieved"], totals["base_under_tickets"]),
        "target_family_availability_rate": _rate(totals["under_family_available"], totals["base_under_tickets"]),
        "under_route_execution_rate": _rate(totals["under_route_execution_tickets"], totals["base_under_tickets"]),
        "route_execution_ticket_rate": _rate(totals["route_execution_tickets"], totals["asset_triggered_tickets"]),
    })

    family_summary = []
    for family, rows in sorted(family_rows.items()):
        under_rows = [row for row in rows if row["base_under"]]
        family_summary.append({
            "primitive": family[0],
            "usage_context": family[1],
            "tickets": len(rows),
            "under_tickets": len(under_rows),
            "repos": sorted({row["repo_id"] for row in rows}),
            "available": sum(1 for row in under_rows if row["available"]),
            "retrieved": sum(1 for row in under_rows if row["retrieved"]),
            "injected": sum(1 for row in under_rows if row["injected"]),
            "route_tickets": sum(1 for row in under_rows if row["route"]),
            "asset_gain_tickets": sum(row["asset_gain"] for row in rows),
            "asset_loss_tickets": sum(row["asset_loss"] for row in rows),
            "asset_correct_gain_tickets": sum(row["asset_correct_gain"] for row in rows),
            "asset_correct_loss_tickets": sum(row["asset_correct_loss"] for row in rows),
        })
    family_summary.sort(key=lambda row: (-row["under_tickets"], row["primitive"], row["usage_context"]))

    base_metrics = aggregate_metrics(pooled_metrics_base, pooled_ticket_map, pooled_label_map) if pooled_metrics_base else {}
    trial_metrics = aggregate_metrics(pooled_metrics_trial, pooled_ticket_map, pooled_label_map) if pooled_metrics_trial else {}
    report = {
        "version": "w5-rsi-loro-diagnostics-v1",
        "inputs": {
            "folds_dir": str(folds_dir),
            "candidates_root": str(candidates_root),
            "results_root": str(results_root),
            "tickets": {"path": str(args.tickets), "sha256": sha256_file(args.tickets)},
            "labels": {"path": str(args.labels), "sha256": sha256_file(args.labels)},
        },
        "summary": totals,
        "missing_folds": missing,
        "base_metrics": base_metrics,
        "trial_metrics": trial_metrics,
        "folds": fold_results,
        "target_families": family_summary,
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# LORO paired diagnostics",
        "",
        f"> Folds: {totals['folds']}; same-session controls complete: "
        f"{totals['session_control_complete_folds']}/{totals['folds']}",
        f"> Asset-triggered tickets: {totals['asset_triggered_tickets']}; route execution tickets: "
        f"{totals['route_execution_tickets']} ({totals['route_execution_ticket_rate']:.2%})",
        f"> Under-resolution: {totals['base_under_tickets']}; family available/retrieved/injected: "
        f"{totals['under_family_available']}/{totals['under_family_retrieved']}/{totals['under_family_injected']} "
        f"(recall {totals['target_family_recall_rate']:.2%}); under route tickets: "
        f"{totals['under_route_execution_tickets']}",
        f"> Asset-attributable joint gain/loss: {totals['asset_joint_gain_tickets']}/"
        f"{totals['asset_joint_loss_tickets']}; untouched outcome drift: "
        f"{totals['untouched_outcome_changes']}",
        f"> Asset-attributable correct gain/loss: {totals['asset_correct_gain_tickets']}/"
        f"{totals['asset_correct_loss_tickets']}",
        "",
        "| fold | control | triggered | route tickets | under | family avail/retr/inj | under route | correct g/l | joint g/l | untouched drift | repeats |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for item in fold_results:
        lines.append(
            f"| {item['fold_id']} | {item['session_control_complete']} | "
            f"{item['asset_triggered_tickets']} | {item['route_execution_tickets']} | "
            f"{item['base_under_tickets']} | {item['under_family_available']}/"
            f"{item['under_family_retrieved']}/{item['under_family_injected']} | "
            f"{item['under_route_execution_tickets']} | "
            f"{item['asset_correct_gain_tickets']}/{item['asset_correct_loss_tickets']} | "
            f"{item['asset_joint_gain_tickets']}/{item['asset_joint_loss_tickets']} | "
            f"{item['untouched_outcome_changes']} | "
            f"{item['control_repeats_identical']}/{item['trial_repeats_identical']} |"
        )
    lines += ["", "## Target families", "",
              "| family | under tickets | repos | available | retrieved | injected | route | correct g/l | joint g/l |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for item in family_summary:
        lines.append(
            f"| {item['primitive']}|{item['usage_context']} | {item['under_tickets']} | "
            f"{len(item['repos'])} | {item['available']} | {item['retrieved']} | "
            f"{item['injected']} | {item['route_tickets']} | "
            f"{item['asset_correct_gain_tickets']}/{item['asset_correct_loss_tickets']} | "
            f"{item['asset_gain_tickets']}/{item['asset_loss_tickets']} |"
        )
    if missing:
        lines += ["", "Missing folds: " + ", ".join(missing)]
    out_md = Path(args.out_md)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"summary": totals, "missing_folds": missing}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
