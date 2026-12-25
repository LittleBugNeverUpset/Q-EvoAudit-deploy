#!/usr/bin/env python
"""Audit LORO v2 S0 v4 ``programmatic_only`` delivery events (zero GPU).

For every triggered ticket whose experience delivery was ``programmatic_only``
(assets retrieved, none injected into the prompt checklist), compare the
same-session A0 control and trial rows and classify what happened:

* whether the asset's ``when_gap`` appeared in the baseline gaps;
* whether a route was executed (fill_missing / fallback) and with what tool;
* whether fact / outcome / tool count changed;
* label-aware correctness before/after (does this event cause a
  correct_gain, correct_loss, or over-resolution risk?).
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.experience_evolution import score_row  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).resolve().parents[1]
RESULTS_ROOT = ROOT / "deploy/results/m4_w5_rsi_loro_seen_expansion_v2_27b"
CAND_ROOT = SERVER / "data/experience/loro_seen_expansion_v2"
TICKETS_J = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_tickets.jsonl"
LABELS_J = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_labels.jsonl"
DIAG = ROOT / "deploy/results/w5_rsi_loro_seen_expansion_v2_diagnostics.json"
OUT = ROOT / "data-module/expansion/seen_expansion_pool_v1/loro_v2_programmatic_only_audit.json"


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def correct_outcome(score: dict) -> bool:
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def fact_view(row: dict) -> dict:
    fact = row.get("fact") or {}
    return {key: fact.get(key) for key in
            ("primitive", "mode", "curve", "key_size", "usage")}


def root_cause(control: dict, trial: dict, asset: dict) -> str:
    routes = ((trial.get("experience_audit") or {}).get("routes_applied") or [])
    control_gaps = [g for g in (control.get("gaps") or []) if isinstance(g, dict)]
    gap_fields = [str(g.get("field") or "") for g in control_gaps]
    action = asset.get("action") or {}
    when_gap = action.get("when_gap")
    fields = when_gap if isinstance(when_gap, list) else [when_gap]
    fields = [str(f) for f in fields if f]
    if not routes:
        if gap_fields and not any(f in gap_fields for f in fields):
            return "when_gap_not_in_baseline_gaps"
        if not gap_fields:
            fact = control.get("fact") or {}
            if any(fact.get(f) is not None for f in fields):
                return "no_gap_and_field_already_resolved"
            return "no_gap_and_pre_resolution_not_enabled"
        return "no_applicable_gap"
    phase = routes[0].get("phase") or "unknown"
    control_fact = fact_view(control)
    trial_fact = fact_view(trial)
    outcome_changed = (
        control.get("resolution_status") != trial.get("resolution_status")
        or control_fact != trial_fact
    )
    if not outcome_changed:
        return f"executed_{phase}_no_outcome_change"
    if control.get("resolution_status") != "resolved" and \
            trial.get("resolution_status") == "resolved":
        return f"executed_{phase}_new_resolution"
    return f"executed_{phase}_outcome_changed"


def main() -> int:
    tickets = {t["ticket_id"]: t for t in load_jsonl(TICKETS_J)}
    labels = {l["ticket_id"]: l for l in load_jsonl(LABELS_J)}
    assets_by_fold: dict[str, dict[str, dict]] = {}
    records: list[dict] = []
    for fold_dir in sorted(RESULTS_ROOT.iterdir()):
        if not fold_dir.is_dir():
            continue
        fold_id = fold_dir.name
        trial_rows = {r["ticket_id"]: r for r in
                      load_jsonl(fold_dir / "rep1/results.jsonl")}
        control_rows = {r["ticket_id"]: r for r in
                        load_jsonl(fold_dir / "a0_control/rep1/results.jsonl")}
        cands = {str(a.get("asset_id") or ""): a for a in
                 load_jsonl(CAND_ROOT / fold_id / "candidates.jsonl")}
        assets_by_fold[fold_id] = cands
        for tid, trial in trial_rows.items():
            audit = trial.get("experience_audit") or {}
            if not audit or audit.get("delivery") != "programmatic_only":
                continue
            control = control_rows.get(tid) or {}
            ticket = tickets.get(tid) or {}
            label = labels.get(tid) or {}
            ids = list(audit.get("retrieved_asset_ids") or [])
            asset = cands.get(str(ids[0])) if ids else {}
            control_score = score_row(control, ticket, label) if control else {}
            trial_score = score_row(trial, ticket, label)
            before_correct = correct_outcome(control_score) if control_score else None
            after_correct = correct_outcome(trial_score)
            routes = audit.get("routes_applied") or []
            control_gaps = control.get("gaps") or []
            trial_gaps = trial.get("gaps") or []
            if not routes:
                rc = root_cause(control, trial, asset)
            else:
                rc = root_cause(control, trial, asset)
                if (rc.endswith("new_resolution")
                        and not after_correct
                        and trial_score.get("resolved")
                        and not trial_score.get("complete")):
                    rc += "_over_resolution"
            delta = [int(trial.get("tool_calls") or 0)
                     - int(control.get("tool_calls") or 0)]
            records.append({
                "fold_id": fold_id,
                "ticket_id": tid,
                "repo_id": ticket.get("repo_id"),
                "call": (ticket.get("candidate") or {}).get("call"),
                "label": {
                    "fact_status": label.get("fact_status"),
                    "primitive": label.get("primitive"),
                    "mode_or_curve": label.get("mode_or_curve"),
                    "key_size": label.get("key_size"),
                    "usage_context": label.get("usage_context"),
                },
                "asset": {
                    "asset_id": asset.get("asset_id"),
                    "title": asset.get("title"),
                    "when": asset.get("when"),
                    "tool": (asset.get("action") or {}).get("tool"),
                    "when_gap": (asset.get("action") or {}).get("when_gap"),
                    "allow_pre_abstain": bool(
                        (asset.get("action") or {}).get("allow_pre_abstain")),
                    "allow_pre_resolution": bool(
                        (asset.get("action") or {}).get("allow_pre_resolution")),
                },
                "control": {
                    "status": control.get("status"),
                    "resolution_status": control.get("resolution_status"),
                    "fact": fact_view(control),
                    "gap_fields": [str(g.get("field") or "")
                                   for g in control_gaps if isinstance(g, dict)],
                    "tool_calls": int(control.get("tool_calls") or 0),
                    "rounds": int(control.get("rounds") or 0),
                },
                "trial": {
                    "status": trial.get("status"),
                    "resolution_status": trial.get("resolution_status"),
                    "fact": fact_view(trial),
                    "gap_fields": [str(g.get("field") or "")
                                   for g in trial_gaps if isinstance(g, dict)],
                    "tool_calls": int(trial.get("tool_calls") or 0),
                    "rounds": int(trial.get("rounds") or 0),
                },
                "retrieved_asset_ids": ids,
                "injected_asset_ids": list(audit.get("injected_asset_ids") or []),
                "routes_applied": routes,
                "route_phases": [str(r.get("phase") or "") for r in routes],
                "tool_calls_delta": delta[0],
                "outcome_changed": (
                    control.get("resolution_status") != trial.get("resolution_status")
                    or fact_view(control) != fact_view(trial)),
                "before_correct": before_correct,
                "after_correct": after_correct,
                "correct_delta": (int(after_correct) - int(before_correct)
                                  if before_correct is not None else None),
                "root_cause": rc,
            })

    by_cause = Counter(r["root_cause"] for r in records)
    no_exec = [r["ticket_id"] for r in records if not r["routes_applied"]]
    executed = [r["ticket_id"] for r in records if r["routes_applied"]]
    correct_deltas = Counter(r["correct_delta"] for r in records)
    diag = json.loads(DIAG.read_text(encoding="utf-8")) if DIAG.is_file() else {}
    diag_loss = []
    for fold in diag.get("folds") or []:
        for detail in fold.get("tickets_detail") or []:
            if detail.get("asset_correct_loss"):
                diag_loss.append(detail.get("ticket_id"))
    summary = {
        "programmatic_only_events": len(records),
        "no_execution_tickets": no_exec,
        "executed_route_tickets": executed,
        "root_causes": dict(by_cause),
        "correct_delta_counts": {str(k): v for k, v in correct_deltas.items()},
        "diagnostics_correct_loss_tickets": sorted(set(diag_loss)),
        "executed_without_outcome_change": sum(
            1 for r in records
            if r["routes_applied"] and not r["outcome_changed"]),
        "over_resolution_risk_tickets": [
            r["ticket_id"] for r in records
            if "over_resolution" in r["root_cause"]],
    }
    out = {
        "version": "w5-loro-v2-programmatic-only-audit-v1",
        "inputs": {
            "results_root": str(RESULTS_ROOT.relative_to(ROOT)),
            "tickets": str(TICKETS_J.relative_to(ROOT)),
            "labels": str(LABELS_J.relative_to(ROOT)),
        },
        "summary": summary,
        "events": records,
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    for r in records:
        print(f"- {r['ticket_id']} [{r['fold_id']}] cause={r['root_cause']} "
              f"phases={r['route_phases']} tc_delta={r['tool_calls_delta']} "
              f"outcome_changed={r['outcome_changed']} "
              f"correct={r['before_correct']}->{r['after_correct']}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
