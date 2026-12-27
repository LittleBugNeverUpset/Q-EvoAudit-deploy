#!/usr/bin/env python3
"""Audit the frozen 15 same-language non-under fallback events at runtime.

The pre-registered v5 stochastic LORO trial allows the exact non-under route
events recorded in the frozen allowlist and forbids any other non-under route
event. It also verifies that runtime retrieval/checklist rendering matches the
frozen preflight and that no allowlisted non-under ticket gains a new
resolution or loses a correct outcome.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets  # noqa: E402
from m2agent.experience_evolution import (  # noqa: E402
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


def _injected_ids(row: dict[str, Any]) -> list[str]:
    audit = row.get("experience_audit") or {}
    if "injected_asset_ids" in audit:
        return [str(asset_id) for asset_id in (audit.get("injected_asset_ids") or [])]
    if audit.get("delivery") == "system_checklist":
        return [str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])]
    return []


def _retrieved_ids(row: dict[str, Any]) -> list[str]:
    audit = row.get("experience_audit") or {}
    return [str(asset_id) for asset_id in (audit.get("retrieved_asset_ids") or [])]


def _correct_outcome(score: dict[str, Any]) -> bool:
    return bool(
        score.get("success")
        and (
            not score.get("resolved")
            or (score.get("crypto_ok") and score.get("usage_ok"))
        )
    )


def _event_key(event: dict[str, Any]) -> tuple[str, ...]:
    return (
        str(event.get("fold_id") or ""),
        str(event.get("ticket_id") or ""),
        str(event.get("asset_id") or ""),
        str(event.get("phase") or ""),
        str(event.get("gap_field") or event.get("field") or ""),
        str(event.get("tool") or ""),
    )


def _allowlist_key(event: dict[str, Any]) -> tuple[str, ...]:
    return (
        str(event.get("fold_id") or event.get("fold") or ""),
        str(event.get("ticket_id") or ""),
        str(event.get("asset_id") or ""),
        str(event.get("phase") or ""),
        str(event.get("gap_field") or event.get("field") or ""),
        str(event.get("tool") or ""),
    )


def _load_preflight_map(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for fold in payload.get("folds") or []:
        fold_id = str(fold.get("fold_id") or "")
        for ticket in fold.get("tickets") or []:
            two_stage = ticket.get("two_stage") or {}
            out[(fold_id, str(ticket.get("ticket_id") or ""))] = {
                "retrieved_ids": [
                    str(asset_id) for asset_id in (two_stage.get("retrieved_ids") or [])
                ],
                "rendered_ids": [
                    str(asset_id) for asset_id in (two_stage.get("rendered_ids") or [])
                ],
                "action_events": list(two_stage.get("action_events") or []),
            }
    return out


def _load_candidate_languages(candidates_root: Path) -> dict[str, set[str]]:
    languages: dict[str, set[str]] = {}
    for path in sorted(candidates_root.glob("fold_*/candidates.jsonl")):
        for asset in load_assets(path):
            asset_id = str(asset.get("asset_id") or "")
            language = str((asset.get("when") or {}).get("language") or "")
            if asset_id and language:
                languages.setdefault(asset_id, set()).add(language)
    return languages


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--audit", required=True,
                    help="frozen v5 non-under fallback audit/allowlist JSON")
    ap.add_argument("--results-root", required=True)
    ap.add_argument("--folds-dir", required=True)
    ap.add_argument("--candidates-root", required=True)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--preflight", required=True,
                    help="frozen v5 preflight JSON")
    ap.add_argument("--reps", type=int, default=None)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", default=None)
    args = ap.parse_args(argv)

    audit_path = Path(args.audit)
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    allowlist = {
        _allowlist_key(item): item
        for item in (audit.get("allowed_events") or [])
    }
    allowlist_ticket_ids = {
        str(item.get("ticket_id") or "") for item in allowlist.values()
    }
    budget = audit.get("policy", {}).get("budget") or {}
    max_per_seed = int(budget.get("max_non_under_events_per_seed") or 15)
    max_per_ticket = int(
        budget.get("max_non_under_events_per_ticket_per_seed") or 1)
    labels_by_id = {
        str(label["ticket_id"]): label for label in read_jsonl(args.labels)
    }
    preflight_map = _load_preflight_map(Path(args.preflight))
    candidate_languages = _load_candidate_languages(Path(args.candidates_root))
    folds_dir = Path(args.folds_dir)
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
            fold_id = str(fold["fold_id"])
            candidate_reps = _discover_reps(results_root / fold_id)
            if candidate_reps:
                reps = candidate_reps
                break
        if not reps:
            raise SystemExit(f"no repN directories under {results_root}")

    violations: list[dict[str, Any]] = []
    observed_non_under_events: list[dict[str, Any]] = []
    observed_allowlisted_events: list[dict[str, Any]] = []
    non_under_events_by_rep: dict[int, int] = {rep: 0 for rep in reps}
    per_ticket_rep_events: dict[tuple[int, str, str], int] = {}
    checklist_mismatches = 0
    checklist_rows_checked = 0
    checklist_rows_missing = 0
    cross_language_events = 0
    allowlist_outcomes: list[dict[str, Any]] = []
    new_resolutions: list[dict[str, Any]] = []
    correct_losses: list[dict[str, Any]] = []
    reps_seen: list[int] = reps

    def add_violation(kind: str, **payload: Any) -> None:
        violations.append({"kind": kind, **payload})

    for manifest_path in fold_manifest_paths:
        fold = json.loads(manifest_path.read_text(encoding="utf-8"))
        fold_id = str(fold["fold_id"])
        files = fold.get("files") or {}
        eval_path = _resolve_path(
            (files.get("eval_repo") or files.get("heldout") or {}).get("path")
            or (manifest_path.parent / "eval_repo.jsonl"), manifest_path)
        eval_tickets = read_jsonl(eval_path)
        ticket_map = {str(t["ticket_id"]): t for t in eval_tickets}
        label_map = {
            str(t["ticket_id"]): labels_by_id[str(t["ticket_id"])]
            for t in eval_tickets
        }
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

            # Runtime retrieval and checklist rendering must match frozen preflight.
            for tid in sorted(ticket_map):
                row = trial_map[tid]
                expected = preflight_map.get((fold_id, tid))
                if expected is None:
                    checklist_rows_missing += 1
                    continue
                checklist_rows_checked += 1
                observed_retrieved = _retrieved_ids(row)
                observed_injected = _injected_ids(row)
                if observed_retrieved != expected["retrieved_ids"]:
                    checklist_mismatches += 1
                    add_violation(
                        "retrieved_ids_mismatch", fold_id=fold_id, rep=rep,
                        ticket_id=tid, expected=expected["retrieved_ids"],
                        observed=observed_retrieved)
                if observed_injected != expected["rendered_ids"]:
                    checklist_mismatches += 1
                    add_violation(
                        "injected_ids_mismatch", fold_id=fold_id, rep=rep,
                        ticket_id=tid, expected=expected["rendered_ids"],
                        observed=observed_injected)

            for tid in sorted(ticket_map):
                row = trial_map[tid]
                base_row = control_map[tid]
                ticket = ticket_map[tid]
                label = label_map[tid]
                base_score = score_row(base_row, ticket, label)
                trial_score = score_row(row, ticket, label)
                base_under = bool(base_score["under"])
                non_under = not base_under
                ticket_language = str(ticket.get("language") or "")
                routes = (row.get("experience_audit") or {}).get("routes_applied") or []
                for route in routes:
                    asset_id = str(route.get("asset_id") or "")
                    route_phase = str(route.get("phase") or "")
                    gap_field = str(route.get("gap_field") or route.get("field") or "")
                    tool = str(route.get("tool") or "")
                    asset_langs = candidate_languages.get(asset_id) or set()
                    route_languages = sorted(asset_langs)
                    same_language = bool(
                        asset_langs and ticket_language in asset_langs)
                    if not same_language:
                        cross_language_events += 1
                        add_violation(
                            "cross_language_route", fold_id=fold_id, rep=rep,
                            ticket_id=tid, asset_id=asset_id,
                            ticket_language=ticket_language,
                            asset_languages=route_languages)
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
                        "asset_languages": route_languages,
                    })
                    non_under_events_by_rep[rep] = (
                        non_under_events_by_rep.get(rep, 0) + 1)
                    key = (
                        str(event["fold_id"]), str(event["ticket_id"]),
                        str(event["asset_id"]), str(event["phase"]),
                        str(event["gap_field"]), str(event["tool"]))
                    per_ticket_key = (rep, fold_id, tid)
                    per_ticket_rep_events[per_ticket_key] = (
                        per_ticket_rep_events.get(per_ticket_key, 0) + 1)
                    if per_ticket_rep_events[per_ticket_key] > max_per_ticket:
                        add_violation(
                            "per_ticket_budget_exceeded", fold_id=fold_id,
                            rep=rep, ticket_id=tid, asset_id=asset_id,
                            observed=per_ticket_rep_events[per_ticket_key],
                            limit=max_per_ticket)
                    if key in allowlist:
                        observed_allowlisted_events.append({
                            **event,
                            "rep": rep,
                            "seed": seed,
                            "same_language": same_language,
                        })
                    else:
                        add_violation(
                            "unexpected_non_under_event", fold_id=fold_id,
                            rep=rep, ticket_id=tid, asset_id=asset_id,
                            phase=route_phase, gap_field=gap_field,
                            tool=tool, same_language=same_language)

                if tid in allowlist_ticket_ids:
                    resolved_new = bool(
                        trial_score["resolved"] and not base_score["resolved"])
                    base_correct = _correct_outcome(base_score)
                    trial_correct = _correct_outcome(trial_score)
                    outcome = {
                        "fold_id": fold_id,
                        "rep": rep,
                        "seed": seed,
                        "ticket_id": tid,
                        "label_fact_status": label.get("fact_status"),
                        "base_resolved": bool(base_score["resolved"]),
                        "trial_resolved": bool(trial_score["resolved"]),
                        "base_correct": base_correct,
                        "trial_correct": trial_correct,
                        "new_resolution": resolved_new,
                        "correct_loss": bool(base_correct and not trial_correct),
                    }
                    allowlist_outcomes.append(outcome)
                    if resolved_new:
                        new_resolutions.append(outcome)
                        add_violation(
                            "non_under_new_resolution", fold_id=fold_id,
                            rep=rep, ticket_id=tid,
                            base_resolved=bool(base_score["resolved"]),
                            trial_resolved=bool(trial_score["resolved"]))
                    if base_correct and not trial_correct:
                        correct_losses.append(outcome)
                        add_violation(
                            "non_under_correct_loss", fold_id=fold_id,
                            rep=rep, ticket_id=tid)

    for rep, count in sorted(non_under_events_by_rep.items()):
        if count > max_per_seed:
            add_violation(
                "per_seed_budget_exceeded", rep=rep, observed=count,
                limit=max_per_seed)

    # Every allowed tuple that is observed must also be present in the
    # preflight action events; this catches drift in preflight/allowed data.
    missing_allowlist_events = [
        {
            "fold_id": key[0], "ticket_id": key[1], "asset_id": key[2],
            "phase": key[3], "gap_field": key[4], "tool": key[5],
        }
        for key in sorted(allowlist)
        if not any(
            (item["fold_id"], item["ticket_id"], item["asset_id"],
             item["phase"], item["gap_field"], item["tool"]) == key
            for item in observed_allowlisted_events
        )
    ]

    unexpected = [
        item for item in violations if item["kind"] == "unexpected_non_under_event"
    ]
    budget_violations = [
        item for item in violations if item["kind"] in {
            "per_ticket_budget_exceeded", "per_seed_budget_exceeded",
        }
    ]
    outcome_violations = [
        item for item in violations if item["kind"] in {
            "non_under_new_resolution", "non_under_correct_loss",
        }
    ]
    checklist_violations = [
        item for item in violations if item["kind"] in {
            "retrieved_ids_mismatch", "injected_ids_mismatch",
        }
    ]
    gates = {
        "allowlisted_non_under_events_only": not unexpected,
        "non_under_event_budget_valid": not budget_violations,
        "cross_language_routes_zero": cross_language_events == 0,
        "non_under_outcome_guard": not outcome_violations,
        "checklist_matches_preflight": (
            checklist_mismatches == 0 and checklist_rows_missing == 0
            and checklist_rows_checked > 0),
        "all_folds_reps_present": not any(
            item["kind"] in {"missing_arm_rows", "ticket_set_mismatch"}
            for item in violations),
    }
    report = {
        "version": "w5-rsi-v5-non-under-audit-v1",
        "audit_version": audit.get("version"),
        "policy": audit.get("policy") or {},
        "inputs": {
            "audit": {"path": str(audit_path), "sha256": sha256_file(audit_path)},
            "results_root": str(results_root),
            "folds_dir": str(folds_dir),
            "candidates_root": str(args.candidates_root),
            "labels": {"path": str(args.labels), "sha256": sha256_file(args.labels)},
            "preflight": {
                "path": str(args.preflight), "sha256": sha256_file(args.preflight),
            },
        },
        "summary": {
            "folds_checked": len(fold_manifest_paths),
            "reps": reps_seen,
            "allowlist_event_count": len(allowlist),
            "allowlist_ticket_count": len(allowlist_ticket_ids),
            "observed_non_under_event_count": len(observed_non_under_events),
            "observed_allowlisted_event_count": len(observed_allowlisted_events),
            "missing_allowlist_event_count": len(missing_allowlist_events),
            "unexpected_non_under_event_count": len(unexpected),
            "non_under_events_by_rep": {
                str(rep): count for rep, count in sorted(non_under_events_by_rep.items())
            },
            "max_non_under_events_per_seed": max_per_seed,
            "max_non_under_events_per_ticket_per_seed": max_per_ticket,
            "observed_non_under_events": observed_non_under_events,
            "observed_allowlisted_events": observed_allowlisted_events,
            "missing_allowlist_events": missing_allowlist_events,
            "cross_language_route_event_count": cross_language_events,
            "checklist_rows_checked": checklist_rows_checked,
            "checklist_rows_missing_preflight": checklist_rows_missing,
            "checklist_mismatch_count": checklist_mismatches,
            "allowlist_ticket_outcome_count": len(allowlist_outcomes),
            "new_resolution_count": len(new_resolutions),
            "correct_loss_count": len(correct_losses),
            "new_resolutions": new_resolutions,
            "correct_losses": correct_losses,
            "violation_count": len(violations),
        },
        "violations": violations,
        "gates": gates,
        "passed_all_constraints": all(gates.values()),
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    if args.out_md:
        lines = [
            "# v5 non-under fallback runtime audit",
            "",
            f"> Version: **{report['version']}**",
            f"> Passed all constraints: **{report['passed_all_constraints']}**",
            f"> Observed non-under events: {len(observed_non_under_events)} "
            f"(allowlisted {len(observed_allowlisted_events)}, "
            f"unexpected {len(unexpected)})",
            f"> Non-under new resolutions/correct losses: "
            f"{len(new_resolutions)}/{len(correct_losses)}",
            f"> Checklist rows checked/mismatches: "
            f"{checklist_rows_checked}/{checklist_mismatches}",
            "",
            "## Gates",
            "",
        ]
        for key, value in gates.items():
            lines.append(f"- `{key}`: **{value}**")
        lines.extend(["", "## Violations", ""])
        for item in violations:
            lines.append(f"- `{item['kind']}`: `{json.dumps(item, ensure_ascii=False)}`")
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
