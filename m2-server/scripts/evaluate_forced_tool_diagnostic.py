#!/usr/bin/env python3
"""Compare forced-tool diagnostic results with same-seed A0 results."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience_evolution import (  # noqa: E402
    aggregate_metrics,
    read_jsonl,
    score_row,
    sha256_file,
    stream_jsonl_for_ids,
)


def _rows_by_id(rows: list[dict], allowed: set[str], label: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for row in rows:
        tid = str(row.get("ticket_id") or "")
        if tid not in allowed:
            continue
        if tid in out:
            raise SystemExit(f"duplicate {label} row for {tid}")
        out[tid] = row
    missing = sorted(allowed - set(out))
    if missing:
        raise SystemExit(f"{label} missing {len(missing)} subset tickets")
    return out


def _delta(after: dict, before: dict, keys: tuple[str, ...]) -> dict[str, float]:
    return {
        key: round(float(after.get(key) or 0.0) - float(before.get(key) or 0.0), 4)
        for key in keys
    }


def _write_markdown(path: Path, report: dict) -> None:
    lines = [
        "# Forced-tool diagnostic report",
        "",
        f"> subset tickets: {report['subset']['tickets']}  ",
        f"> forced tool: {report['subset'].get('forced_tool') or 'unknown'}  ",
        f"> mean BS delta: {report['mean_delta']['balanced_sufficiency']:+.4f}  ",
        f"> mean joint delta: {report['mean_delta']['joint_correct_resolved']:+.4f}",
        "",
        "| seed | base BS | diagnostic BS | delta BS | base joint | diagnostic joint | over base→diag | tools base→diag | forced executed |",
        "|---:|---:|---:|---:|---:|---:|---|---|---:|",
    ]
    for item in report["repeats"]:
        b, d = item["base_metrics"], item["diagnostic_metrics"]
        lines.append(
            f"| {item['seed']} | {b['balanced_sufficiency']:.4f} | "
            f"{d['balanced_sufficiency']:.4f} | {item['delta']['balanced_sufficiency']:+.4f} | "
            f"{b['joint_correct_resolved']} | {d['joint_correct_resolved']} | "
            f"{b['over_resolution']}→{d['over_resolution']} | "
            f"{b['tool_calls_mean']:.3f}→{d['tool_calls_mean']:.3f} | "
            f"{item['forced_tool_executed']} |")
    lines += [
        "",
        "## Diagnostic conclusion",
        "",
        f"- all forced calls executed: {report['all_forced_calls_executed']}",
        f"- all rows with diagnostic evidence: {report['all_rows_have_diagnostic_evidence']}",
        f"- mean resolved delta: {report['mean_delta']['resolved']:+.4f}",
        f"- mean joint gain/loss: {report['summary']['joint_gain_rows']} / "
        f"{report['summary']['joint_loss_rows']}",
        "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline-results", nargs="+", required=True)
    ap.add_argument("--diagnostic-results", nargs="+", required=True)
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--subset", required=True)
    ap.add_argument("--seeds", default="11,22")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", default=None)
    ap.add_argument("--forced-tool", default="trace_symbol_def")
    args = ap.parse_args(argv)

    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    if len(seeds) != len(args.baseline_results) or len(seeds) != len(args.diagnostic_results):
        raise SystemExit("number of seeds must match baseline and diagnostic result files")
    subset_rows = read_jsonl(args.subset)
    subset_ids = {str(row["ticket_id"]) for row in subset_rows}
    if len(subset_ids) != len(subset_rows):
        raise SystemExit("duplicate ticket_id in subset")
    tickets_by_id = {
        str(row["ticket_id"]): row for row in read_jsonl(args.tickets)
        if str(row["ticket_id"]) in subset_ids
    }
    labels_by_id = {
        str(row["ticket_id"]): row
        for row in stream_jsonl_for_ids(args.labels, subset_ids)
    }
    if set(tickets_by_id) != subset_ids or set(labels_by_id) != subset_ids:
        raise SystemExit("subset tickets/labels coverage mismatch")

    repeats = []
    all_forced_executed = True
    all_rows_evidence = True
    total_joint_gain = 0
    total_joint_loss = 0
    for seed, base_path, diag_path in zip(
            seeds, args.baseline_results, args.diagnostic_results):
        base_by_id = _rows_by_id(
            stream_jsonl_for_ids(base_path, subset_ids), subset_ids, f"baseline seed {seed}")
        diag_by_id = _rows_by_id(
            stream_jsonl_for_ids(diag_path, subset_ids), subset_ids,
            f"diagnostic seed {seed}")
        base_ordered = [base_by_id[tid] for tid in sorted(subset_ids)]
        diag_ordered = [diag_by_id[tid] for tid in sorted(subset_ids)]
        base_metrics = aggregate_metrics(base_ordered, tickets_by_id, labels_by_id)
        diag_metrics = aggregate_metrics(diag_ordered, tickets_by_id, labels_by_id)
        keys = (
            "resolved", "balanced_sufficiency", "coverage", "under_resolution",
            "over_resolution", "joint_correct_resolved", "crypto_accuracy",
            "usage_accuracy", "l4_fp", "tool_calls_mean",
        )
        delta = _delta(diag_metrics, base_metrics, keys)
        joint_gains = 0
        joint_losses = 0
        resolved_transitions: Counter = Counter()
        compared_rows = 0
        for tid in sorted(subset_ids):
            base_score = score_row(base_by_id[tid], tickets_by_id[tid], labels_by_id[tid])
            diag_score = score_row(diag_by_id[tid], tickets_by_id[tid], labels_by_id[tid])
            if diag_score["joint_ok"] and not base_score["joint_ok"]:
                joint_gains += 1
            elif base_score["joint_ok"] and not diag_score["joint_ok"]:
                joint_losses += 1
            base_state = "resolved" if base_score["resolved"] else "unresolved"
            diag_state = "resolved" if diag_score["resolved"] else "unresolved"
            resolved_transitions[f"{base_state}->{diag_state}"] += 1
            base_clean = {k: v for k, v in base_by_id[tid].items()
                          if k not in {"diagnostic_audit", "experience_audit"}}
            diag_clean = {k: v for k, v in diag_by_id[tid].items()
                          if k not in {"diagnostic_audit", "experience_audit"}}
            if base_clean != diag_clean:
                compared_rows += 1
        forced_executed = sum(
            bool((row.get("diagnostic_audit") or {}).get("executed"))
            for row in diag_ordered
        )
        evidence_present = sum(
            bool((row.get("diagnostic_audit") or {}).get("evidence_id"))
            for row in diag_ordered
        )
        all_forced_executed = all_forced_executed and forced_executed == len(subset_ids)
        all_rows_evidence = all_rows_evidence and evidence_present == len(subset_ids)
        total_joint_gain += joint_gains
        total_joint_loss += joint_losses
        repeats.append({
            "seed": seed,
            "baseline_results": {"path": str(base_path), "sha256": sha256_file(Path(base_path))},
            "diagnostic_results": {"path": str(diag_path),
                                   "sha256": sha256_file(Path(diag_path))},
            "base_metrics": base_metrics,
            "diagnostic_metrics": diag_metrics,
            "delta": delta,
            "forced_tool_executed": forced_executed,
            "rows_with_diagnostic_evidence": evidence_present,
            "changed_non_audit_rows": compared_rows,
            "joint_gain_rows": joint_gains,
            "joint_loss_rows": joint_losses,
            "resolved_transitions": dict(sorted(resolved_transitions.items())),
        })

    keys = (
        "resolved", "balanced_sufficiency", "coverage", "under_resolution",
        "over_resolution", "joint_correct_resolved", "crypto_accuracy",
        "usage_accuracy", "l4_fp", "tool_calls_mean",
    )
    mean_base = {
        key: round(sum(float(r["base_metrics"].get(key) or 0.0) for r in repeats)
                   / len(repeats), 4)
        for key in keys
    }
    mean_diag = {
        key: round(sum(float(r["diagnostic_metrics"].get(key) or 0.0) for r in repeats)
                   / len(repeats), 4)
        for key in keys
    }
    report = {
        "version": "w5-forced-tool-diagnostic-v1",
        "subset": {
            "path": str(args.subset),
            "sha256": sha256_file(Path(args.subset)),
            "tickets": len(subset_ids),
            "forced_tool": args.forced_tool,
        },
        "repeats": repeats,
        "mean_base": mean_base,
        "mean_diagnostic": mean_diag,
        "mean_delta": _delta(mean_diag, mean_base, keys),
        "all_forced_calls_executed": all_forced_executed,
        "all_rows_have_diagnostic_evidence": all_rows_evidence,
        "summary": {
            "joint_gain_rows": total_joint_gain,
            "joint_loss_rows": total_joint_loss,
        },
    }
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    if args.out_md:
        _write_markdown(Path(args.out_md), report)
    print(json.dumps({
        "mean_base": mean_base,
        "mean_diagnostic": mean_diag,
        "mean_delta": report["mean_delta"],
        "all_forced_calls_executed": all_forced_executed,
        "all_rows_have_diagnostic_evidence": all_rows_evidence,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
