#!/usr/bin/env python3
"""Evaluate seen-batch trials, apply hard gates + Pareto, and write memory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets, write_assets  # noqa: E402
from m2agent.experience_evolution import (  # noqa: E402
    compile_trials,
    load_memory,
    merge_memory,
    read_jsonl,
    select_seen_tickets,
    sha256_file,
    stream_jsonl_for_ids,
    write_jsonl,
)


def _resolve_trial_paths(trial_manifest_path: Path,
                         trials: list[dict]) -> list[dict]:
    def resolve_one(raw: object) -> str:
        result = Path(str(raw or ""))
        if not result.is_absolute() and not result.is_file():
            candidates = [trial_manifest_path.parent / result, SERVER_ROOT / result]
            result = next((path for path in candidates if path.is_file()), candidates[0])
        return str(result)

    out: list[dict] = []
    for item in trials:
        row = dict(item)
        raw = row.get("results") or row.get("result_files") or []
        if isinstance(raw, list):
            row["results"] = [resolve_one(path) for path in raw]
        else:
            row["results"] = resolve_one(raw)
        out.append(row)
    return out


def _expected_seeds(trials: list[dict]) -> list[int] | None:
    seed_lists: list[list[int]] = []
    for trial in trials:
        raw = trial.get("seeds")
        if raw is None:
            continue
        values = [int(seed) for seed in raw]
        seed_lists.append(values)
    if not seed_lists:
        return None
    reference = seed_lists[0]
    mismatched = [values for values in seed_lists if values != reference]
    if mismatched:
        raise SystemExit(f"trial manifest seeds are inconsistent: {seed_lists}")
    return reference


def _baseline_seed(path: Path) -> int | None:
    summary = path.parent / "summary.json"
    if not summary.is_file():
        return None
    payload = json.loads(summary.read_text(encoding="utf-8"))
    seed = payload.get("seed")
    try:
        return int(seed) if seed is not None else None
    except (TypeError, ValueError):
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--trial-manifest", required=True)
    ap.add_argument("--baseline-results", nargs="+", required=True,
                    help="one baseline JSONL per fixed seed, in matching seed order")
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--through-batch", default="batch1")
    ap.add_argument("--out-assets", required=True)
    ap.add_argument("--out-memory", required=True)
    ap.add_argument("--out-report", default=None)
    ap.add_argument("--input-memory", default=None)
    ap.add_argument("--min-triggered", type=int, default=2)
    ap.add_argument("--max-keep", type=int, default=8)
    ap.add_argument("--round", type=int, default=1)
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    tickets_path = Path(args.tickets)
    labels_path = Path(args.labels)
    trial_manifest_path = Path(args.trial_manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tickets = read_jsonl(tickets_path)
    _, selected_ids, _, _ = select_seen_tickets(
        tickets, manifest, args.through_batch)
    allowed = set(selected_ids)
    labels = stream_jsonl_for_ids(labels_path, allowed)
    candidates = load_assets(args.candidates)
    trial_payload = json.loads(trial_manifest_path.read_text(encoding="utf-8"))
    if isinstance(trial_payload, list):
        trials = trial_payload
    elif isinstance(trial_payload, dict):
        trials = trial_payload.get("trials") or []
    else:
        raise SystemExit("trial manifest must be a JSON object or array")
    trials = _resolve_trial_paths(trial_manifest_path, trials)
    expected_seeds = _expected_seeds(trials)
    baseline_paths = [Path(value) for value in args.baseline_results]
    for path in baseline_paths:
        if not path.is_file():
            raise SystemExit(f"baseline results not found: {path}")
    if expected_seeds is not None:
        if len(baseline_paths) != len(expected_seeds):
            raise SystemExit(
                f"trial manifest expects seeds {expected_seeds}, but "
                f"{len(baseline_paths)} baseline result files were supplied")
        observed_seeds = [_baseline_seed(path) for path in baseline_paths]
        with_seed = [seed for seed in observed_seeds if seed is not None]
        if with_seed and observed_seeds != expected_seeds:
            raise SystemExit(
                f"baseline seed order {observed_seeds} does not match "
                f"trial seed order {expected_seeds}")
    elif len(baseline_paths) > 1:
        raise SystemExit(
            "multiple baseline files require fixed seed metadata in the trial manifest")
    baseline_repeats = [stream_jsonl_for_ids(path, allowed) for path in baseline_paths]
    baseline_rows = baseline_repeats[0]

    compiled = compile_trials(
        candidates, trials,
        baseline_rows=baseline_rows, baseline_repeats=baseline_repeats,
        tickets=tickets, labels=labels,
        manifest=manifest, through_batch=args.through_batch,
        min_triggered=args.min_triggered, max_keep=args.max_keep,
        round_number=args.round,
    )
    write_assets(args.out_assets, compiled["assets"])
    memory = merge_memory(load_memory(args.input_memory), compiled["memory_entries"])
    write_jsonl(args.out_memory, memory)

    report = {
        "version": "w5-rsi-compile-v1",
        "through_batch": args.through_batch,
        "inputs": {
            "manifest": {"path": str(manifest_path), "sha256": sha256_file(manifest_path)},
            "tickets": {"path": str(tickets_path), "sha256": sha256_file(tickets_path)},
            "labels": {"path": str(labels_path), "sha256": sha256_file(labels_path)},
            "baseline_results": [
                {"path": str(path), "sha256": sha256_file(path),
                 "seed": _baseline_seed(path)}
                for path in baseline_paths
            ],
            "candidates": {
                "path": str(args.candidates), "sha256": sha256_file(args.candidates)},
            "trial_manifest": {
                "path": str(trial_manifest_path),
                "sha256": sha256_file(trial_manifest_path)},
        },
        "outputs": {
            "assets": {"path": str(args.out_assets),
                       "sha256": sha256_file(args.out_assets)},
            "memory": {"path": str(args.out_memory),
                       "sha256": sha256_file(args.out_memory),
                       "entries": len(memory)},
        },
        "summary": compiled["summary"],
        "pareto_front": compiled["pareto_front"],
        "selected_single_assets": compiled["selected_single_assets"],
        "trials": compiled["trials"],
    }
    if args.out_report:
        target = Path(args.out_report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    print(json.dumps({
        "summary": report["summary"],
        "selected_single_assets": report["selected_single_assets"],
        "pareto_front": report["pareto_front"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
