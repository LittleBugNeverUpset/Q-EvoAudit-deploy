#!/usr/bin/env python
"""Arm-level resume for the frozen v5 paired stochastic LORO protocol.

The original ``run_rsi_stat_protocol.sh`` only skips complete folds. If a
server run is interrupted mid-fold, that runner restarts the whole fold and
would resample already completed control/trial reps. This script resumes at
arm granularity under the same frozen inputs:

* folds with a valid ``fold_complete.json`` are skipped;
* inside an interrupted fold, complete arms (``a0_control/repN`` and ``repN``)
  are preserved and their existing schedule events are kept;
* an incomplete arm directory is moved aside to
  ``results/<run_base>/_interrupted_partial/<fold>/...`` and only that arm is
  run again with the same seed, temperature, candidates, and config;
* schedule events are appended in the frozen interleaved order and the fold
  marker is written only after all six arms pass validation.

No frozen input (candidates, config, labels, code hashes) is modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from validate_run_artifacts import (  # noqa: E402
    _load_config_expectations,
    _load_ticket_ids,
    _paths_refer_to_same,
    _validate_rep,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iso_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _seeds(csv: str) -> list[int]:
    values = [int(item.strip()) for item in csv.split(",") if item.strip()]
    if len(values) < 3:
        raise ValueError(f"need at least 3 seeds (got {len(values)})")
    if len(set(values)) != len(values):
        raise ValueError(f"duplicate seeds: {values}")
    return values


def _protocol_order(seeds: list[int]) -> list[dict[str, Any]]:
    order = []
    for rep, seed in enumerate(seeds, start=1):
        arms = ["control", "trial"] if rep % 2 == 1 else ["trial", "control"]
        order.append({"rep": rep, "seed": seed, "arms": arms})
    return order


def _arm_dir(fold_results: Path, rep: int, arm: str) -> Path:
    if arm == "control":
        return fold_results / "a0_control" / f"rep{rep}"
    return fold_results / f"rep{rep}"


def _run_dir_str(results_root: str, run_base: str, fold_id: str,
                 rep: int, arm: str) -> str:
    base = Path(results_root) / run_base / fold_id
    if arm == "control":
        base = base / "a0_control"
    return str(base / f"rep{rep}")


def _arm_complete(
    arm_dir: Path,
    *,
    expected_ids: list[str],
    config_expectations: dict[str, Any],
    seed: int,
    model: str,
    temperature: float,
    arm: str,
    eval_tickets: Path,
    candidates: Path,
    candidates_sha: str,
    experience_top_k: int,
) -> tuple[bool, list[str]]:
    report = _validate_rep(
        arm_dir,
        expected_ids=expected_ids,
        expected_count=len(expected_ids),
        config_expectations=config_expectations,
        expected_seed=str(seed),
    )
    reasons = list(report.get("errors") or [])
    meta = report.get("meta") or {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    if meta:
        if meta.get("model") != model:
            reasons.append(f"meta model {meta.get('model')!r} != {model!r}")
        if str(meta.get("think")) != "false":
            reasons.append(f"meta think {meta.get('think')!r} != 'false'")
        if not _paths_refer_to_same(meta.get("tickets"), str(eval_tickets)):
            reasons.append(
                f"meta tickets {meta.get('tickets')!r} != {str(eval_tickets)!r}")
        try:
            got_temp = float(meta.get("temperature"))
            if abs(got_temp - temperature) > 1e-9:
                reasons.append(
                    f"meta temperature {got_temp} != {temperature}")
        except (TypeError, ValueError):
            reasons.append(f"meta temperature invalid: {meta.get('temperature')!r}")
        want_include = "1" if arm == "trial" else "0"
        if str(meta.get("experience_include_candidates")) != want_include:
            reasons.append(
                "meta experience_include_candidates "
                f"{meta.get('experience_include_candidates')!r} != {want_include!r}")
        if str(meta.get("experience_top_k")) != str(experience_top_k):
            reasons.append(
                f"meta experience_top_k {meta.get('experience_top_k')!r} "
                f"!= {experience_top_k!r}")
        if arm == "trial":
            if not _paths_refer_to_same(
                    meta.get("experience_assets"), str(candidates)):
                reasons.append(
                    f"meta experience_assets {meta.get('experience_assets')!r} "
                    f"!= {str(candidates)!r}")
            if meta.get("experience_retrieval_mode") != "two_stage":
                reasons.append(
                    "meta experience_retrieval_mode "
                    f"{meta.get('experience_retrieval_mode')!r} != 'two_stage'")
            if meta.get("experience_assets_sha256") != candidates_sha:
                reasons.append(
                    "meta experience_assets_sha256 mismatch: "
                    f"{meta.get('experience_assets_sha256')!r} != {candidates_sha!r}")
        else:
            assets_value = str(meta.get("experience_assets") or "").strip().lower()
            if assets_value not in {"", "none"}:
                reasons.append(
                    f"control meta experience_assets must be none, got "
                    f"{meta.get('experience_assets')!r}")
    if summary and summary.get("temperature") is not None:
        try:
            if abs(float(summary.get("temperature")) - temperature) > 1e-9:
                reasons.append(
                    f"summary temperature {summary.get('temperature')!r} "
                    f"!= {temperature}")
        except (TypeError, ValueError):
            reasons.append(
                f"summary temperature invalid: {summary.get('temperature')!r}")
    # Preserve the order of the validator's messages and keep them unique.
    deduped = list(dict.fromkeys(reasons))
    return (not deduped), deduped


def _load_schedule(path: Path) -> dict[tuple[int, str], dict[str, Any]]:
    if not path.is_file():
        return {}
    events: dict[tuple[int, str], dict[str, Any]] = {}
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        key = (int(event["rep"]), str(event["arm"]))
        if key in events:
            raise ValueError(f"{path}:{lineno}: duplicate schedule event {key}")
        events[key] = event
    return events


def _append_schedule(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def _ensure_protocol(path: Path, fold_id: str, seeds: list[int],
                     temperature: float, *, write: bool = True) -> None:
    expected = {
        "fold_id": fold_id,
        "design": "paired_interleaved",
        "temperature": float(temperature),
        "seeds": seeds,
        "reps": len(seeds),
        "order": _protocol_order(seeds),
    }
    if path.is_file():
        current = json.loads(path.read_text(encoding="utf-8"))
        for key in ("fold_id", "design", "temperature", "seeds", "reps", "order"):
            if current.get(key) != expected[key]:
                raise ValueError(
                    f"{path} mismatch on {key}: {current.get(key)!r} "
                    f"!= {expected[key]!r}")
        return
    if not write:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(expected, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    tmp.replace(path)


def _fold_marker_check(args: argparse.Namespace, fold_id: str,
                       candidates: Path) -> tuple[bool, str]:
    cmd = [
        args.python, str(SCRIPT_DIR / "stat_protocol_state.py"), "check",
        "--results-root", args.results_root,
        "--run-base", args.run_base,
        "--fold-id", fold_id,
        "--seeds", args.seeds,
        "--temperature", str(args.temperature),
        "--candidates", str(candidates),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()


def _mark_fold(args: argparse.Namespace, fold_id: str, candidates: Path) -> None:
    cmd = [
        args.python, str(SCRIPT_DIR / "stat_protocol_state.py"), "mark",
        "--results-root", args.results_root,
        "--run-base", args.run_base,
        "--fold-id", fold_id,
        "--seeds", args.seeds,
        "--temperature", str(args.temperature),
        "--candidates", str(candidates),
    ]
    subprocess.run(cmd, check=True)


def _quarantine(arm_dir: Path, results_root: Path, run_base: str,
                fold_id: str, rep: int, arm: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest_root = results_root / run_base / "_interrupted_partial" / fold_id
    dest_root.mkdir(parents=True, exist_ok=True)
    dest = dest_root / f"{arm}_rep{rep}_{stamp}"
    counter = 1
    while dest.exists():
        dest = dest_root / f"{arm}_rep{rep}_{stamp}_{counter}"
        counter += 1
    shutil.move(str(arm_dir), str(dest))
    return dest


def _run_arm(args: argparse.Namespace, fold_id: str, rep: int, seed: int,
             arm: str, eval_tickets: Path, candidates: Path) -> None:
    env = dict(os.environ)
    env.update({
        "CONFIG": args.config,
        "MODEL": args.model,
        "TICKETS": str(eval_tickets),
        "REPS": str(len(_seeds(args.seeds))),
        "REP_INDEX": str(rep),
        "SEEDS": args.seeds,
        "TEMPERATURE": str(args.temperature),
        "EXPERIENCE_TOP_K": str(args.experience_top_k),
        "PYTHON": args.python,
    })
    if arm == "control":
        env.update({
            "RUN_BASE": f"{args.run_base}/{fold_id}/a0_control",
            "EXPERIENCE_ASSETS": "",
            "EXPERIENCE_INCLUDE_CANDIDATES": "0",
            "EXPERIENCE_RETRIEVAL_MODE": "",
        })
        cmd = ["bash", str(SCRIPT_DIR / "run_w5_phase1_candidate.sh")]
    else:
        env.update({
            "RUN_BASE": f"{args.run_base}/{fold_id}",
            "EXPERIENCE_ASSETS": str(candidates),
            "EXPERIENCE_INCLUDE_CANDIDATES": "1",
            "EXPERIENCE_RETRIEVAL_MODE": "two_stage",
        })
        cmd = ["bash", str(SCRIPT_DIR / "run_w5_rsi_candidate.sh")]
    subprocess.run(cmd, env=env, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folds-dir", required=True)
    parser.add_argument("--candidates-root", required=True)
    parser.add_argument("--results-root", required=True)
    parser.add_argument("--run-base", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--seeds", required=True)
    parser.add_argument("--temperature", type=float, required=True)
    parser.add_argument("--experience-top-k", type=int, default=3)
    parser.add_argument("--python", default=sys.executable or "python")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if len(_seeds(args.seeds)) < 3:
        raise SystemExit("ERROR: at least 3 seeds are required")
    if args.experience_top_k != 3:
        raise SystemExit("ERROR: frozen v5 runtime top-k must be 3")
    seeds = _seeds(args.seeds)
    config_exp, cfg_errors = _load_config_expectations(Path(args.config))
    if cfg_errors:
        raise SystemExit("ERROR: " + "; ".join(cfg_errors))
    folds_dir = Path(args.folds_dir)
    candidates_root = Path(args.candidates_root)
    results_root = Path(args.results_root)
    fold_dirs = sorted(p for p in folds_dir.glob("fold_*") if p.is_dir())
    if not fold_dirs:
        raise SystemExit(f"ERROR: no fold_* directories in {folds_dir}")

    remaining_arms = 0
    remaining_ticket_instances = 0
    for fit_idx, fold_dir in enumerate(fold_dirs, start=1):
        fold_id = fold_dir.name
        eval_tickets = fold_dir / "eval_repo.jsonl"
        expected_ids, id_errors = _load_ticket_ids(eval_tickets)
        if id_errors or not expected_ids:
            raise SystemExit(
                f"ERROR: cannot load tickets for {fold_id}: {id_errors}")
        candidates = candidates_root / fold_id / "candidates.jsonl"
        if not candidates.is_file():
            raise SystemExit(f"ERROR: missing candidate store: {candidates}")
        candidates_sha = _sha256(candidates)
        fold_results = results_root / args.run_base / fold_id

        done, marker_msg = _fold_marker_check(args, fold_id, candidates)
        if done:
            print(f"[{fit_idx}/{len(fold_dirs)}] {fold_id}: fold complete; skip")
            continue

        _ensure_protocol(fold_results / "stat_protocol.json", fold_id, seeds,
                         args.temperature, write=not args.dry_run)
        schedule_path = fold_results / "stat_schedule.jsonl"
        schedule = _load_schedule(schedule_path)
        proto_order = _protocol_order(seeds)
        expected_sequence = []
        for item in proto_order:
            rep = int(item["rep"])
            seed = int(item["seed"])
            for order_in_pair, arm in enumerate(item["arms"]):
                expected_sequence.append((rep, seed, arm, order_in_pair))

        complete: dict[tuple[int, str], bool] = {}
        reasons_by_arm: dict[tuple[int, str], list[str]] = {}
        for rep, seed, arm, order_in_pair in expected_sequence:
            arm_dir = _arm_dir(fold_results, rep, arm)
            ok, reasons = _arm_complete(
                arm_dir,
                expected_ids=expected_ids,
                config_expectations=config_exp,
                seed=seed,
                model=args.model,
                temperature=args.temperature,
                arm=arm,
                eval_tickets=eval_tickets,
                candidates=candidates,
                candidates_sha=candidates_sha,
                experience_top_k=args.experience_top_k,
            )
            complete[(rep, arm)] = ok
            reasons_by_arm[(rep, arm)] = reasons
            event = schedule.get((rep, arm))
            if ok and event is None:
                raise SystemExit(
                    f"ERROR: {fold_id} {arm} rep{rep} is complete but has no "
                    "schedule event; refusing to invent schedule timestamps")
            if not ok and event is not None:
                raise SystemExit(
                    f"ERROR: {fold_id} {arm} rep{rep} has a schedule event but "
                    f"is incomplete: {reasons[:3]}")
            if event is not None:
                expected_event = {
                    "fold_id": fold_id,
                    "rep": rep,
                    "seed": seed,
                    "arm": arm,
                    "order_in_pair": order_in_pair,
                    "temperature": float(args.temperature),
                }
                for key, value in expected_event.items():
                    if event.get(key) != value:
                        raise SystemExit(
                            f"ERROR: {fold_id} schedule mismatch for {key}: "
                            f"{event.get(key)!r} != {value!r}")

        missing = [
            (rep, seed, arm, order_in_pair)
            for rep, seed, arm, order_in_pair in expected_sequence
            if not complete[(rep, arm)]
        ]
        done_arms = len(expected_sequence) - len(missing)
        remaining_arms += len(missing)
        remaining_ticket_instances += len(missing) * len(expected_ids)
        print(
            f"[{fit_idx}/{len(fold_dirs)}] {fold_id}: incomplete "
            f"({done_arms}/{len(expected_sequence)} arms complete); "
            f"remaining={[(arm, f'rep{rep}') for rep, _, arm, _ in missing]}")
        for rep, _, arm, _ in missing:
            arm_dir = _arm_dir(fold_results, rep, arm)
            if arm_dir.exists():
                print(
                    f"    {arm} rep{rep}: existing incomplete artifact "
                    f"({len(list((arm_dir / 'results.jsonl').read_text().splitlines())) if (arm_dir / 'results.jsonl').is_file() else 0} rows) "
                    "will be quarantined/rerun")

        if args.dry_run:
            continue

        for rep, seed, arm, order_in_pair in missing:
            arm_dir = _arm_dir(fold_results, rep, arm)
            if arm_dir.exists():
                dest = _quarantine(arm_dir, results_root, args.run_base,
                                   fold_id, rep, arm)
                print(f"    quarantined partial arm {arm} rep{rep} -> {dest}")
            started = _iso_now()
            print(
                f"== resume {fold_id} rep={rep} seed={seed} arm={arm} "
                f"order={order_in_pair} temperature={args.temperature}")
            _run_arm(args, fold_id, rep, seed, arm, eval_tickets, candidates)
            finished = _iso_now()
            ok, reasons = _arm_complete(
                arm_dir,
                expected_ids=expected_ids,
                config_expectations=config_exp,
                seed=seed,
                model=args.model,
                temperature=args.temperature,
                arm=arm,
                eval_tickets=eval_tickets,
                candidates=candidates,
                candidates_sha=candidates_sha,
                experience_top_k=args.experience_top_k,
            )
            if not ok:
                raise SystemExit(
                    f"ERROR: resumed arm failed validation: {fold_id} "
                    f"{arm} rep{rep}: {reasons[:5]}")
            _append_schedule(schedule_path, {
                "fold_id": fold_id,
                "rep": rep,
                "seed": seed,
                "arm": arm,
                "order_in_pair": order_in_pair,
                "temperature": float(args.temperature),
                "started_at": started,
                "finished_at": finished,
                "run_dir": _run_dir_str(args.results_root, args.run_base,
                                        fold_id, rep, arm),
            })
            complete[(rep, arm)] = True
            print(f"    completed {fold_id} {arm} rep{rep}")

        if not all(complete.values()):
            raise SystemExit(
                f"ERROR: {fold_id} still incomplete after resume")
        _mark_fold(args, fold_id, candidates)
        print(f"[{fit_idx}/{len(fold_dirs)}] {fold_id}: marked complete")

    if args.dry_run:
        print(
            f"DRY-RUN: remaining arms={remaining_arms}, "
            f"remaining ticket-arm runs={remaining_ticket_instances}")
    else:
        print(
            f"RESUME COMPLETE: remaining arms run={remaining_arms}, "
            f"ticket-arm runs={remaining_ticket_instances}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
