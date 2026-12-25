#!/usr/bin/env python
"""Fold-level completion markers for resumable stochastic LORO runs.

The statistical protocol runs every fold as a complete paired block (all
seeds, control and trial, interleaved). If the server is interrupted mid-fold,
the fold is rerun from scratch; completed folds are skipped on resume only when
their protocol metadata, candidate store hash, and per-rep artifacts still
match. This avoids silently mixing old and new runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _seeds(csv: str) -> list[int]:
    return [int(item.strip()) for item in csv.split(",") if item.strip()]


def _candidate_count(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip())


def _nonempty_jsonl(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def _fold_dir(results_root: Path, run_base: str, fold_id: str) -> Path:
    return results_root / run_base / fold_id


def _expected(fold_id: str, seeds: list[int], temperature: float,
              candidates_sha256: str) -> dict[str, Any]:
    return {
        "fold_id": fold_id,
        "seeds": seeds,
        "reps": len(seeds),
        "temperature": float(temperature),
        "candidates_sha256": candidates_sha256,
    }


def _validate_artifacts(fold_dir: Path, expected: dict[str, Any]) -> tuple[bool, str]:
    protocol_path = fold_dir / "stat_protocol.json"
    schedule_path = fold_dir / "stat_schedule.jsonl"
    if not protocol_path.is_file() or not schedule_path.is_file():
        return False, "missing stat_protocol.json or stat_schedule.jsonl"
    try:
        protocol = json.loads(protocol_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"unreadable protocol: {exc}"
    if protocol.get("design") != "paired_interleaved":
        return False, "protocol design mismatch"
    if protocol.get("seeds") != expected["seeds"]:
        return False, "protocol seeds mismatch"
    if int(protocol.get("reps") or 0) != expected["reps"]:
        return False, "protocol reps mismatch"
    try:
        if abs(float(protocol.get("temperature")) - expected["temperature"]) > 1e-9:
            return False, "protocol temperature mismatch"
    except (TypeError, ValueError):
        return False, "protocol temperature missing"
    try:
        events = [json.loads(line) for line in
                  schedule_path.read_text(encoding="utf-8").splitlines()
                  if line.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"unreadable schedule: {exc}"
    if len(events) != 2 * expected["reps"]:
        return False, "schedule event count mismatch"

    for rep in range(1, expected["reps"] + 1):
        for arm_dir in (
            fold_dir / "a0_control" / f"rep{rep}",
            fold_dir / f"rep{rep}",
        ):
            if not _nonempty_jsonl(arm_dir / "results.jsonl"):
                return False, f"missing results for {arm_dir.relative_to(fold_dir)}"
            if not (arm_dir / "summary.json").is_file():
                return False, f"missing summary for {arm_dir.relative_to(fold_dir)}"
    return True, "complete"


def _check(fold_dir: Path, expected: dict[str, Any]) -> tuple[bool, str]:
    marker_path = fold_dir / "fold_complete.json"
    if not marker_path.is_file():
        return False, "no fold_complete.json"
    try:
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"unreadable marker: {exc}"
    if marker.get("version") != "w5-stat-protocol-fold-complete-v1":
        return False, "unsupported marker version"
    for key in ("fold_id", "seeds", "reps", "temperature", "candidates_sha256"):
        if marker.get(key) != expected[key]:
            return False, f"marker mismatch on {key}"
    return _validate_artifacts(fold_dir, expected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "mark"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--results-root", required=True)
        cmd.add_argument("--run-base", required=True)
        cmd.add_argument("--fold-id", required=True)
        cmd.add_argument("--seeds", required=True)
        cmd.add_argument("--temperature", type=float, required=True)
        cmd.add_argument("--candidates", required=True)
    args = parser.parse_args(argv)

    results_root = Path(args.results_root)
    cands = Path(args.candidates)
    if not cands.is_file():
        print(f"candidates file not found: {cands}", file=sys.stderr)
        return 1
    seeds = _seeds(args.seeds)
    expected = _expected(args.fold_id, seeds, args.temperature, _sha256(cands))
    fold_dir = _fold_dir(results_root, args.run_base, args.fold_id)

    if args.command == "check":
        ok, reason = _check(fold_dir, expected)
        print(f"{args.fold_id}: {'complete' if ok else reason}")
        return 0 if ok else 1

    # mark command: validate artifacts before writing the resume marker.
    ok, reason = _validate_artifacts(fold_dir, expected)
    if not ok:
        print(f"cannot mark {args.fold_id}: {reason}", file=sys.stderr)
        return 1
    marker = {
        "version": "w5-stat-protocol-fold-complete-v1",
        **expected,
        "candidate_count": _candidate_count(cands),
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    fold_dir.mkdir(parents=True, exist_ok=True)
    marker_path = fold_dir / "fold_complete.json"
    tmp_path = marker_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(marker, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    tmp_path.replace(marker_path)
    print(f"{args.fold_id}: marked complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
