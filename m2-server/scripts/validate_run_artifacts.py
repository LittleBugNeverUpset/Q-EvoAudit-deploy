#!/usr/bin/env python3
"""Read-only completeness check for W5 S0 experiment run artifacts.

A normal run directory has:

    <run-dir>/rep1/{meta.txt,summary.json,results.jsonl}
    <run-dir>/rep2/{meta.txt,summary.json,results.jsonl}

This script detects the common power-loss / interruption states:
missing reps, truncated or invalid JSONL lines, missing tickets, missing or
invalid summary.json, nonzero summary errors, wrong config/seed, and
non-identical deterministic repeats. In stochastic protocol runs (temperature >
0, independent seeds) use --stochastic: completeness and seed/temperature
metadata are checked, while row-level repeat identity is reported but not
required. It never modifies artifacts.

Exit codes:
    0  complete and consistent
    1  incomplete, truncated, or inconsistent
    2  usage / cannot read requested run directory
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REQUIRED_ROW_FIELDS = ("ticket_id", "repo_id", "status", "resolution_status", "fact")
DEFAULT_REPS = 2


def _preview(text: str, limit: int = 120) -> str:
    text = text.replace("\n", "\\n")
    return text if len(text) <= limit else text[:limit] + "..."


def _resolve_existing_path(value: str | None) -> Path | None:
    if not value:
        return None
    raw = Path(value)
    candidates = [raw] if raw.is_absolute() else [
        Path.cwd() / raw,
        Path(__file__).resolve().parents[1] / raw,
        Path(__file__).resolve().parents[2] / raw,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
    return None


def _paths_refer_to_same(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return not a and not b
    if a.strip() == b.strip():
        return True
    pa = _resolve_existing_path(a)
    pb = _resolve_existing_path(b)
    if pa and pb:
        return pa == pb
    return Path(a).name == Path(b).name


def _load_ticket_ids(path: Path) -> tuple[list[str], list[str]]:
    ids: list[str] = []
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [], [f"cannot read tickets file {path}: {exc}"]
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{path}:{lineno}: invalid JSON: {exc}")
            continue
        tid = obj.get("ticket_id") if isinstance(obj, dict) else None
        if not isinstance(tid, str) or not tid:
            errors.append(f"{path}:{lineno}: missing ticket_id")
            continue
        ids.append(tid)
    dupes = [tid for tid, count in Counter(ids).items() if count > 1]
    if dupes:
        errors.append(f"duplicate ticket_id in tickets file: {dupes[:10]}")
    return ids, errors


def _load_config_expectations(path: Path) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"cannot read config {path}: {exc}"]
    config = raw.get("config") if isinstance(raw, dict) and isinstance(raw.get("config"), dict) else raw
    if not isinstance(config, dict):
        return {}, [f"config {path} is not a JSON object"]
    s3 = config.get("S3") or {}
    return {
        "path": str(path),
        "candidate_id": raw.get("candidate_id") if isinstance(raw, dict) else None,
        "schema_profile": s3.get("schema_profile"),
        "crypto_fix": bool(s3.get("crypto_fix", False)),
        "crypto_fix_rules_version": s3.get("crypto_fix_rules_version"),
    }, errors


def _parse_meta(path: Path) -> tuple[dict[str, str], list[str]]:
    meta: dict[str, str] = {}
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return {}, [f"missing or unreadable {path.name}: {exc}"]
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if ":" not in line:
            errors.append(f"meta.txt:{lineno}: expected 'key: value'")
            continue
        key, value = line.split(":", 1)
        meta[key.strip()] = value.strip()
    return meta, errors


def _validate_rep(
    rep_dir: Path,
    *,
    expected_ids: list[str] | None,
    expected_count: int | None,
    config_expectations: dict[str, Any] | None,
    expected_seed: str | None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "rep": rep_dir.name,
        "path": str(rep_dir),
        "exists": rep_dir.is_dir(),
        "errors": [],
        "warnings": [],
        "rows": 0,
        "expected_rows": expected_count,
        "complete": False,
    }
    errors: list[str] = report["errors"]
    warnings: list[str] = report["warnings"]

    if not rep_dir.is_dir():
        errors.append("repeat directory is missing")
        return report

    meta, meta_errors = _parse_meta(rep_dir / "meta.txt")
    errors.extend(meta_errors)
    report["meta"] = meta
    report["seed"] = meta.get("seed") or None
    report["config"] = meta.get("scaffold_config") or None
    report["model"] = meta.get("model") or None
    if not meta_errors:
        for required in ("model", "tickets", "scaffold_config", "seed", "think"):
            if required not in meta:
                errors.append(f"meta.txt missing key: {required}")
        if expected_seed is not None and meta.get("seed") != str(expected_seed):
            errors.append(f"meta seed {meta.get('seed')!r} != expected {expected_seed!r}")
        if config_expectations and not _paths_refer_to_same(
            meta.get("scaffold_config"), config_expectations.get("path")
        ):
            errors.append(
                f"meta scaffold_config {meta.get('scaffold_config')!r} != "
                f"expected {config_expectations.get('path')!r}"
            )

    results_path = rep_dir / "results.jsonl"
    rows: list[dict[str, Any]] = []
    row_ids: list[str] = []
    invalid_json: list[dict[str, Any]] = []
    row_field_errors: list[str] = []
    rules_versions: Counter[str] = Counter()
    ends_with_newline = False
    blank_lines = 0
    raw_text = ""

    if not results_path.is_file():
        errors.append("results.jsonl is missing")
    else:
        try:
            raw_bytes = results_path.read_bytes()
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            ends_with_newline = bool(raw_bytes.endswith(b"\n"))
            file_size = len(raw_bytes)
        except OSError as exc:
            errors.append(f"cannot read results.jsonl: {exc}")
            raw_bytes = b""
            file_size = 0
        report["results_bytes"] = file_size
        report["ends_with_newline"] = ends_with_newline
        lines = raw_text.splitlines()
        for lineno, line in enumerate(lines, start=1):
            if not line.strip():
                blank_lines += 1
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                invalid_json.append({
                    "line": lineno,
                    "error": str(exc),
                    "preview": _preview(line),
                })
                continue
            if not isinstance(obj, dict):
                row_field_errors.append(f"line {lineno}: row is not a JSON object")
                continue
            missing_fields = [f for f in REQUIRED_ROW_FIELDS if f not in obj]
            if missing_fields:
                row_field_errors.append(
                    f"line {lineno}: missing required fields {missing_fields}"
                )
            tid = obj.get("ticket_id")
            if not isinstance(tid, str) or not tid:
                row_field_errors.append(f"line {lineno}: missing string ticket_id")
            else:
                row_ids.append(tid)
            rows.append(obj)
            audit = obj.get("crypto_fix_audit")
            if isinstance(audit, dict) and audit.get("rules_version"):
                rules_versions[str(audit["rules_version"])] += 1
            elif config_expectations and config_expectations.get("crypto_fix"):
                rules_versions["<missing>"] += 1

    report["rows"] = len(rows)
    report["row_ids"] = row_ids
    report["rows_data"] = rows
    report["invalid_json"] = invalid_json
    report["row_field_errors"] = row_field_errors
    report["blank_lines"] = blank_lines
    report["rules_versions"] = dict(rules_versions)

    if invalid_json:
        first = invalid_json[0]
        errors.append(
            f"results.jsonl has {len(invalid_json)} invalid JSON line(s); "
            f"first at line {first['line']}: {first['error']}"
        )
    if row_field_errors:
        errors.append(f"results.jsonl has {len(row_field_errors)} row schema issue(s)")
    if blank_lines:
        warnings.append(f"results.jsonl contains {blank_lines} blank line(s)")
    if rows and not ends_with_newline:
        errors.append("results.jsonl does not end with a newline (likely truncated write)")

    duplicate_ids = [tid for tid, count in Counter(row_ids).items() if count > 1]
    if duplicate_ids:
        errors.append(f"results.jsonl has duplicate ticket_id(s): {duplicate_ids[:10]}")

    missing_ids: list[str] = []
    extra_ids: list[str] = []
    is_prefix = False
    if expected_ids is not None:
        expected_set = set(expected_ids)
        seen_set = set(row_ids)
        missing_ids = [tid for tid in expected_ids if tid not in seen_set]
        extra_ids = [tid for tid in row_ids if tid not in expected_set]
        is_prefix = row_ids == expected_ids[: len(row_ids)]
        report["expected_rows"] = len(expected_ids)
        if len(row_ids) < len(expected_ids):
            errors.append(
                f"results.jsonl has {len(row_ids)}/{len(expected_ids)} tickets "
                f"({len(missing_ids)} missing)"
            )
        elif len(row_ids) > len(expected_ids):
            errors.append(
                f"results.jsonl has {len(row_ids)} rows, more than {len(expected_ids)} tickets"
            )
        if missing_ids:
            errors.append(f"missing ticket(s): {missing_ids[:10]}")
        if extra_ids:
            errors.append(f"unexpected ticket(s): {extra_ids[:10]}")
        if row_ids and not is_prefix:
            expected_prefix = expected_ids[: len(row_ids)]
            first_diff = next(
                (i for i, (a, b) in enumerate(zip(row_ids, expected_prefix)) if a != b),
                None,
            )
            errors.append(
                "row order does not follow tickets file"
                + (f" (first mismatch at row {first_diff + 1})" if first_diff is not None else "")
            )
    elif expected_count is not None and len(rows) != expected_count:
        errors.append(f"results.jsonl has {len(rows)}/{expected_count} rows")
    report["missing_ticket_ids"] = missing_ids
    report["extra_ticket_ids"] = extra_ids
    report["rows_are_ticket_file_prefix"] = is_prefix

    if config_expectations and config_expectations.get("crypto_fix"):
        expected_rules = config_expectations.get("crypto_fix_rules_version")
        if expected_rules:
            got = set(rules_versions)
            if got != {expected_rules}:
                errors.append(
                    f"crypto_fix_audit.rules_version expected {expected_rules!r} "
                    f"for all rows, got {dict(rules_versions)}"
                )

    summary_path = rep_dir / "summary.json"
    summary: dict[str, Any] | None = None
    if not summary_path.is_file():
        errors.append("summary.json is missing (run likely stopped before final summary)")
    else:
        try:
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                summary = loaded
            else:
                errors.append("summary.json is not a JSON object")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"summary.json is invalid/incomplete: {exc}")
    report["summary_present"] = summary is not None
    report["summary"] = summary

    if summary is not None:
        if expected_count is not None and summary.get("tickets") != expected_count:
            errors.append(
                f"summary tickets={summary.get('tickets')!r} != expected {expected_count}"
            )
        if summary.get("errors"):
            errors.append(f"summary reports {len(summary['errors'])} error(s): {summary['errors'][:3]}")
        if meta.get("seed") and str(summary.get("seed")) != meta.get("seed"):
            errors.append(
                f"summary seed {summary.get('seed')!r} != meta seed {meta.get('seed')!r}"
            )
        if config_expectations and not _paths_refer_to_same(
            summary.get("scaffold_config"), config_expectations.get("path")
        ):
            errors.append(
                f"summary scaffold_config {summary.get('scaffold_config')!r} != "
                f"expected {config_expectations.get('path')!r}"
            )
        if summary.get("scaffold_config") and meta.get("scaffold_config"):
            if not _paths_refer_to_same(
                summary.get("scaffold_config"), meta.get("scaffold_config")
            ):
                errors.append(
                    f"summary scaffold_config {summary.get('scaffold_config')!r} != "
                    f"meta scaffold_config {meta.get('scaffold_config')!r}"
                )
        actual_outcomes = Counter(str(row.get("status")) for row in rows)
        summary_outcomes = summary.get("outcomes")
        if isinstance(summary_outcomes, dict):
            expected_outcomes = Counter({str(k): int(v) for k, v in summary_outcomes.items()})
            if actual_outcomes != expected_outcomes:
                errors.append(
                    f"summary outcomes {dict(summary_outcomes)} != results "
                    f"{dict(actual_outcomes)}"
                )
        actual_resolutions = Counter(str(row.get("resolution_status")) for row in rows)
        summary_resolutions = summary.get("resolution_status")
        if isinstance(summary_resolutions, dict):
            expected_resolutions = Counter({
                str(k): int(v) for k, v in summary_resolutions.items()
            })
            if actual_resolutions != expected_resolutions:
                errors.append(
                    f"summary resolution_status {dict(summary_resolutions)} != results "
                    f"{dict(actual_resolutions)}"
                )

    report["complete"] = not errors
    return report


def _strip_large_fields(report: dict[str, Any]) -> dict[str, Any]:
    out = dict(report)
    out.pop("rows_data", None)
    out.pop("row_ids", None)
    if isinstance(out.get("summary"), dict):
        summary = out["summary"]
        out["summary"] = {
            k: summary.get(k)
            for k in (
                "tickets",
                "outcomes",
                "resolution_status",
                "errors",
                "seed",
                "temperature",
                "scaffold_config",
                "elapsed_s",
            )
            if k in summary
        }
    return out


def _print_human(summary: dict[str, Any]) -> None:
    print(f"Run: {summary['run_dir']}")
    print(f"Tickets: {summary['tickets_path']} ({summary['expected_tickets']})")
    print(f"Expected reps: {summary['expected_reps']}")
    if summary.get("config_path"):
        print(f"Expected config: {summary['config_path']}")
    print()

    for rep in summary["reps"]:
        status = "COMPLETE" if rep["complete"] else "INCOMPLETE"
        print(f"[{rep['rep']}] {status}")
        if not rep["exists"]:
            print("  directory missing")
            print()
            continue
        meta = rep.get("meta") or {}
        print(
            f"  meta: seed={meta.get('seed', '?')} think={meta.get('think', '?')} "
            f"config={meta.get('scaffold_config', '?')}"
        )
        print(
            f"  model={meta.get('model', '?')}"
        )
        print(
            f"  results.jsonl: {rep.get('rows', 0)}/{rep.get('expected_rows', '?')} rows; "
            f"invalid_json={len(rep.get('invalid_json', []))}; "
            f"ends_with_newline={rep.get('ends_with_newline', False)}; "
            f"bytes={rep.get('results_bytes', 0)}"
        )
        if rep.get("invalid_json"):
            first = rep["invalid_json"][0]
            print(f"  first invalid line: {first['line']}: {first['error']}")
            print(f"    preview: {first['preview']}")
        if rep.get("rules_versions"):
            print(f"  crypto rules versions: {rep['rules_versions']}")
        print(f"  summary.json: {'present' if rep.get('summary_present') else 'MISSING'}")
        if rep.get("missing_ticket_ids"):
            sample = rep["missing_ticket_ids"][:5]
            print(f"  missing tickets: {len(rep['missing_ticket_ids'])} (e.g. {sample})")
        for err in rep.get("errors", []):
            if err not in (
                f"results.jsonl has {rep.get('rows')}/{rep.get('expected_rows')} tickets "
                f"({len(rep.get('missing_ticket_ids', []))} missing)"
            ):
                print(f"  ERROR: {err}")
        print()

    print(f"Overall: {summary['status']}")
    print(f"Protocol mode: {summary.get('protocol_mode', 'deterministic_identity')}")
    if summary.get("reps_identical") is not None:
        print(f"Repeats byte/row identical: {summary['reps_identical']}")
    if summary.get("error"):
        for item in summary["error"]:
            print(f"ERROR: {item}")
    if summary["status"] == "COMPLETE":
        print("All expected repeats are present, complete, and consistent.")
    else:
        print("Run is NOT verified complete. Inspect the messages above before rerunning.")


def validate_run(
    run_dir: Path,
    *,
    tickets_path: Path | None = None,
    config_path: Path | None = None,
    expected_reps: int = DEFAULT_REPS,
    expected_seeds: list[str] | None = None,
    expected_count: int | None = None,
    stochastic: bool = False,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "run_dir": str(run_dir),
        "expected_reps": expected_reps,
        "protocol_mode": "stochastic" if stochastic else "deterministic_identity",
        "tickets_path": None,
        "expected_tickets": expected_count,
        "config_path": None,
        "reps": [],
        "status": "INCOMPLETE",
        "error": [],
    }
    errors: list[str] = result["error"]

    if not run_dir.is_dir():
        errors.append(f"run directory not found: {run_dir}")
        return result

    config_expectations: dict[str, Any] | None = None
    if config_path is not None:
        config_expectations, cfg_errors = _load_config_expectations(config_path)
        errors.extend(cfg_errors)
        if config_expectations:
            result["config_path"] = config_expectations.get("path")

    # Resolve tickets from CLI first, otherwise from the first available meta.txt.
    first_meta: dict[str, str] | None = None
    for idx in range(1, expected_reps + 1):
        meta_candidate, _ = _parse_meta(run_dir / f"rep{idx}" / "meta.txt")
        if meta_candidate:
            first_meta = meta_candidate
            break
    tickets_arg = str(tickets_path) if tickets_path is not None else None
    if tickets_arg is None and first_meta:
        tickets_arg = first_meta.get("tickets")
    resolved_tickets = _resolve_existing_path(tickets_arg)

    expected_ids: list[str] | None = None
    if resolved_tickets is not None:
        expected_ids, ticket_errors = _load_ticket_ids(resolved_tickets)
        errors.extend(ticket_errors)
        if expected_ids:
            result["tickets_path"] = str(resolved_tickets)
            result["expected_tickets"] = len(expected_ids)
            expected_count = len(expected_ids)
        else:
            errors.append("tickets file has no readable ticket_id entries")
    elif tickets_arg:
        errors.append(f"tickets file not found: {tickets_arg}")
    elif expected_count is None:
        errors.append("cannot determine expected ticket count (no meta.txt and no --tickets)")

    if expected_seeds is not None and len(expected_seeds) != expected_reps:
        errors.append(
            f"--seeds count ({len(expected_seeds)}) must equal expected reps ({expected_reps})"
        )
    seeds = expected_seeds or [None] * expected_reps
    if expected_seeds is not None and len(set(expected_seeds)) != len(expected_seeds):
        errors.append("--seeds contains duplicate values")

    rep_reports: list[dict[str, Any]] = []
    for idx in range(1, expected_reps + 1):
        rep_dir = run_dir / f"rep{idx}"
        rep_report = _validate_rep(
            rep_dir,
            expected_ids=expected_ids,
            expected_count=expected_count,
            config_expectations=config_expectations,
            expected_seed=seeds[idx - 1],
        )
        rep_reports.append(rep_report)
    result["reps"] = rep_reports

    # Use summary ticket count as a fallback if no tickets file was available.
    if expected_count is None:
        counts = {
            r["summary"].get("tickets")
            for r in rep_reports
            if isinstance(r.get("summary"), dict) and r["summary"].get("tickets") is not None
        }
        if len(counts) == 1:
            expected_count = int(next(iter(counts)))
            result["expected_tickets"] = expected_count

    # Check distinct seeds across reps when present.
    actual_seeds = [r.get("seed") for r in rep_reports if r.get("seed") is not None]
    if actual_seeds and len(actual_seeds) != len(set(actual_seeds)):
        errors.append(f"duplicate rep seeds in meta.txt: {actual_seeds}")
    if expected_seeds and actual_seeds:
        if actual_seeds != expected_seeds:
            errors.append(f"rep seeds {actual_seeds} != expected {expected_seeds}")

    # Deterministic repeats must agree row-for-row when both are complete.
    if len(rep_reports) >= 2 and all(r["complete"] for r in rep_reports):
        base_rows = rep_reports[0].get("rows_data", [])
        identical = True
        for other in rep_reports[1:]:
            if other.get("rows_data", []) != base_rows:
                identical = False
                break
        result["reps_identical"] = identical
        if not identical:
            diff_tickets: list[str] = []
            for idx in range(max(len(r.get("rows_data", [])) for r in rep_reports)):
                row_values = [
                    r.get("rows_data", [])[idx]
                    if idx < len(r.get("rows_data", [])) else None
                    for r in rep_reports
                ]
                if any(v != row_values[0] for v in row_values[1:]):
                    tid = (
                        row_values[0].get("ticket_id")
                        if isinstance(row_values[0], dict) else None
                    ) or f"row_{idx + 1}"
                    diff_tickets.append(str(tid))
            result["rep_diff_ticket_ids"] = diff_tickets[:50]
            if not stochastic:
                errors.append(
                    f"repeats are not row-identical; differing tickets: {diff_tickets[:10]}"
                )
    else:
        result["reps_identical"] = None

    if stochastic:
        if len(rep_reports) < 3:
            errors.append("stochastic protocol requires at least 3 repeats")
        temperatures: list[float] = []
        for rep_report in rep_reports:
            raw_temp = (rep_report.get("meta") or {}).get("temperature")
            if raw_temp in (None, "", "none"):
                raw_temp = (rep_report.get("summary") or {}).get("temperature")
            try:
                temperatures.append(float(raw_temp))
            except (TypeError, ValueError):
                errors.append(
                    f"{rep_report.get('rep')} missing stochastic temperature metadata"
                )
        if temperatures and any(t <= 0.0 for t in temperatures):
            errors.append(
                f"stochastic protocol requires temperature > 0; got {temperatures}"
            )
        if temperatures and len({round(t, 9) for t in temperatures}) > 1:
            errors.append(f"temperature differs across repeats: {temperatures}")
        if len(actual_seeds) != len(rep_reports):
            errors.append("stochastic protocol requires a seed in every repeat")

    result["status"] = "COMPLETE" if not errors and all(r["complete"] for r in rep_reports) else "INCOMPLETE"
    # Remove large row payloads after comparison.
    result["reps"] = [_strip_large_fields(r) for r in rep_reports]
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate completeness of W5 S0 run artifacts (read-only)."
    )
    parser.add_argument(
        "run",
        help="run directory path, or a run basename under ../results",
    )
    parser.add_argument("--tickets", default=None, help="ticket JSONL (default: from meta.txt)")
    parser.add_argument("--config", default=None, help="expected scaffold config JSON")
    parser.add_argument("--reps", type=int, default=DEFAULT_REPS, help="expected repeat count")
    parser.add_argument(
        "--seeds",
        default=None,
        help="comma-separated expected seeds, e.g. 11,22 (default: any distinct seeds)",
    )
    parser.add_argument(
        "--expected-count",
        type=int,
        default=None,
        help="expected ticket count if tickets file is unavailable",
    )
    parser.add_argument("--stochastic", action="store_true",
                        help="stochastic paired protocol: allow differing rows across seeds")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args(argv)

    if args.reps < 1:
        parser.error("--reps must be >= 1")
    if args.expected_count is not None and args.expected_count < 0:
        parser.error("--expected-count must be >= 0")

    run_arg = Path(args.run)
    run_dir = run_arg
    if not run_dir.is_dir() and not run_arg.is_absolute():
        candidate = Path(__file__).resolve().parents[2] / "results" / run_arg
        if candidate.is_dir():
            run_dir = candidate
        else:
            local_candidate = Path.cwd().parent / "results" / run_arg
            if local_candidate.is_dir():
                run_dir = local_candidate
    run_dir = run_dir.resolve() if run_dir.exists() else run_dir

    tickets_path = Path(args.tickets) if args.tickets else None
    if tickets_path is not None and not tickets_path.is_absolute() and not tickets_path.exists():
        resolved = _resolve_existing_path(args.tickets)
        if resolved is not None:
            tickets_path = resolved
    config_path = Path(args.config) if args.config else None
    if config_path is not None and not config_path.is_absolute() and not config_path.exists():
        resolved = _resolve_existing_path(args.config)
        if resolved is not None:
            config_path = resolved

    expected_seeds = None
    if args.seeds:
        expected_seeds = [s.strip() for s in args.seeds.split(",") if s.strip()]

    report = validate_run(
        run_dir,
        tickets_path=tickets_path,
        config_path=config_path,
        expected_reps=args.reps,
        expected_seeds=expected_seeds,
        expected_count=args.expected_count,
        stochastic=args.stochastic,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human(report)
    return 0 if report["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
