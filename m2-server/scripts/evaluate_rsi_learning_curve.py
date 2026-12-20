#!/usr/bin/env python3
"""Evaluate the fixed unseen-dev RSI learning curve and preregistered gates."""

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
    analyze_learning_curve,
    privacy_scan_assets,
    read_jsonl,
    sha256_file,
    stream_jsonl_for_ids,
    unseen_eval_ticket_ids,
)


def _stage_paths(raw: object) -> list[dict]:
    if isinstance(raw, str):
        return [{"results": raw}]
    if not isinstance(raw, list):
        raise SystemExit(f"stage entry must be a path/list, got {type(raw).__name__}")
    out: list[dict] = []
    for item in raw:
        if isinstance(item, str):
            out.append({"results": item})
        elif isinstance(item, dict):
            out.append(dict(item))
        else:
            raise SystemExit("stage item must be a result path or object")
    return out


def _resolve(path_value: str, manifest_path: Path) -> Path:
    path = Path(path_value)
    if not path.is_absolute() and not path.exists():
        candidates = [manifest_path.parent / path, SERVER_ROOT / path]
        path = next((item for item in candidates if item.is_file()), candidates[0])
    if not path.is_file():
        raise SystemExit(f"result file not found: {path}")
    lower = str(path).lower()
    if "heldout" in lower or "test_v1" in lower:
        raise SystemExit(f"refusing sealed evaluation file: {path}")
    return path


def _write_markdown(path: Path, report: dict) -> None:
    lines = [
        "# W5 Recommender-RSI fixed unseen-dev learning curve",
        "",
        f"> Passed all criteria: **{report['passed_all_criteria']}**  ",
        f"> Fixed unseen-dev tickets: {report['unseen_eval_tickets']}",
        "",
        "| stage | repeats | resolved | BS | joint | coverage | crypto | usage | over | L4 FP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, payload in report["stages"].items():
        m = payload["metrics"]
        lines.append(
            f"| {name} | {payload['repeats']} | {m.get('resolved')} | "
            f"{m.get('balanced_sufficiency')} | {m.get('joint_correct_resolved')} | "
            f"{m.get('coverage')} | {m.get('crypto_accuracy')} | "
            f"{m.get('usage_accuracy')} | {m.get('over_resolution')} | {m.get('l4_fp')} |")
    lines += ["", "## Gates", ""]
    for key, value in sorted((report.get("gates") or {}).items()):
        lines.append(f"- `{key}`: {value}")
    lines += ["", "## Repo directions (final vs baseline)", ""]
    for repo, item in sorted((report.get("repos") or {}).items()):
        d = item["delta"]
        lines.append(
            f"- {repo}: BS {d.get('balanced_sufficiency'):+} / "
            f"joint {d.get('joint_correct_resolved'):+} / positive={item['positive']}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--evaluation-manifest", required=True)
    ap.add_argument("--tickets", default="data/tickets_w4_dev.jsonl")
    ap.add_argument("--labels", required=True)
    ap.add_argument("--split-manifest", default="data/experience/w5_rsi_dev_split.json")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", default=None)
    args = ap.parse_args(argv)

    eval_path = Path(args.evaluation_manifest)
    eval_manifest = json.loads(eval_path.read_text(encoding="utf-8"))
    if eval_manifest.get("evaluation_set") != "unseen_eval":
        raise SystemExit("evaluation manifest must set evaluation_set=unseen_eval")
    split_path = Path(args.split_manifest)
    split = json.loads(split_path.read_text(encoding="utf-8"))
    tickets_path = Path(args.tickets)
    labels_path = Path(args.labels)
    tickets = read_jsonl(tickets_path)
    unseen_ids = set(unseen_eval_ticket_ids(tickets, split))
    labels = stream_jsonl_for_ids(labels_path, unseen_ids)

    stages: dict[str, list[list[dict]]] = {}
    result_audit: dict[str, list[dict]] = {}
    stage_seeds: dict[str, list[object]] = {}
    for stage_name, raw_entries in (eval_manifest.get("stages") or {}).items():
        repeats: list[list[dict]] = []
        audits: list[dict] = []
        seeds: list[object] = []
        for entry in _stage_paths(raw_entries):
            path = _resolve(str(entry.get("results") or ""), eval_path)
            digest = sha256_file(path)
            expected_sha = entry.get("sha256")
            if expected_sha and expected_sha != digest:
                raise SystemExit(f"sha256 mismatch for {path}")
            rows = stream_jsonl_for_ids(path, unseen_ids)
            repeats.append(rows)
            audits.append({"path": str(path), "sha256": digest,
                           "unseen_rows": len(rows), "seed": entry.get("seed")})
            seeds.append(entry.get("seed"))
        stages[str(stage_name)] = repeats
        result_audit[str(stage_name)] = audits
        stage_seeds[str(stage_name)] = seeds

    if any(seed is not None for seeds in stage_seeds.values() for seed in seeds):
        missing_seed = sorted(
            name for name, seeds in stage_seeds.items()
            if any(seed is None for seed in seeds))
        if missing_seed:
            raise SystemExit(f"seed metadata missing for stages: {missing_seed}")
        reference = next(iter(stage_seeds.values()))
        mismatched = sorted(name for name, seeds in stage_seeds.items()
                            if seeds != reference)
        if mismatched:
            raise SystemExit(
                f"paired seed order mismatch across stages: {mismatched}; "
                f"reference={reference}")

    curve_stages = tuple(eval_manifest.get("curve_stages") or
                         ("A5_batch1", "A5_batch2", "A5_batch3"))
    report = analyze_learning_curve(
        stages, tickets, labels, split,
        base_stage=str(eval_manifest.get("base_stage") or "A0"),
        final_stage=str(eval_manifest.get("final_stage") or "A5"),
        teacher_stage=str(eval_manifest.get("teacher_stage") or "B3"),
        curve_stages=curve_stages,
    )

    asset_paths = eval_manifest.get("assets") or []
    if isinstance(asset_paths, str):
        asset_paths = [asset_paths]
    asset_scan = {"assets": 0, "valid": True, "errors": {}}
    if asset_paths:
        assets = []
        for raw_path in asset_paths:
            path = Path(str(raw_path))
            if not path.is_absolute() and not path.exists():
                path = eval_path.parent / path
            assets.extend(load_assets(path))
        asset_scan = privacy_scan_assets(assets)
    report["gates"]["asset_privacy_valid"] = bool(asset_scan["valid"])
    report["failed_gates"] = sorted(
        key for key, value in report["gates"].items() if not value)
    report["passed_all_criteria"] = all(report["gates"].values())
    report["asset_privacy"] = asset_scan
    report["inputs"] = {
        "evaluation_manifest": {"path": str(eval_path), "sha256": sha256_file(eval_path)},
        "tickets": {"path": str(tickets_path), "sha256": sha256_file(tickets_path)},
        "labels": {"path": str(labels_path), "sha256": sha256_file(labels_path)},
        "split_manifest": {"path": str(split_path), "sha256": sha256_file(split_path)},
        "results": result_audit,
    }

    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    if args.out_md:
        _write_markdown(Path(args.out_md), report)
    print(json.dumps({
        "passed_all_criteria": report["passed_all_criteria"],
        "failed_gates": report["failed_gates"],
        "stages": {name: payload["metrics"]
                   for name, payload in report["stages"].items()},
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
