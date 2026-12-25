#!/usr/bin/env python
"""Zero-GPU probe of S0 route hooks on the frozen 386-ticket seen pool.

Measures, against the frozen v3-expansion A0 baseline rows and the local
repositories:

1. Shape eligibility for the three route hooks:
   - gap_fill: a baseline gap has no whitelisted tool yet;
   - pre_abstain: baseline status=="abstain" with zero prior tool calls;
   - pre_resolution: accepted with no gaps and zero prior tool calls, with at
     least one null applicable crypto field.
2. Generic hook mechanics: synthesize one safe read-only probe route per
   eligible ticket, compile/apply it through the real
   ``apply_experience_tool_routes`` path, run it through the real ``Toolbox``
   on the local repository, and record whether usable evidence is returned.
3. Candidate-driven triggers: replay all available route assets (B2 first-run
   assets and the 19 LORO v2 fold candidate stores) against the 386 baseline
   shapes using strict and two_stage retrieval, under the real S0 hook rules
   (fill_missing, fallback, allow_pre_abstain, allow_pre_resolution).
"""
from __future__ import annotations

import copy
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.experience import (  # noqa: E402
    ALLOWED_GAP_FIELDS,
    ALLOWED_TOOLS,
    apply_experience_tool_routes,
    make_asset,
    retrieve_assets,
    ticket_features,
)
from m2agent.experience_evolution import (  # noqa: E402
    aggregate_metrics,
    score_row,
)
from m2agent.s0 import _field_applicable  # noqa: E402
from m2agent.tools import Toolbox  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SERVER = Path(__file__).resolve().parents[1]
BATCH = SERVER / "data/rsi_batches/seen_expansion_386.jsonl"
TICKETS_J = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_tickets.jsonl"
LABELS_J = ROOT / "data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_labels.jsonl"
RESULTS = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
CONFIG = SERVER / "data/w5_candidate_configs/u2_2_crypto_fix_v3_1_expansion_v1.json"
B2_ASSETS = SERVER / "data/experience/b2_teacher_v1/b2_first_run_v1_assets.jsonl"
LORO_CAND_ROOT = SERVER / "data/experience/loro_seen_expansion_v2"
OUT = ROOT / "data-module/expansion/seen_expansion_pool_v1/runtime_hook_probe_386.json"
REPO_ROOTS = [
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注A/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注B/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/RSI/repos"),
]
NO_RESULT = {
    "(definition not found)", "(no call sites)", "(config key not found)",
    "(no hits)", "(no knowledge hits)",
}
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def find_repo(ticket: dict) -> Path | None:
    for root in REPO_ROOTS:
        cand = root / str(ticket.get("repo_id") or "")
        rel = str(ticket.get("file") or "")
        if cand.is_dir() and (cand / rel).is_file():
            return cand
    return None


def missing_tool_gaps(row: dict) -> list[dict]:
    gaps = []
    for gap in row.get("gaps") or []:
        if not isinstance(gap, dict):
            continue
        tool = gap.get("tool")
        if not tool or tool not in ALLOWED_TOOLS:
            gaps.append(gap)
    return gaps


def null_applicable_fields(row: dict) -> list[str]:
    fact = row.get("fact") or {}
    primitive = fact.get("primitive")
    out = []
    for field in CRYPTO_FIELDS:
        if fact.get(field) is not None:
            continue
        if field == "primitive" or _field_applicable(
                field, primitive, schema_profile="expansion-v1"):
            out.append(field)
    return out


def bucket_for(row: dict, ticket: dict, label: dict) -> str:
    score = score_row(row, ticket, label)
    if score["resolved"] and not score["complete"]:
        return "over"
    if not score["resolved"] and score["complete"]:
        return "under"
    if score["resolved"] and not score["complete"]:
        return "over"
    if score["resolved"]:
        if not score["crypto_ok"]:
            return "crypto_error"
        if not score["usage_ok"]:
            return "usage_error"
        return "correct"
    return "insufficient_ok"


def route_field(asset: dict) -> str:
    action = asset.get("action") or {}
    when_gap = action.get("when_gap")
    if isinstance(when_gap, list):
        return str(when_gap[0]) if when_gap else ""
    return str(when_gap or "")


def execute_route(asset: dict, ticket: dict, gap_field: str,
                  repo: Path | None) -> dict:
    """Apply one route to a synthetic gap and execute it through Toolbox."""
    gap = {"field": gap_field, "tool": None, "args": {}}
    try:
        applied = apply_experience_tool_routes(
            [gap], [asset], ticket, only_missing=True)
    except Exception as exc:  # pragma: no cover - defensive audit
        return {"status": "apply_error", "error": str(exc)[:200]}
    if not applied:
        return {"status": "compile_reject", "tool": None, "args": {}}
    tool = gap.get("tool")
    args = gap.get("args") or {}
    if repo is None:
        return {"status": "missing_repo", "tool": tool, "args": args}
    box = Toolbox(repo, max_calls=1)
    try:
        observation = box.call(tool, args)
    except Exception as exc:
        return {"status": "tool_error", "tool": tool, "args": args,
                "error": str(exc)[:200]}
    text = str(observation or "").strip()
    if not text or text in NO_RESULT:
        return {"status": "no_result", "tool": tool, "args": args}
    return {"status": "evidence", "tool": tool, "args": args,
            "chars": len(text)}


def probe_asset_for(ticket: dict, field: str, *, pre_flag: str | None = None) -> dict:
    action: dict = {
        "tool": "inspect_code_window" if field == "usage" else "trace_symbol_def",
        "when_gap": field,
        "expected_support": [field],
        "args_template": {},
    }
    if action["tool"] == "inspect_code_window":
        action["args_template"] = {
            "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20}
    else:
        action["args_template"] = {
            "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}"}
    if pre_flag:
        action[pre_flag] = True
    return make_asset(
        asset_type="tool_route",
        title="probe route",
        when={"language": str(ticket.get("language") or "unknown")},
        action=action,
        provenance={"source": "runtime_hook_probe"},
    )


def candidate_trigger(asset: dict, ticket: dict, row: dict,
                      bucket: str, repo: Path | None) -> list[dict]:
    """Return hook events this asset would trigger on the baseline shape."""
    action = asset.get("action") or {}
    field = route_field(asset)
    if field not in ALLOWED_GAP_FIELDS:
        return []
    events: list[dict] = []
    gaps = [g for g in (row.get("gaps") or []) if isinstance(g, dict)]
    tc = int(row.get("tool_calls") or 0)
    rounds = int(row.get("rounds") or 0)
    max_rounds = 3

    # Gap-loop routes: fill_missing when the gap has no valid tool, and
    # fallback when the gap already has a valid model-selected tool.
    matched_gaps = [g for g in gaps if str(g.get("field") or "") == field]
    if matched_gaps:
        model_tool = matched_gaps[0].get("tool")
        phase = ("fill_missing"
                 if not model_tool or model_tool not in ALLOWED_TOOLS
                 else "fallback")
        gap = copy.deepcopy(matched_gaps[0])
        gap["tool"] = None if phase == "fill_missing" else gap.get("tool")
        gap["args"] = {}
        applied = apply_experience_tool_routes([gap], [asset], ticket, only_missing=True)
        if applied:
            tool = gap.get("tool")
            args = gap.get("args") or {}
            if repo is None:
                result = {"status": "missing_repo"}
            else:
                box = Toolbox(repo, max_calls=1)
                try:
                    obs = box.call(tool, args)
                    text = str(obs or "").strip()
                    result = {"status": ("no_result" if not text or text in NO_RESULT
                                         else "evidence")}
                except Exception as exc:
                    result = {"status": "tool_error", "error": str(exc)[:120]}
            events.append({"hook": phase, "field": field,
                           "ticket_id": ticket["ticket_id"],
                           "bucket": bucket, **result})

    # Pre-resolution route (accepted, no gaps, no prior tools).
    if (action.get("allow_pre_resolution") and row.get("status") != "abstain"
            and tc == 0 and not gaps and rounds < max_rounds):
        fact = row.get("fact") or {}
        primitive = fact.get("primitive")
        if (field in CRYPTO_FIELDS and fact.get(field) is None
                and (field == "primitive" or _field_applicable(
                    field, primitive, schema_profile="expansion-v1"))):
            result = execute_route(asset, ticket, field, repo)
            events.append({"hook": "pre_resolution", "field": field,
                           "ticket_id": ticket["ticket_id"],
                           "bucket": bucket, **result})

    # Pre-abstain route (abstain, no gaps, no prior tools).
    if (action.get("allow_pre_abstain") and row.get("status") == "abstain"
            and tc == 0 and rounds < max_rounds
            and field in (set(CRYPTO_FIELDS) | {"usage"})):
        result = execute_route(asset, ticket, field, repo)
        events.append({"hook": "pre_abstain", "field": field,
                       "ticket_id": ticket["ticket_id"],
                       "bucket": bucket, **result})
    return events


def main() -> int:
    tickets = {t["ticket_id"]: t for t in load_jsonl(TICKETS_J)}
    labels = {l["ticket_id"]: l for l in load_jsonl(LABELS_J)}
    rows = {r["ticket_id"]: r for r in load_jsonl(RESULTS)}
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    max_rounds = int(((config.get("config") or {}).get("S0") or {}).get("max_rounds") or 3)
    print(f"tickets={len(tickets)} rows={len(rows)} max_rounds={max_rounds}")

    repos: dict[str, Path | None] = {}
    missing_repo: list[str] = []
    for tid, ticket in tickets.items():
        repo = find_repo(ticket)
        repos[tid] = repo
        if repo is None:
            missing_repo.append(tid)
    print(f"missing_repo={len(missing_repo)}")

    shapes: dict[str, dict] = {}
    shape_counts = Counter()
    generic_counts = Counter()
    generic_evidence = Counter()
    shape_bucket = defaultdict(Counter)
    for tid, ticket in tickets.items():
        row = rows.get(tid) or {}
        bucket = bucket_for(row, ticket, labels[tid])
        gaps = [g for g in (row.get("gaps") or []) if isinstance(g, dict)]
        missing = missing_tool_gaps(row)
        tc = int(row.get("tool_calls") or 0)
        rounds = int(row.get("rounds") or 0)
        abstain_eligible = row.get("status") == "abstain" and tc == 0 and rounds < max_rounds
        accepted_eligible = (row.get("status") != "abstain" and tc == 0
                             and not gaps and rounds < max_rounds)
        null_fields = null_applicable_fields(row) if accepted_eligible else []
        pre_resolution_eligible = bool(accepted_eligible and null_fields)
        shape = {
            "bucket": bucket,
            "resolution_status": row.get("resolution_status"),
            "status": row.get("status"),
            "tool_calls": tc,
            "rounds": rounds,
            "gap_fields": [str(g.get("field") or "") for g in gaps],
            "missing_tool_fields": [str(g.get("field") or "") for g in missing],
            "null_applicable_fields": null_fields,
            "gap_fill_eligible": bool(missing),
            "gap_fill_mixed_with_tools": bool(missing and tc > 0),
            "pre_abstain_eligible": bool(abstain_eligible),
            "pre_resolution_eligible": pre_resolution_eligible,
        }
        shapes[tid] = shape
        for key in ("gap_fill_eligible", "pre_abstain_eligible",
                    "pre_resolution_eligible"):
            if shape[key]:
                shape_counts[key] += 1
                shape_bucket[key][bucket] += 1

        repo = repos[tid]
        # Generic mechanics probe per eligible hook.
        if missing:
            field = str(missing[0].get("field") or "primitive")
            asset = probe_asset_for(ticket, field)
            gap = copy.deepcopy(missing[0])
            gap["tool"] = None
            gap["args"] = {}
            applied = apply_experience_tool_routes([gap], [asset], ticket,
                                                   only_missing=True)
            generic_counts["gap_fill_eligible"] += 1
            if applied and repo is not None:
                box = Toolbox(repo, max_calls=1)
                try:
                    obs = box.call(gap.get("tool"), gap.get("args") or {})
                    text = str(obs or "").strip()
                    if text and text not in NO_RESULT:
                        generic_evidence["gap_fill_evidence"] += 1
                except Exception:
                    pass
        if abstain_eligible:
            unresolved = list((ticket.get("candidate") or {}).get("unresolved_slots") or [])
            candidates = [f for f in unresolved if f in set(CRYPTO_FIELDS) | {"usage"}]
            if not candidates:
                candidates = null_applicable_fields(row) or ["mode", "usage"]
            field = candidates[0] if candidates[0] in set(CRYPTO_FIELDS) | {"usage"} else "mode"
            asset = probe_asset_for(ticket, field, pre_flag="allow_pre_abstain")
            generic_counts["pre_abstain_eligible"] += 1
            result = execute_route(asset, ticket, field, repo)
            if result.get("status") == "evidence":
                generic_evidence["pre_abstain_evidence"] += 1
        if pre_resolution_eligible:
            field = null_fields[0]
            asset = probe_asset_for(ticket, field, pre_flag="allow_pre_resolution")
            generic_counts["pre_resolution_eligible"] += 1
            result = execute_route(asset, ticket, field, repo)
            if result.get("status") == "evidence":
                generic_evidence["pre_resolution_evidence"] += 1

    print("\nShape eligibility on 386:")
    for key in ("gap_fill_eligible", "pre_abstain_eligible", "pre_resolution_eligible"):
        print(f"  {key}: {shape_counts[key]}  buckets={dict(shape_bucket[key])}")
    print("  gap_fill_mixed_with_tools:",
          sum(1 for s in shapes.values() if s["gap_fill_mixed_with_tools"]))
    print("Generic hook mechanics (probe route per eligible ticket):")
    print(f"  eligible={dict(generic_counts)} evidence={dict(generic_evidence)}")

    # Candidate-driven replay.
    all_b2 = load_jsonl(B2_ASSETS)
    b2_assets = [a for a in all_b2
                 if a.get("asset_type") == "tool_route"
                 and str(a.get("status") or "candidate") == "candidate"]
    features = {tid: ticket_features(t) for tid, t in tickets.items()}

    def replay_pool(assets: list[dict], pool_tickets: list[str],
                    baseline_rows: dict[str, dict],
                    ticket_bucket: dict[str, str],
                    ) -> dict:
        by_id = {str(a.get("asset_id")): a for a in assets}
        route_assets = [a for a in assets if a.get("asset_type") == "tool_route"]
        retrieved: dict[str, dict[str, set[str]]] = {}
        for tid in pool_tickets:
            retrieved[tid] = {}
            for mode in ("strict", "two_stage"):
                hits = retrieve_assets(
                    assets, features[tid], top_k=8, statuses=("candidate",),
                    retrieval_mode=mode)
                retrieved[tid][mode] = {
                    str(h.get("asset_id")) for h in hits}
        hook_counts = Counter()
        hook_status = defaultdict(Counter)
        hook_buckets = defaultdict(Counter)
        touched = set()
        asset_summary: dict[str, dict] = {}
        for asset in route_assets:
            aid = str(asset.get("asset_id"))
            a_stats = Counter()
            a_hooks = Counter()
            a_status = defaultdict(Counter)
            a_buckets = defaultdict(Counter)
            a_targets = defaultdict(list)
            for tid in pool_tickets:
                hit_strict = aid in retrieved[tid]["strict"]
                hit_two = aid in retrieved[tid]["two_stage"]
                if not (hit_strict or hit_two):
                    continue
                ticket = tickets[tid]
                row = baseline_rows.get(tid) or {}
                bucket = ticket_bucket[tid]
                a_stats["retrieved_strict"] += int(hit_strict)
                a_stats["retrieved_two_stage"] += int(hit_two)
                a_stats[f"hit_{bucket}"] += 1
                events = candidate_trigger(asset, ticket, row, bucket, repos[tid])
                if not events:
                    field = route_field(asset)
                    shape = shapes[tid]
                    if (row.get("status") == "abstain"
                            and int(row.get("tool_calls") or 0) == 0
                            and not (asset.get("action") or {}).get("allow_pre_abstain")):
                        a_stats["unflagged_pre_abstain_opportunity"] += 1
                    elif (field and field not in shape["gap_fields"]
                          and shape["gap_fields"]):
                        a_stats["when_gap_not_in_baseline_gaps"] += 1
                for event in events:
                    hook = event["hook"]
                    status = event.get("status", "applied")
                    touched.add(tid)
                    a_hooks[hook] += 1
                    a_status[hook][status] += 1
                    a_buckets[hook][bucket] += 1
                    a_targets[hook].append(tid)
                    hook_counts[hook] += 1
                    hook_status[hook][status] += 1
                    hook_buckets[hook][bucket] += 1
            asset_summary[aid] = {
                "title": asset.get("title"),
                "when": asset.get("when"),
                "action": {
                    "tool": (asset.get("action") or {}).get("tool"),
                    "when_gap": (asset.get("action") or {}).get("when_gap"),
                    "allow_pre_abstain": bool((asset.get("action") or {}).get("allow_pre_abstain")),
                    "allow_pre_resolution": bool((asset.get("action") or {}).get("allow_pre_resolution")),
                },
                "counts": dict(a_stats),
                "hooks": dict(a_hooks),
                "hook_status": {k: dict(v) for k, v in a_status.items()},
                "hook_buckets": {k: dict(v) for k, v in a_buckets.items()},
                "hook_targets": {k: v[:12] for k, v in a_targets.items()},
            }
        return {
            "assets": len(by_id),
            "route_assets": len(route_assets),
            "pool_tickets": len(pool_tickets),
            "retrieved_tickets": sum(
                1 for tid in pool_tickets
                if retrieved[tid]["strict"] or retrieved[tid]["two_stage"]),
            "hook_events": dict(hook_counts),
            "hook_tickets": len(touched),
            "hook_status": {k: dict(v) for k, v in hook_status.items()},
            "hook_buckets": {k: dict(v) for k, v in hook_buckets.items()},
            "asset_summary": asset_summary,
        }

    cand_report: dict[str, dict] = {}
    # B2 first-run candidates: only the 8 candidate assets, evaluated on the
    # 386 pool rows.
    cand_report["b2_teacher_v1"] = replay_pool(
        b2_assets, list(tickets), rows, {tid: shapes[tid]["bucket"] for tid in tickets})
    print(f"\npool=b2_teacher_v1 (8 candidates on 386): "
          f"hook_events={cand_report['b2_teacher_v1']['hook_events']} "
          f"tickets={cand_report['b2_teacher_v1']['hook_tickets']}")

    # LORO v2: replay each fold's own candidate store on its own held-out
    # repo tickets, using the same-session A0 control rows as the baseline
    # shape (the real fold baseline).
    fold_report: dict[str, dict] = {}
    for fold_dir in sorted(LORO_CAND_ROOT.iterdir()):
        if not fold_dir.is_dir():
            continue
        fold_id = fold_dir.name
        repo = fold_id.split("_", 2)[2] if fold_id.count("_") >= 2 else ""
        assets = load_jsonl(fold_dir / "candidates.jsonl")
        fold_tickets = [tid for tid, t in tickets.items()
                        if str(t.get("repo_id") or "") == repo]
        control_path = (ROOT / "deploy/results/m4_w5_rsi_loro_seen_expansion_v2_27b"
                        / fold_id / "a0_control/rep1/results.jsonl")
        fold_rows = {r["ticket_id"]: r for r in load_jsonl(control_path)}
        bucket_by_tid = {
            tid: bucket_for(fold_rows.get(tid) or {}, tickets[tid], labels[tid])
            for tid in fold_tickets}
        fold_report[fold_id] = replay_pool(
            assets, fold_tickets, fold_rows, bucket_by_tid)
    aggregate = {
        "assets": sum(f["assets"] for f in fold_report.values()),
        "route_assets": sum(f["route_assets"] for f in fold_report.values()),
        "pool_tickets": sum(f["pool_tickets"] for f in fold_report.values()),
        "retrieved_tickets": sum(f["retrieved_tickets"] for f in fold_report.values()),
        "hook_tickets": sum(f["hook_tickets"] for f in fold_report.values()),
        "folds": len(fold_report),
    }
    agg_hooks = Counter()
    agg_status = defaultdict(Counter)
    agg_buckets = defaultdict(Counter)
    for f in fold_report.values():
        agg_hooks.update(f["hook_events"])
        for k, v in f["hook_status"].items():
            agg_status[k].update(v)
        for k, v in f["hook_buckets"].items():
            agg_buckets[k].update(v)
    aggregate["hook_events"] = dict(agg_hooks)
    aggregate["hook_status"] = {k: dict(v) for k, v in agg_status.items()}
    aggregate["hook_buckets"] = {k: dict(v) for k, v in agg_buckets.items()}
    cand_report["loro_v2"] = {"aggregate": aggregate, "folds": fold_report}
    print(f"pool=loro_v2 per-fold: retrieved_tickets={aggregate['retrieved_tickets']}"
          f"/{aggregate['pool_tickets']} route_tickets={aggregate['hook_tickets']}"
          f" hook_events={aggregate['hook_events']}")
    print(f"  hook_status={aggregate['hook_status']}")
    print(f"  hook_buckets={aggregate['hook_buckets']}")

    out = {
        "version": "w5-runtime-hook-probe-386-v1",
        "inputs": {
            "tickets": str(TICKETS_J.relative_to(ROOT)),
            "baseline_rows": str(RESULTS.relative_to(ROOT)),
            "config": str(CONFIG.relative_to(ROOT)),
            "max_rounds": max_rounds,
            "missing_repo": missing_repo,
        },
        "shape_eligibility": {
            "counts": dict(shape_counts),
            "by_bucket": {k: dict(v) for k, v in shape_bucket.items()},
            "gap_fill_mixed_with_tools": sum(
                1 for s in shapes.values() if s["gap_fill_mixed_with_tools"]),
            "generic_probe_mechanics": {
                "eligible": dict(generic_counts),
                "evidence": dict(generic_evidence),
            },
        },
        "candidate_replay": cand_report,
        "tickets": shapes,
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
