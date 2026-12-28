"""CLI for the S0 minimal evidence-induction loop.

Example:
    python -m m2agent.s0_cli --tickets data/tickets_w4_dev.jsonl \
      --repo-root repos --out ../results/s0_smoke/results.jsonl \
      --model qwen2.5-coder:14b --backend ollama --limit 10
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

from .knowledge import ALLOWED_KINDS, KnowledgeBase, KnowledgeError
from .models import DeepSeekModel, ModelError, OllamaModel, OpenAICompatModel
from .crypto_fix import (
    CRYPTO_FIX_RULES_VERSION,
    SUPPORTED_CRYPTO_FIX_RULES_VERSIONS,
    finalize_result_with_crypto_fix,
)
from .experience import load_assets, retrieve_assets, ticket_features
from .s0 import (
    S0_AGENT_VERSION,
    S0_AGENT_VERSION_EXPANSION,
    S0_EXPERIENCE_HINT_DELIVERY,
    S0_OUTPUT_SCHEMA,
    SUPPORTED_SCHEMA_PROFILES,
    run_s0,
    RepoMap,
    system_prompt_for_profile,
)
from .usage_evidence import USAGE_EVIDENCE_RULES_VERSION


def _load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _kb_hit_count(result) -> int:
    """Knowledge hints live on S0Result.knowledge_hints since R4."""
    return len(getattr(result, "knowledge_hints", []) or [])


def _load_scaffold_config(path: str | Path) -> dict:
    """Accept both a bare config and an exported candidate wrapper."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("config"), dict):
        return raw["config"]
    return raw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="S0 minimal evidence-induction loop")
    ap.add_argument("--tickets", required=True)
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--backend", choices=["ollama", "openai", "deepseek"], default="ollama")
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--constructor-model", default=None,
                    help="optional 7B model for evidence summaries; default deterministic")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-rounds", type=int, default=None)
    ap.add_argument("--max-tool-calls", type=int, default=None)
    ap.add_argument("--max-tasks-per-round", type=int, default=None)
    ap.add_argument("--scaffold-config", default=None,
                    help="resolved scaffold JSON; S0/S2 keys configure the loop")
    ap.add_argument("--num-ctx", type=int, default=8192,
                    help="Ollama context window (num_ctx)")
    ap.add_argument("--max-tokens", type=int, default=4096,
                    help="max generated tokens (num_predict)")
    ap.add_argument("--think", choices=["auto", "true", "false"], default="auto",
                    help="Ollama thinking mode; false for strict JSON")
    ap.add_argument("--seed", type=int, default=None,
                    help="optional fixed Ollama inference seed for reproducible repeats")
    ap.add_argument("--temperature", type=float, default=None,
                    help="inference temperature; 0.0 is the deterministic W5 default")
    ap.add_argument("--experience-assets", default=None,
                    help="optional JSONL experience-asset store for structural hints")
    ap.add_argument("--experience-top-k", type=int, default=3,
                    help="maximum retrieved experience assets per ticket")
    ap.add_argument("--experience-include-candidates",
                    action=argparse.BooleanOptionalAction, default=False,
                    help="explicitly allow candidate-status assets during a trial run")
    ap.add_argument("--experience-retrieval-mode",
                    choices=["strict", "two_stage", "two_stage_exact_language"],
                    default=None,
                    help="asset recall mode: strict exact triggers, broad two-stage, "
                         "or two-stage with exact language for all asset types")
    ap.add_argument("--experience-route-policy",
                    choices=["legacy", "p0_guard_v1"], default=None,
                    help="runtime tool_route policy: legacy hooks or P0 guarded hooks")
    ap.add_argument("--forced-diagnostic-tool",
                    choices=["none", "trace_symbol_def", "inspect_code_window"],
                    default="none",
                    help="diagnostic-only: force one read-only tool before the first model call")
    ap.add_argument("--knowledge-base", default=None,
                    help="path to reviewed KB JSONL (e.g. data/knowledge/crypto_kb_v1.jsonl)")
    ap.add_argument("--knowledge-top-k", type=int, default=None,
                    help="number of knowledge hits injected per ticket (default 3)")
    ap.add_argument("--knowledge-kind", default=None,
                    help="knowledge kind filter: any|api|protocol|standard|parameter")
    ap.add_argument("--usage-resolver", choices=["legacy", "evidence_v2"], default=None,
                    help="usage resolver: legacy keyword policy or evidence_v2 two-gate")
    ap.add_argument("--usage-recall-threshold", type=float, default=None,
                    help="low recall threshold for evidence_v2 candidate admission")
    ap.add_argument("--max-usage-gaps", type=int, default=None,
                    help="maximum targeted usage evidence gaps per round in evidence_v2")
    ap.add_argument("--crypto-fix", action=argparse.BooleanOptionalAction, default=None,
                    help="apply the deterministic, evidence-bound crypto fact post-verifier")
    args = ap.parse_args(argv)

    config = {}
    if args.scaffold_config:
        config = _load_scaffold_config(args.scaffold_config)
    s0_cfg = config.get("S0") or {}
    s2_cfg = config.get("S2") or {}
    s3_cfg = config.get("S3") or {}
    s5_cfg = config.get("S5") or {}
    max_rounds = args.max_rounds if args.max_rounds is not None else int(s0_cfg.get("max_rounds", 3))
    max_tool_calls = (args.max_tool_calls if args.max_tool_calls is not None
                      else int(s0_cfg.get("max_tool_calls", 8)))
    max_tasks = (args.max_tasks_per_round if args.max_tasks_per_round is not None
                 else int(s2_cfg.get("max_tasks")
                          or s0_cfg.get("max_tasks_per_round", 2)))
    gap_templates = s0_cfg.get("gap_task_templates") or s2_cfg.get("task_templates")
    from_file_required = bool(s2_cfg.get("from_file_required", False))
    retry_alternate_tool = bool(s2_cfg.get("retry_alternate_tool", False))
    require_inspect = bool(s2_cfg.get("require_inspect_on_required_gap", False))
    trace_constants = bool(s2_cfg.get("trace_constants", False))
    trace_modulus = bool(s2_cfg.get("trace_modulus", False))
    trace_recursive = bool(s2_cfg.get("trace_recursive_constants", False))
    multi_hypothesis = bool(
        s2_cfg.get("multi_hypothesis", s0_cfg.get("multi_hypothesis", False)))
    hypothesis_k = max(1, min(int(
        s2_cfg.get("hypothesis_k", s0_cfg.get("hypothesis_k", 3))), 4))
    usage_resolver = (args.usage_resolver
                      if args.usage_resolver is not None
                      else str(s3_cfg.get("usage_resolver") or "legacy"))
    if usage_resolver not in {"legacy", "evidence_v2"}:
        raise SystemExit(f"invalid usage_resolver: {usage_resolver!r}")
    if args.usage_recall_threshold is not None:
        usage_recall_threshold = float(args.usage_recall_threshold)
    else:
        usage_recall_threshold = float(s3_cfg.get("usage_recall_threshold", 0.10))
    if not 0.0 <= usage_recall_threshold <= 1.0:
        raise SystemExit(
            f"usage_recall_threshold must be in [0, 1], got {usage_recall_threshold}")
    if args.max_usage_gaps is not None:
        max_usage_gaps = int(args.max_usage_gaps)
    else:
        max_usage_gaps = int(s3_cfg.get("max_usage_gaps", 2))
    if max_usage_gaps < 0:
        raise SystemExit(f"max_usage_gaps must be >= 0, got {max_usage_gaps}")
    schema_profile = str(s3_cfg.get("schema_profile") or "legacy")
    if schema_profile not in SUPPORTED_SCHEMA_PROFILES:
        raise SystemExit(f"invalid schema_profile: {schema_profile!r}")
    s0_system_prompt = system_prompt_for_profile(schema_profile)
    crypto_fix = (bool(args.crypto_fix) if args.crypto_fix is not None
                  else bool(s3_cfg.get("crypto_fix", False)))
    crypto_fix_rules_version = str(
        s3_cfg.get("crypto_fix_rules_version") or CRYPTO_FIX_RULES_VERSION)
    if crypto_fix_rules_version not in SUPPORTED_CRYPTO_FIX_RULES_VERSIONS:
        raise SystemExit(
            f"invalid crypto_fix_rules_version: {crypto_fix_rules_version!r}")
    knowledge_path = (args.knowledge_base if args.knowledge_base is not None
                      else (s5_cfg.get("knowledge_base") or None))
    if args.knowledge_top_k is not None:
        knowledge_top_k = args.knowledge_top_k
    elif s5_cfg.get("max_hits") is not None:
        knowledge_top_k = int(s5_cfg["max_hits"])
    elif s5_cfg.get("top_k") is not None:
        knowledge_top_k = int(s5_cfg["top_k"])
    else:
        knowledge_top_k = 3
    knowledge_kind = (args.knowledge_kind if args.knowledge_kind is not None
                      else str(s5_cfg.get("kind") or "any"))
    if knowledge_kind not in ALLOWED_KINDS:
        raise SystemExit(f"invalid knowledge kind: {knowledge_kind!r}")
    if knowledge_top_k < 0:
        raise SystemExit(f"knowledge top_k must be >= 0, got {knowledge_top_k}")
    if args.experience_top_k < 0:
        raise SystemExit(
            f"experience_top_k must be >= 0, got {args.experience_top_k}")
    experience_statuses = (
        ("kept", "passed", "candidate")
        if args.experience_include_candidates else ("kept", "passed")
    )
    experience_retrieval_mode = (
        args.experience_retrieval_mode
        if args.experience_retrieval_mode is not None
        else str(s5_cfg.get("experience_retrieval") or "strict")
    )
    if experience_retrieval_mode not in {
            "strict", "two_stage", "two_stage_exact_language"}:
        raise SystemExit(
            f"invalid experience_retrieval_mode: {experience_retrieval_mode!r}")
    experience_route_policy = (
        args.experience_route_policy
        if args.experience_route_policy is not None
        else str(s5_cfg.get("experience_route_policy") or "legacy")
    )
    if experience_route_policy not in {"legacy", "p0_guard_v1"}:
        raise SystemExit(
            f"invalid experience_route_policy: {experience_route_policy!r}")
    forced_diagnostic_tool = (None if args.forced_diagnostic_tool == "none"
                              else args.forced_diagnostic_tool)
    kb = None
    kb_sha256 = None
    if knowledge_path:
        try:
            kb = KnowledgeBase(knowledge_path)
        except KnowledgeError as exc:
            raise SystemExit(str(exc))
        kb_errors = kb.validate_all()
        if kb_errors:
            preview = "; ".join(f"{kid}: {reason}" for kid, reason in kb_errors[:5])
            raise SystemExit(
                f"knowledge base verification failed for {len(kb_errors)} entries: {preview}")
        kb_sha256 = hashlib.sha256(Path(knowledge_path).read_bytes()).hexdigest()
    experience_assets = []
    experience_assets_sha256 = None
    if args.experience_assets:
        experience_path = Path(args.experience_assets)
        if not experience_path.is_file():
            raise SystemExit(f"experience asset store not found: {experience_path}")
        try:
            experience_assets = load_assets(experience_path)
        except ValueError as exc:
            raise SystemExit(str(exc))
        experience_assets_sha256 = hashlib.sha256(experience_path.read_bytes()).hexdigest()

    tickets = _load(Path(args.tickets))
    if args.limit:
        tickets = tickets[: args.limit]

    think_value = None if args.think == "auto" else (args.think == "true")
    temperature = (args.temperature if args.temperature is not None
                   else float(s0_cfg.get("temperature", 0.0)))
    if temperature < 0.0:
        raise SystemExit(f"temperature must be >= 0, got {temperature}")
    model_name = args.model or (
        "deepseek-v4-pro" if args.backend == "deepseek" else "qwen2.5-coder:14b"
    )
    if args.backend == "ollama":
        model = OllamaModel(base_url=args.base_url or "http://localhost:11434",
                            model=model_name, num_ctx=args.num_ctx,
                            max_tokens=args.max_tokens,
                            format_schema=S0_OUTPUT_SCHEMA, think=think_value,
                            seed=args.seed, temperature=temperature)
        constructor = (OllamaModel(base_url=args.base_url or "http://localhost:11434",
                                   model=args.constructor_model, num_ctx=args.num_ctx,
                                   seed=args.seed, temperature=temperature)
                       if args.constructor_model else None)
    elif args.backend == "openai":
        model = OpenAICompatModel(base_url=args.base_url or "http://localhost:8000/v1",
                                  model=model_name, max_tokens=args.max_tokens,
                                  format_schema=S0_OUTPUT_SCHEMA,
                                  temperature=temperature)
        constructor = (OpenAICompatModel(base_url=args.base_url or "http://localhost:8000/v1",
                                         model=args.constructor_model,
                                         temperature=temperature)
                       if args.constructor_model else None)
    else:
        model = DeepSeekModel(
            base_url=args.base_url or "https://api.deepseek.com",
            model=model_name,
            max_tokens=args.max_tokens,
            timeout=int(os.environ.get("DEEPSEEK_TIMEOUT", "180")),
            temperature=temperature,
        )
        constructor = (
            DeepSeekModel(
                base_url=args.base_url or "https://api.deepseek.com",
                model=args.constructor_model,
                max_tokens=args.max_tokens,
                timeout=int(os.environ.get("DEEPSEEK_TIMEOUT", "180")),
                temperature=temperature,
            )
            if args.constructor_model else None
        )

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    repo_root = Path(args.repo_root)
    maps: dict[str, RepoMap] = {}
    counts: Counter = Counter()
    usage_counts: Counter = Counter()
    usage_status_counts: Counter = Counter()
    resolution_counts: Counter = Counter()
    knowledge_counts: Counter = Counter()
    experience_counts: Counter = Counter()
    experience_injected_counts: Counter = Counter()
    experience_delivery_counts: Counter = Counter()
    experience_route_counts: Counter = Counter()
    errors = []
    started = time.monotonic()

    with out.open("w", encoding="utf-8") as fh:
        for i, ticket in enumerate(tickets, start=1):
            repo = repo_root / ticket["repo_id"]
            if not repo.is_dir():
                counts["skipped_missing_repo"] += 1
                continue
            repo_map = maps.setdefault(ticket["repo_id"], RepoMap(repo))
            try:
                experience_hints = retrieve_assets(
                    experience_assets, ticket_features(ticket),
                    top_k=args.experience_top_k,
                    statuses=experience_statuses,
                    retrieval_mode=experience_retrieval_mode,
                ) if experience_assets and args.experience_top_k else []
                result = run_s0(
                    ticket, repo, model,
                    constructor_model=constructor,
                    max_rounds=max_rounds,
                    max_tool_calls=max_tool_calls,
                    max_tasks_per_round=max_tasks,
                    gap_task_templates=gap_templates,
                    from_file_required=from_file_required,
                    retry_alternate_tool=retry_alternate_tool,
                    require_inspect_on_required_gap=require_inspect,
                    trace_constants=trace_constants,
                    trace_modulus=trace_modulus,
                    trace_recursive_constants=trace_recursive,
                    multi_hypothesis=multi_hypothesis,
                    hypothesis_k=hypothesis_k,
                    repository_map=repo_map,
                    knowledge_base=kb,
                    knowledge_top_k=knowledge_top_k,
                    knowledge_kind=knowledge_kind,
                    usage_resolver=usage_resolver,
                    usage_recall_threshold=usage_recall_threshold,
                    max_usage_gaps=max_usage_gaps,
                    experience_hints=experience_hints,
                    experience_route_policy=experience_route_policy,
                    forced_diagnostic_tool=forced_diagnostic_tool,
                    schema_profile=schema_profile,
                )
            except (ModelError, RuntimeError, OSError) as exc:
                counts["error"] += 1
                errors.append({"ticket_id": ticket["ticket_id"], "error": str(exc)})
                print(f"[{i}/{len(tickets)}] error {ticket['ticket_id']}: {exc}", file=sys.stderr)
                continue
            row = {"ticket_id": ticket["ticket_id"], "repo_id": ticket["repo_id"], **result.to_dict()}
            if crypto_fix:
                row = finalize_result_with_crypto_fix(
                    row, ticket, repo,
                    repo_map=repo_map,
                    usage_resolver=usage_resolver,
                    usage_recall_threshold=usage_recall_threshold,
                    crypto_fix_rules_version=crypto_fix_rules_version,
                    schema_profile=schema_profile,
                )
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            written_status = str(row.get("status") or "unknown")
            written_resolution = str(row.get("resolution_status") or "unknown")
            written_usage_res = row.get("usage_resolution") or {}
            written_usage_audit = row.get("usage_audit") or {}
            counts[written_status] += 1
            method = str(written_usage_res.get("method") or "none")
            usage_counts[method] += 1
            if usage_resolver == "evidence_v2":
                usage_status_counts[str(
                    written_usage_audit.get("status") or "unknown")] += 1
            resolution_counts[written_resolution] += 1
            # R4: knowledge lives in result.knowledge_hints, not evidence.
            kb_hits = _kb_hit_count(result)
            knowledge_counts[kb_hits] += 1
            experience_counts[len(experience_hints)] += 1
            experience_audit = result.experience_audit or {}
            if experience_hints:
                if "injected_count" in experience_audit:
                    injected_count = int(experience_audit.get("injected_count") or 0)
                else:
                    injected_count = (len(experience_hints)
                                      if experience_audit.get("delivery") == "system_checklist"
                                      else 0)
                experience_injected_counts[injected_count] += 1
                experience_delivery_counts[str(
                    experience_audit.get("delivery") or "none")] += 1
            routes_applied = experience_audit.get("routes_applied") or []
            for route in routes_applied:
                experience_route_counts[str(route.get("tool") or "unknown")] += 1
            print(f"[{i}/{len(tickets)}] {ticket['ticket_id']} {written_status} "
                  f"rounds={result.rounds} tools={result.tool_calls} "
                  f"kb={kb_hits} exp={len(experience_hints)} "
                  f"routes={len(routes_applied)} usage={method}",
                  file=sys.stderr)

    summary = {"tickets": len(tickets), "outcomes": dict(counts),
               "usage_resolution": dict(usage_counts),
               "resolution_status": dict(resolution_counts),
               "knowledge_counts": dict(knowledge_counts),
               "knowledge_base": str(Path(knowledge_path).resolve()) if knowledge_path else None,
               "knowledge_base_sha256": kb_sha256,
               "knowledge_entries": len(kb) if kb is not None else 0,
               "knowledge_top_k": knowledge_top_k if kb is not None else 0,
               "knowledge_kind": knowledge_kind if kb is not None else None,
               "scaffold_config": args.scaffold_config,
               "schema_profile": schema_profile,
               "s0_agent_version": (
                   S0_AGENT_VERSION_EXPANSION
                   if schema_profile == "expansion-v1" else S0_AGENT_VERSION),
               "s0_system_prompt_sha256": hashlib.sha256(
                   s0_system_prompt.encode("utf-8")).hexdigest(),
               "experience_hint_delivery": S0_EXPERIENCE_HINT_DELIVERY,
               "usage_evidence_rules_version": USAGE_EVIDENCE_RULES_VERSION,
               "num_ctx": args.num_ctx,
               "max_tokens": args.max_tokens,
               "seed": args.seed,
               "temperature": temperature,
               "think": (os.environ.get("DEEPSEEK_THINKING", "enabled")
                         if args.backend == "deepseek" else args.think),
               "loop_config": {"max_rounds": max_rounds,
                               "max_tool_calls": max_tool_calls,
                               "max_tasks_per_round": max_tasks,
                               "from_file_required": from_file_required,
                               "retry_alternate_tool": retry_alternate_tool,
                               "require_inspect_on_required_gap": require_inspect,
                               "trace_constants": trace_constants,
                               "trace_modulus": trace_modulus,
                               "trace_recursive_constants": trace_recursive,
                               "multi_hypothesis": multi_hypothesis,
                               "hypothesis_k": hypothesis_k,
                               "usage_resolver": usage_resolver,
                               "usage_recall_threshold": usage_recall_threshold,
                               "max_usage_gaps": max_usage_gaps,
                               "crypto_fix": crypto_fix,
                               "crypto_fix_rules_version": crypto_fix_rules_version,
                               "schema_profile": schema_profile},
               "knowledge_enabled": kb is not None,
               "experience_assets": (str(Path(args.experience_assets).resolve())
                                      if args.experience_assets else None),
               "experience_assets_sha256": experience_assets_sha256,
               "experience_assets_count": len(experience_assets),
               "experience_top_k": args.experience_top_k,
               "experience_retrieval_mode": experience_retrieval_mode,
               "experience_route_policy": experience_route_policy,
               "experience_include_candidates": args.experience_include_candidates,
               "experience_asset_statuses": list(experience_statuses),
               "experience_counts": {str(k): v for k, v in sorted(experience_counts.items())},
               "experience_injected_counts": {
                   str(k): v for k, v in sorted(experience_injected_counts.items())},
               "experience_delivery_counts": dict(sorted(experience_delivery_counts.items())),
               "experience_routes_applied": {
                   str(k): v for k, v in sorted(experience_route_counts.items())},
               "forced_diagnostic_tool": forced_diagnostic_tool,
               "errors": errors,
               "elapsed_s": round(time.monotonic() - started, 2), "out": str(out)}
    if usage_resolver == "evidence_v2":
        summary["usage_audit_status"] = dict(usage_status_counts)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
