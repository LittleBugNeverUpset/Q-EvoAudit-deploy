"""Offline evolution loop for recommender-style experience assets.

The module implements the auditable chain:

    seen-batch S0 traces -> de-identified failure cards
    -> proposer output / deterministic bootstrap -> constrained assets
    -> seen-batch trials -> hard gates + Pareto -> asset store + memory
    -> fixed unseen-dev learning-curve analysis

It never mines from the fixed unseen-dev evaluation set and never reads a
heldout manifest.  Inputs are explicitly restricted to one cumulative scan
batch declared by the frozen split manifest.
"""

from __future__ import annotations

import copy
import hashlib
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .experience import (
    ALLOWED_GAP_FIELDS,
    ALLOWED_TRIGGER_KEYS,
    _safe_text,
    condition_matches,
    evidence_policy_violations,
    make_asset,
    rehash_asset,
    safe_literal_summary,
    ticket_features,
    validate_asset,
)


CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")
MEMORY_STATUSES = ("proposed", "kept", "rejected", "revised")
ALLOWED_SLOTS = {
    "primitive", "mode", "curve", "key_size", "usage", "algorithm",
    "bits", "digestmod", "hash",
}
_ALLOWED_TOOLS = {
    "inspect_code_window", "grep_repo", "trace_symbol_def", "find_calls",
    "lookup_config",
}


# ---------------------------------------------------------------------------
# I/O and frozen split handling
# ---------------------------------------------------------------------------


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(target)
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{target}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{target}:{lineno}: row must be an object")
        rows.append(row)
    return rows


def stream_jsonl_for_ids(path: str | Path,
                         allowed_ids: set[str]) -> list[dict[str, Any]]:
    """Keep only explicitly allowed ticket rows while streaming a JSONL file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(target)
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{target}:{lineno}: invalid JSON: {exc}") from exc
        if isinstance(row, dict) and str(row.get("ticket_id") or "") in allowed_ids:
            rows.append(row)
    return rows


def write_jsonl(path: str | Path, rows: Iterable[dict[str, Any]]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(row, ensure_ascii=False, sort_keys=True) for row in rows]
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    tmp.replace(target)


def select_scan_batches(manifest: dict[str, Any],
                        through_batch: str) -> tuple[list[str], set[str]]:
    batches = manifest.get("scan_batches") or {}
    names = list(batches)
    if through_batch not in names:
        raise ValueError(
            f"unknown through_batch {through_batch!r}; expected one of {names}")
    selected = names[: names.index(through_batch) + 1]
    repos: set[str] = set()
    for name in selected:
        repos.update(str(repo) for repo in (batches[name].get("repos") or []))
    unseen_repos = set((manifest.get("unseen_eval") or {}).get("repos") or [])
    overlap = repos & unseen_repos
    if overlap:
        raise ValueError(f"scan batch overlaps unseen_eval repos: {sorted(overlap)}")
    return selected, repos


def select_seen_tickets(tickets: list[dict[str, Any]], manifest: dict[str, Any],
                        through_batch: str
                        ) -> tuple[list[dict[str, Any]], list[str], list[str], set[str]]:
    batch_names, repos = select_scan_batches(manifest, through_batch)
    selected = [ticket for ticket in tickets
                if str(ticket.get("repo_id") or "") in repos]
    by_ticket = {str(ticket.get("ticket_id") or ""): ticket for ticket in tickets}
    if len(by_ticket) != len(tickets):
        raise ValueError("duplicate or missing ticket_id in tickets file")
    selected_ids = sorted(str(ticket["ticket_id"]) for ticket in selected)
    expected_total = sum(int(manifest["scan_batches"][name].get("tickets") or 0)
                         for name in batch_names)
    if len(selected_ids) != expected_total:
        raise ValueError(
            f"selected {len(selected_ids)} seen tickets but manifest expects "
            f"{expected_total} through {through_batch}")
    unseen_repos = set((manifest.get("unseen_eval") or {}).get("repos") or [])
    if any(str(ticket.get("repo_id") or "") in unseen_repos for ticket in selected):
        raise ValueError("selected ticket leaked from unseen_eval")
    return selected, selected_ids, batch_names, repos


def unseen_eval_ticket_ids(tickets: list[dict[str, Any]],
                           manifest: dict[str, Any]) -> list[str]:
    repos = set((manifest.get("unseen_eval") or {}).get("repos") or [])
    ids = sorted(str(ticket.get("ticket_id") or "") for ticket in tickets
                 if str(ticket.get("repo_id") or "") in repos)
    expected = int((manifest.get("unseen_eval") or {}).get("tickets") or 0)
    if len(ids) != expected:
        raise ValueError(
            f"unseen_eval selection has {len(ids)} tickets but manifest expects {expected}")
    return ids


# ---------------------------------------------------------------------------
# Scoring helpers (same asymmetric sufficiency objective as W4/W5)
# ---------------------------------------------------------------------------


def _norm(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    return text or None


def _is_l4(ticket: dict[str, Any]) -> bool:
    difficulty = str(ticket.get("difficulty") or "")
    subtype = str(ticket.get("l4_subtype") or "")
    if difficulty.endswith("L4_Hard_Negative") or subtype.endswith("TEST_CODE"):
        return True
    path = str(ticket.get("file") or "").lower()
    return "/test" in path or path.startswith("test") or "_test." in path


def _l4_false_positive(ticket: dict[str, Any], resolved: bool,
                       fact: dict[str, Any]) -> bool:
    """Score L4 negatives against their subtype-specific expected usage."""
    if not resolved:
        return False
    subtype = str(ticket.get("l4_subtype") or "").strip().upper()
    subtype = subtype.replace("-", "_").replace(" ", "_")
    expected_by_subtype = {
        "CAPABILITY_PROBE": "Capability_Probe",
        "NON_SECURITY_HASH": "Non_Security_Checksum",
        "COMMENT_OR_DOC": "Documentation",
    }
    expected = expected_by_subtype.get(subtype)
    if expected is not None:
        return _norm(fact.get("usage")) != _norm(expected)
    return bool(_is_l4(ticket) and _norm(fact.get("usage")) != "test_vector")


def _fact(row: dict[str, Any]) -> dict[str, Any]:
    return row.get("fact") or row.get("crypto_fact") or {}


def _resolved(row: dict[str, Any]) -> bool:
    if "resolution_status" in row:
        return row.get("resolution_status") == "resolved"
    return (row.get("status") == "accepted"
            and not (row.get("usage_resolution") or {}).get("manual_review"))


def crypto_mismatch_fields(row: dict[str, Any], label: dict[str, Any]) -> list[str]:
    fact = _fact(row)
    checks = [
        ("primitive", fact.get("primitive"), label.get("primitive")),
        ("mode_or_curve",
         fact.get("mode") if fact.get("mode") is not None else fact.get("curve"),
         label.get("mode_or_curve")),
        ("key_size", fact.get("key_size"), label.get("key_size")),
    ]
    return [name for name, actual, expected in checks
            if _norm(actual) != _norm(expected)]


def score_row(row: dict[str, Any], ticket: dict[str, Any],
              label: dict[str, Any]) -> dict[str, Any]:
    resolved = _resolved(row)
    complete = label.get("fact_status") == "Complete"
    fact = _fact(row)
    crypto_ok = not crypto_mismatch_fields(row, label)
    usage_ok = _norm(fact.get("usage")) == _norm(label.get("usage_context"))
    l4_fp = _l4_false_positive(ticket, resolved, fact)
    return {
        "ticket_id": str(row.get("ticket_id") or ticket.get("ticket_id") or ""),
        "resolved": resolved,
        "complete": complete,
        "success": int(resolved == complete),
        "crypto_ok": crypto_ok,
        "usage_ok": usage_ok,
        "joint_ok": bool(resolved and crypto_ok and usage_ok),
        "over": int(resolved and not complete),
        "under": int((not resolved) and complete),
        "l4_fp": int(l4_fp),
    }


def _p95(values: list[int | float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(value) for value in values)
    index = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return ordered[index]


def aggregate_metrics(rows: list[dict[str, Any]],
                      tickets: dict[str, dict[str, Any]],
                      labels: dict[str, dict[str, Any]]) -> dict[str, Any]:
    scores = [score_row(row, tickets[row["ticket_id"]], labels[row["ticket_id"]])
              for row in rows]
    complete_rows = [score for score in scores if score["complete"]]
    insufficient_rows = [score for score in scores if not score["complete"]]
    resolved_scores = [score for score in scores if score["resolved"]]
    resolved_count = len(resolved_scores)
    coverage = (sum(1 for score in complete_rows if score["resolved"])
                / len(complete_rows)) if complete_rows else 0.0
    under = sum(score["under"] for score in scores)
    over = sum(score["over"] for score in scores)
    bs_complete = ((len(complete_rows) - under) / len(complete_rows)
                   if complete_rows else 0.0)
    bs_insufficient = ((len(insufficient_rows) - over) / len(insufficient_rows)
                       if insufficient_rows else 0.0)
    joint = sum(1 for score in resolved_scores
                if score["crypto_ok"] and score["usage_ok"])
    complete_count = sum(1 for score in scores if score["complete"])
    tool_calls = [int(row.get("tool_calls") or 0) for row in rows]
    rounds = [int(row.get("rounds") or 0) for row in rows]
    return {
        "tickets": len(rows),
        "resolved": resolved_count,
        "coverage": round(coverage, 4),
        "over_resolution": over,
        "under_resolution": under,
        "false_abstain_rate": round(under / len(complete_rows), 4) if complete_rows else 0.0,
        "l4_fp": sum(score["l4_fp"] for score in scores),
        "crypto_accuracy": round(
            sum(score["crypto_ok"] for score in resolved_scores) / resolved_count, 4)
        if resolved_count else 0.0,
        "usage_accuracy": round(
            sum(score["usage_ok"] for score in resolved_scores) / resolved_count, 4)
        if resolved_count else 0.0,
        "balanced_sufficiency": round((bs_complete + bs_insufficient) / 2, 4),
        "joint_correct_resolved": joint,
        "resolved_precision_joint": round(joint / resolved_count, 4) if resolved_count else 0.0,
        "strict_coverage": round(joint / complete_count, 4) if complete_count else 0.0,
        "manual_review": sum(1 for row in rows
                             if row.get("resolution_status") == "manual_review"),
        "abstain": sum(1 for row in rows
                       if row.get("resolution_status") == "abstain"),
        "tool_calls_mean": round(statistics.mean(tool_calls), 3) if tool_calls else 0.0,
        "tool_calls_p95": _p95(tool_calls),
        "rounds_mean": round(statistics.mean(rounds), 3) if rounds else 0.0,
    }


def _delta_metrics(after: dict[str, Any], before: dict[str, Any]) -> dict[str, float]:
    keys = (
        "balanced_sufficiency", "coverage", "over_resolution",
        "under_resolution", "crypto_accuracy", "usage_accuracy",
        "joint_correct_resolved", "strict_coverage", "tool_calls_mean",
    )
    return {key: round(float(after.get(key) or 0.0) - float(before.get(key) or 0.0), 4)
            for key in keys}


# ---------------------------------------------------------------------------
# Failure cards
# ---------------------------------------------------------------------------


def _safe_target_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value).strip()
    if len(text) <= 80 and _safe_text(text, strict_slash=True):
        return text
    return None


def _sanitized_call(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    # Call-chain features are stripped of arguments by ticket_features; only
    # retain a short dotted/method expression that does not resemble source.
    clean = str(ticket_features({"candidate": {"call": text}})["call_family"])
    if clean and len(clean) <= 120 and _safe_text(clean, strict_slash=True):
        return clean
    return None


def _gap_fields(row: dict[str, Any]) -> list[str]:
    fields = set()
    for gap in row.get("gaps") or []:
        if not isinstance(gap, dict):
            continue
        field = str(gap.get("field") or "")
        if field in ALLOWED_GAP_FIELDS:
            fields.add(field)
    return sorted(fields)


def _gap_types(row: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for gap in row.get("gaps") or []:
        if not isinstance(gap, dict):
            continue
        field = str(gap.get("field") or "")
        gap_type = str(gap.get("gap_type") or "")
        if field in ALLOWED_GAP_FIELDS and gap_type and _safe_text(gap_type):
            out[field] = gap_type
    return out


def _tools_used(row: dict[str, Any]) -> list[str]:
    tools = set()
    for unit in row.get("evidence") or []:
        if not isinstance(unit, dict):
            continue
        tool = str(unit.get("source_tool") or "")
        if tool in _ALLOWED_TOOLS:
            tools.add(tool)
    return sorted(tools)


def _crypto_fix_rules(row: dict[str, Any]) -> list[str]:
    rules = set()
    for item in (row.get("crypto_fix_audit") or {}).get("corrections") or []:
        if isinstance(item, dict):
            rule = str(item.get("rule") or "")
            if rule and _safe_text(rule):
                rules.add(rule)
    return sorted(rules)


def build_failure_card(ticket: dict[str, Any], row: dict[str, Any],
                       label: dict[str, Any], *, batch: str,
                       source_model: str) -> dict[str, Any] | None:
    score = score_row(row, ticket, label)
    kinds: list[str] = []
    failure_keys: set[str] = set()
    mismatches = crypto_mismatch_fields(row, label) if score["resolved"] else []
    if score["over"]:
        kinds.append("over_resolution")
        failure_keys.add("over_resolution")
    if score["under"]:
        kinds.append("under_resolution")
    if score["resolved"] and mismatches:
        kinds.append("crypto_error")
        for field in mismatches:
            failure_keys.add(f"crypto_error:{field}")
    if score["resolved"] and not score["usage_ok"]:
        kinds.append("usage_error")
        failure_keys.add("usage_error:usage")
    if score["l4_fp"]:
        kinds.append("l4_false_positive")
        failure_keys.add("l4_false_positive")

    gap_fields = _gap_fields(row)
    if score["under"]:
        if gap_fields:
            for field in gap_fields:
                failure_keys.add(f"under_resolution:{field}")
        else:
            failure_keys.add("under_resolution:unspecified")
    if not failure_keys:
        return None

    features = ticket_features(ticket)
    candidate = ticket.get("candidate") or {}
    if not isinstance(candidate, dict):
        candidate = {}
    literal_values, literal_keys = safe_literal_summary(
        candidate.get("literal_params") or {})
    unresolved = sorted({
        str(slot) for slot in (candidate.get("unresolved_slots") or [])
        if str(slot) in ALLOWED_SLOTS
    })
    fact = _fact(row)
    target = {
        "fact_status": _safe_target_value(label.get("fact_status")),
        "primitive": _safe_target_value(label.get("primitive")),
        "mode_or_curve": _safe_target_value(label.get("mode_or_curve")),
        "key_size": _safe_target_value(label.get("key_size")),
        "usage_context": _safe_target_value(label.get("usage_context")),
    }
    predicted = {
        "primitive": _safe_target_value(fact.get("primitive")),
        "mode": _safe_target_value(fact.get("mode")),
        "curve": _safe_target_value(fact.get("curve")),
        "key_size": _safe_target_value(fact.get("key_size")),
        "usage": _safe_target_value(fact.get("usage")),
    }
    raw_id = f"{batch}|{ticket.get('ticket_id')}|{source_model}"
    card_id = "fc_" + hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:12]
    call_family = _sanitized_call(candidate.get("call"))
    def _safe_struct(value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        text = str(value)
        return text if text and _safe_text(text, max_len=120, strict_slash=True) else None

    structural = {
        "language": _safe_struct(features.get("language")),
        "difficulty": _safe_struct(features.get("difficulty")),
        "l4": features.get("l4"),
        "l4_subtype": _safe_struct(features.get("l4_subtype")),
        "source_rule_id": _safe_struct(features.get("source_rule_id")),
        "primitive_hint": _safe_struct(features.get("primitive_hint")),
        "call_family": call_family,
        "api_tokens": [token for token in (features.get("api_tokens") or [])
                       if _safe_text(str(token), max_len=64, strict_slash=True)][:24],
        "literal_params": literal_values,
        "literal_param_keys": literal_keys,
        "unresolved_slots": unresolved,
    }
    usage_resolution = row.get("usage_resolution") or {}
    feedback = {
        "failure_kinds": sorted(set(kinds)),
        "failure_keys": sorted(failure_keys),
        "crypto_mismatch_fields": mismatches,
        "gap_fields": gap_fields,
        "gap_types": _gap_types(row),
        "resolution_status": str(row.get("resolution_status") or "unknown"),
        "usage_resolution_method": str(usage_resolution.get("method") or "none"),
        "rounds": int(row.get("rounds") or 0),
        "tool_calls": int(row.get("tool_calls") or 0),
        "tools_used": _tools_used(row),
        "crypto_fix_rules": _crypto_fix_rules(row),
    }
    return {
        "card_id": card_id,
        "batch": batch,
        "source_model_role": source_model,
        "structural": structural,
        "predicted": predicted,
        "target": target,
        "feedback": feedback,
    }


def build_failure_cards(
    rows: list[dict[str, Any]],
    tickets: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    through_batch: str,
    source_model: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build sanitized cards from cumulative seen batches only."""
    selected, selected_ids, batch_names, repos = select_seen_tickets(
        tickets, manifest, through_batch)
    allowed = set(selected_ids)
    row_by_id = {str(row.get("ticket_id") or ""): row for row in rows
                 if str(row.get("ticket_id") or "") in allowed}
    label_by_id = {str(row.get("ticket_id") or ""): row for row in labels
                   if str(row.get("ticket_id") or "") in allowed}
    missing_rows = sorted(allowed - set(row_by_id))
    missing_labels = sorted(allowed - set(label_by_id))
    if missing_rows or missing_labels:
        raise ValueError(
            f"seen input coverage incomplete: rows_missing={len(missing_rows)} "
            f"labels_missing={len(missing_labels)}")
    repo_to_batch: dict[str, str] = {}
    for name in batch_names:
        for repo in manifest["scan_batches"][name].get("repos") or []:
            repo_to_batch[str(repo)] = name
    cards: list[dict[str, Any]] = []
    failure_counts: Counter[str] = Counter()
    batch_counts: Counter[str] = Counter()
    for ticket in sorted(selected, key=lambda item: str(item.get("ticket_id") or "")):
        tid = str(ticket["ticket_id"])
        repo = str(ticket.get("repo_id") or "")
        card = build_failure_card(
            ticket, row_by_id[tid], label_by_id[tid],
            batch=repo_to_batch[repo], source_model=source_model)
        if card is None:
            continue
        cards.append(card)
        batch_counts[card["batch"]] += 1
        failure_counts.update(card["feedback"]["failure_keys"])
    summary = {
        "through_batch": through_batch,
        "batches": batch_names,
        "seen_tickets": len(selected_ids),
        "seen_repos": len(repos),
        "cards": len(cards),
        "by_batch": dict(sorted(batch_counts.items())),
        "failure_counts": dict(sorted(failure_counts.items())),
        "unseen_eval_touched": False,
    }
    return cards, summary


def failure_card_groups(
    cards: Iterable[dict[str, Any]],
) -> list[tuple[tuple[Any, ...], list[dict[str, Any]]]]:
    """Group cards by failure key + structural context, deterministic order."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for card in cards:
        structural = card.get("structural") or {}
        feedback = card.get("feedback") or {}
        key = tuple(feedback.get("failure_keys") or [])
        group_key = (
            key,
            structural.get("language"),
            structural.get("call_family"),
            structural.get("primitive_hint"),
            bool(structural.get("l4")),
        )
        groups[group_key].append(card)
    return sorted(
        groups.items(),
        key=lambda item: (
            -len(item[1]),
            json.dumps(item[0], ensure_ascii=False, sort_keys=True),
        ),
    )


def _is_under_resolution_card(card: dict[str, Any]) -> bool:
    feedback = card.get("feedback") or {}
    kinds = {str(item) for item in (feedback.get("failure_kinds") or [])}
    keys = {str(item) for item in (feedback.get("failure_keys") or [])}
    return "under_resolution" in kinds or any(
        key == "under_resolution" or key.startswith("under_resolution:")
        for key in keys
    )


def failure_card_shape(card: dict[str, Any]) -> str:
    """Classify the baseline tool/gap shape recorded on one failure card.

    The shapes drive deterministic route-actionability constraints:
    ``abstain_without_gap`` only fires through ``allow_pre_abstain``,
    ``gap_without_tool`` can be filled directly, ``gaps_already_have_tools``
    can still use a supplemental fallback slot in S0, ``resolved_with_tools``
    is inert for passive routes, and ``resolved_without_gap`` only fires
    through ``allow_pre_resolution`` when a supported crypto field is null.
    """
    feedback = card.get("feedback") or {}
    resolution = str(feedback.get("resolution_status") or "")
    gap_fields = [str(item) for item in (feedback.get("gap_fields") or []) if item]
    try:
        tool_calls = int(feedback.get("tool_calls") or 0)
    except (TypeError, ValueError):
        tool_calls = 0
    if gap_fields and tool_calls > 0:
        return "gaps_already_have_tools"
    if tool_calls > 0:
        return "resolved_with_tools"
    if gap_fields:
        return "gap_without_tool"
    if resolution == "abstain":
        return "abstain_without_gap"
    if resolution in {"resolved", "manual_review"}:
        return "resolved_without_gap"
    return "other"


SHAPE_ROUTE_REQUIREMENTS = {
    "abstain_without_gap": (
        "tool_route requires allow_pre_abstain=true (gap is never emitted)"),
    "gap_without_tool": (
        "tool_route can fill the emitted gap (no pre flag required)"),
    "gaps_already_have_tools": (
        "tool_route can execute only as a supplemental S0 fallback when a "
        "per-round slot remains; align when_gap with an emitted gap field"),
    "resolved_without_gap": (
        "tool_route requires allow_pre_resolution=true for a supported null "
        "crypto field; a usage route can still be a passive gap fallback"),
    "resolved_with_tools": (
        "passive tool_route is inert because the model already called tools "
        "and no gap remains; use evidence_hint or omit"),
    "other": "verify the hook shape before proposing a tool_route",
}
_SEMANTIC_TRIGGER_ANCHORS = {
    "call_family", "source_rule_id", "primitive_hint", "l4", "l4_subtype",
    "api_tokens", "evidence_signals",
}
_PRE_RESOLUTION_FIELDS = {"primitive", "mode", "curve", "key_size"}
_PRE_RESOLUTION_SUPPORTED_FIELDS = _PRE_RESOLUTION_FIELDS | {"usage"}
_UNRESOLVED_FIELD_PRIORITY = ("primitive", "curve", "mode", "key_size", "usage")
_UNKNOWN_VALUES = {"", "unknown", "none", "null", "n/a", "na"}


def _norm_unresolved_value(value: Any) -> str:
    return str(value or "").strip().lower()


def _failure_card_unresolved_sets(
    card: dict[str, Any],
) -> tuple[set[str], set[str]]:
    """Return (explicit, inferred) unresolved fact fields for one failure card.

    Explicit fields come from failure keys / gap fields.  Inferred fields come
    from comparing the predicted fact with the target label, which resolves
    generic ``under_resolution:unspecified`` clusters (for example an ML-KEM
    call whose primitive/mode are already correct but whose usage is Unknown).
    """
    feedback = card.get("feedback") or {}
    predicted = card.get("predicted") or {}
    target = card.get("target") or {}
    explicit: set[str] = set()
    for key in feedback.get("failure_keys") or []:
        key = str(key or "")
        if not key.startswith("under_resolution:"):
            continue
        suffix = key.split(":", 1)[1]
        if suffix in {"primitive", "mode", "curve", "key_size", "usage"}:
            explicit.add(suffix)
        elif suffix == "mode_or_curve":
            explicit |= {"mode", "curve"}
    for field in feedback.get("gap_fields") or []:
        name = str(field or "")
        if name in {"primitive", "mode", "curve", "key_size", "usage"}:
            explicit.add(name)
    for field in (feedback.get("gap_types") or {}):
        name = str(field or "")
        if name in {"primitive", "mode", "curve", "key_size", "usage"}:
            explicit.add(name)

    inferred: set[str] = set()
    # Over-resolution / crypto_error cards show which fields were emitted
    # without source support.  A ``mode_or_curve`` error is narrowed using the
    # predicted payload so PBKDF2 mode errors do not look like curve errors.
    for key in feedback.get("failure_keys") or []:
        key = str(key or "")
        if not key.startswith("crypto_error:"):
            continue
        suffix = key.split(":", 1)[1]
        if suffix in {"primitive", "mode", "curve", "key_size", "usage"}:
            inferred.add(suffix)
        elif suffix == "mode_or_curve":
            predicted = card.get("predicted") or {}
            predicted_curve = predicted.get("curve")
            predicted_mode = predicted.get("mode")
            if (predicted_curve not in (None, "")
                    and predicted_mode in (None, "")):
                inferred.add("curve")
            elif (predicted_mode not in (None, "")
                    and predicted_curve in (None, "")):
                inferred.add("mode")
            else:
                inferred |= {"mode", "curve"}
    target_primitive = _norm_unresolved_value(target.get("primitive"))
    if target_primitive and target_primitive not in _UNKNOWN_VALUES:
        predicted_primitive = _norm_unresolved_value(predicted.get("primitive"))
        if predicted_primitive != target_primitive:
            inferred.add("primitive")
    target_mode_curve = _norm_unresolved_value(target.get("mode_or_curve"))
    if target_mode_curve and target_mode_curve not in _UNKNOWN_VALUES:
        predicted_modes = {
            _norm_unresolved_value(predicted.get("mode")),
            _norm_unresolved_value(predicted.get("curve")),
        }
        if target_mode_curve not in predicted_modes and not (
                explicit & {"mode", "curve"}):
            # A mode_or_curve mismatch without an explicit mode/curve key is
            # treated as a mode gap; explicit keys above keep the exact field.
            inferred.add("mode")
    target_key_size = target.get("key_size")
    predicted_key_size = predicted.get("key_size")
    if (target_key_size is not None
            and str(target_key_size) != str(predicted_key_size)):
        inferred.add("key_size")
    target_usage = _norm_unresolved_value(target.get("usage_context"))
    if target_usage and target_usage not in _UNKNOWN_VALUES:
        predicted_usage = _norm_unresolved_value(predicted.get("usage"))
        if predicted_usage != target_usage:
            inferred.add("usage")
    return explicit, inferred


def failure_card_unresolved_fields(card: dict[str, Any]) -> set[str]:
    explicit, inferred = _failure_card_unresolved_sets(card)
    return explicit | inferred


def shape_gate_violations(asset: dict[str, Any],
                          matched_cards: Iterable[dict[str, Any]]) -> list[str]:
    """Deterministic shape/actionability gate for proposed assets.

    Returns human-readable violation codes; an empty list means the asset
    passes the gate.  This is model-independent and runs both in the proposer
    and in the zero-GPU preflight.
    """
    cards = list(matched_cards or [])
    when = asset.get("when") or {}
    violations: list[str] = []
    if not any(key in when for key in _SEMANTIC_TRIGGER_ANCHORS):
        violations.append(
            "trigger_missing_semantic_anchor: when needs at least one of "
            f"{sorted(_SEMANTIC_TRIGGER_ANCHORS)} beyond language")
    if asset.get("asset_type") != "tool_route":
        return violations
    shapes = {failure_card_shape(card) for card in cards}
    unresolved_fields: set[str] = set()
    for card in cards:
        unresolved_fields |= failure_card_unresolved_fields(card)
    action = asset.get("action") or {}
    when_gap = action.get("when_gap")
    pre_fields = [str(field or "") for field in (
        when_gap if isinstance(when_gap, list) else [when_gap])]
    gap_field_set = {field for field in pre_fields if field}
    if unresolved_fields and not (gap_field_set & unresolved_fields):
        violations.append(
            "route_field_mismatch: when_gap "
            f"{sorted(gap_field_set)} does not match card unresolved fields "
            f"{sorted(unresolved_fields)}")
    expected_support = {
        str(field) for field in (action.get("expected_support") or []) if field
    }
    if (unresolved_fields and expected_support
            and not (expected_support & unresolved_fields)):
        violations.append(
            "route_expected_support_mismatch: expected_support "
            f"{sorted(expected_support)} does not cover card unresolved fields "
            f"{sorted(unresolved_fields)}")
    if "abstain_without_gap" in shapes and not action.get("allow_pre_abstain"):
        violations.append(
            "shape_abstain_without_gap_requires_pre_abstain: cluster cards "
            "abstain without a gap; set action.allow_pre_abstain=true")
    if action.get("allow_pre_abstain"):
        statuses = {
            str((card.get("target") or {}).get("fact_status") or "")
            .strip().lower()
            for card in cards
        }
        statuses.discard("")
        if "complete" in statuses and statuses & {
                "insufficient", "unknown"}:
            violations.append(
                "label_conflict_pre_abstain: trigger-matched cards mix "
                "Complete and unresolved/Insufficient targets under one "
                "structural context; a pre-abstain route cannot separate "
                "conflicting label policies")
    if shapes and shapes <= {"resolved_with_tools", "other"}:
        violations.append(
            "shape_resolved_with_tools_route_inert: model already called "
            "tools and no gap remains; use evidence_hint or omit the route")
    pre_capable = bool(gap_field_set & _PRE_RESOLUTION_SUPPORTED_FIELDS)
    pre_required = bool(gap_field_set & _PRE_RESOLUTION_FIELDS)
    if ("resolved_without_gap" in shapes
            and not shapes & {"abstain_without_gap", "gap_without_tool",
                              "gaps_already_have_tools"}
            and pre_required
            and not action.get("allow_pre_resolution")):
        violations.append(
            "shape_resolved_without_gap_requires_pre_resolution: cluster "
            "resolves without a gap; set action.allow_pre_resolution=true")
    if (action.get("allow_pre_resolution") and not pre_capable):
        violations.append(
            "shape_pre_resolution_field_unsupported: S0 pre-resolution "
            f"supports only {sorted(_PRE_RESOLUTION_SUPPORTED_FIELDS)}; "
            "when_gap cannot be satisfied by a pre-resolution route")
    return violations


def _card_target_family(card: dict[str, Any]) -> tuple[str, str] | None:
    target = card.get("target") or {}
    primitive = str(target.get("primitive") or "").strip()
    usage = str(target.get("usage_context") or "").strip()
    if (not primitive or not usage or primitive.upper() == "UNKNOWN"
            or usage.lower() == "unknown"):
        return None
    return primitive, usage


def target_family_coverage(
    cards: Iterable[dict[str, Any]], *, limit: int = 16,
) -> list[dict[str, Any]]:
    """Summarize target families for coverage-aware proposal selection."""
    by_family: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for card in cards:
        family = _card_target_family(card)
        if family is not None:
            by_family[family].append(card)
    rows: list[dict[str, Any]] = []
    for (primitive, usage), members in by_family.items():
        languages = sorted({
            str((card.get("structural") or {}).get("language") or "")
            for card in members
            if (card.get("structural") or {}).get("language")
        })
        call_families = sorted({
            str((card.get("structural") or {}).get("call_family") or "")
            for card in members
            if (card.get("structural") or {}).get("call_family")
        })
        batches = {
            str(card.get("batch") or "")
            for card in members
            if card.get("batch")
        }
        under_support = sum(_is_under_resolution_card(card) for card in members)
        rows.append({
            "primitive": primitive,
            "usage_context": usage,
            "support": len(members),
            "under_resolution_support": under_support,
            "cross_batch_count": len(batches),
            "languages": languages,
            "call_families": call_families[:4],
        })
    rows.sort(key=lambda row: (
        0 if row["under_resolution_support"] else 1,
        -int(row["under_resolution_support"]),
        -int(row["cross_batch_count"]),
        -int(row["support"]),
        str(row["primitive"]),
        str(row["usage_context"]),
    ))
    return rows[:max(0, int(limit))]


def coverage_ordered_failure_groups(
    cards: Iterable[dict[str, Any]],
) -> list[tuple[tuple[Any, ...], list[dict[str, Any]]]]:
    """Round-robin failure groups across target families before truncation."""
    cards = list(cards)
    grouped = failure_card_groups(cards)
    by_family: dict[tuple[str, str], list[tuple[tuple[Any, ...], list[dict[str, Any]]]]] = defaultdict(list)
    for group_key, members in grouped:
        family_counts = Counter(
            family for family in (_card_target_family(card) for card in members)
            if family is not None
        )
        family = (family_counts.most_common(1)[0][0]
                  if family_counts else ("", ""))
        under_count = sum(_is_under_resolution_card(card) for card in members)
        batches = {str(card.get("batch") or "") for card in members
                   if card.get("batch")}
        by_family[family].append((group_key, members))
        by_family[family].sort(key=lambda item: (
            0 if any(_is_under_resolution_card(c) for c in item[1]) else 1,
            -sum(_is_under_resolution_card(c) for c in item[1]),
            -len({str(c.get("batch") or "") for c in item[1] if c.get("batch")}),
            -len(item[1]),
            json.dumps(item[0], ensure_ascii=False, sort_keys=True),
        ))

    def _family_priority(family: tuple[str, str]) -> tuple[Any, ...]:
        members = [card for _, cards_in_group in by_family[family]
                   for card in cards_in_group]
        under_count = sum(_is_under_resolution_card(card) for card in members)
        return (
            0 if under_count else 1,
            -under_count,
            -len(members),
            family[0],
            family[1],
        )

    family_order = sorted(by_family, key=_family_priority)
    ordered: list[tuple[tuple[Any, ...], list[dict[str, Any]]]] = []
    index = 0
    while True:
        added = False
        for family in family_order:
            items = by_family[family]
            if index < len(items):
                ordered.append(items[index])
                added = True
        if not added:
            break
        index += 1
    return ordered


def select_coverage_assets(
    assets: Iterable[dict[str, Any]],
    cards: Iterable[dict[str, Any]],
    *,
    max_assets: int = 8,
    prefer_routes: bool = False,
) -> list[dict[str, Any]]:
    """Greedy portfolio selection that favors distinct target families."""
    unique = _dedupe_assets(assets)
    cards = list(cards)
    card_by_id = {
        str(card.get("card_id") or ""): card for card in cards
        if card.get("card_id")
    }
    profiles: list[dict[str, Any]] = []
    for asset in unique:
        provenance = asset.get("provenance") or {}
        matched = [
            card_by_id[str(card_id)]
            for card_id in (provenance.get("source_card_ids") or [])
            if str(card_id) in card_by_id
        ]
        if not matched:
            when = asset.get("when") or {}
            matched = [card for card in cards
                       if condition_matches(when, card.get("structural") or {})]
        target_families: set[tuple[str, str]] = set()
        semantic_families: set[tuple[str, str, str]] = set()
        under_targets: set[tuple[str, str]] = set()
        under_semantics: set[tuple[str, str, str]] = set()
        batches: set[str] = set()
        under_support = 0
        for card in matched:
            family = _card_target_family(card)
            if family is None:
                continue
            structural = card.get("structural") or {}
            language = str(structural.get("language") or "")
            target_families.add(family)
            semantic_families.add((language, family[0], family[1]))
            if card.get("batch"):
                batches.add(str(card["batch"]))
            if _is_under_resolution_card(card):
                under_support += 1
                under_targets.add(family)
                under_semantics.add((language, family[0], family[1]))
        profiles.append({
            "target": target_families,
            "semantic": semantic_families,
            "under_target": under_targets,
            "under_semantic": under_semantics,
            "under_support": under_support,
            "cross_batch": len(batches) > 1,
            "support": len(matched),
        })

    remaining = set(range(len(unique)))
    selected: list[dict[str, Any]] = []
    covered_target: set[tuple[str, str]] = set()
    covered_semantic: set[tuple[str, str, str]] = set()
    covered_under_target: set[tuple[str, str]] = set()
    covered_under_semantic: set[tuple[str, str, str]] = set()
    limit = max(0, min(int(max_assets), len(unique)))
    while remaining and len(selected) < limit:
        best = max(remaining, key=lambda index: (
            len(profiles[index]["under_semantic"] - covered_under_semantic),
            len(profiles[index]["under_target"] - covered_under_target),
            len(profiles[index]["semantic"] - covered_semantic),
            len(profiles[index]["target"] - covered_target),
            int(profiles[index]["under_support"] > 0),
            int(profiles[index]["cross_batch"]),
            profiles[index]["under_support"],
            profiles[index]["support"],
            int(prefer_routes
                and unique[index].get("asset_type") == "tool_route"),
            -index,
        ))
        remaining.remove(best)
        selected.append(unique[best])
        covered_target |= profiles[best]["target"]
        covered_semantic |= profiles[best]["semantic"]
        covered_under_target |= profiles[best]["under_target"]
        covered_under_semantic |= profiles[best]["under_semantic"]
    return selected


def _route_coverage_profile(asset: dict[str, Any],
                            cards: list[dict[str, Any]]) -> dict[str, Any]:
    """Coverage profile for route selection using trigger-matched cards."""
    by_id = {
        str(card.get("card_id") or ""): card for card in cards
        if card.get("card_id")
    }
    when = asset.get("when") or {}
    matched: list[dict[str, Any]] = []
    seen: set[int] = set()
    for card in cards:
        if condition_matches(when, card.get("structural") or {}):
            marker = id(card)
            if marker not in seen:
                matched.append(card)
                seen.add(marker)
    for card_id in (asset.get("provenance") or {}).get("source_card_ids") or []:
        card = by_id.get(str(card_id))
        if card is not None and id(card) not in seen:
            matched.append(card)
            seen.add(id(card))
    action = asset.get("action") or {}
    when_gap = action.get("when_gap")
    field = (when_gap[0] if isinstance(when_gap, list) and when_gap
             else when_gap) or ""
    flags = (
        bool(action.get("allow_pre_abstain")),
        bool(action.get("allow_pre_resolution")),
    )
    profile: dict[str, Any] = {
        key: set() for key in (
            "under_sem", "under_tgt", "sem", "tgt", "ctx", "over_ctx",
            "trigger",
        )
    }
    under_support = 0
    over_support = 0
    pre_support = 0
    batches: set[str] = set()
    for card in matched:
        structural = card.get("structural") or {}
        language = str(structural.get("language") or "")
        primitive_hint = str(structural.get("primitive_hint") or "")
        family = _card_target_family(card)
        if card.get("batch"):
            batches.add(str(card["batch"]))
        if family is not None:
            profile["tgt"].add(family)
            profile["sem"].add((language, family[0], family[1]))
            if _is_under_resolution_card(card):
                under_support += 1
                profile["under_tgt"].add(family)
                profile["under_sem"].add(
                    (language, family[0], family[1]))
        context = (
            failure_card_shape(card), language, primitive_hint,
            str(field), flags,
        )
        profile["ctx"].add(context)
        profile["trigger"].add((
            language,
            str(structural.get("call_family")
                or structural.get("source_rule_id") or ""),
            primitive_hint,
            bool(structural.get("l4")),
        ))
        keys = (card.get("feedback") or {}).get("failure_keys") or []
        target = card.get("target") or {}
        is_over = (
            any(str(key).startswith("over_resolution") for key in keys)
            or str(target.get("fact_status") or "")
            in {"Insufficient", "Unknown", "UNKNOWN"}
        )
        if is_over:
            over_support += 1
            profile["over_ctx"].add(context)
        if flags[0] or flags[1]:
            pre_support += 1
    profile.update(
        support=len(matched),
        under_support=under_support,
        over_support=over_support,
        pre_support=pre_support,
        cross_batch=len(batches) > 1,
        coarse=bool((asset.get("provenance") or {}).get("coarse_cluster")),
    )
    return profile


def select_route_coverage_assets(
    assets: Iterable[dict[str, Any]],
    cards: Iterable[dict[str, Any]],
    *,
    max_assets: int = 8,
) -> list[dict[str, Any]]:
    """Select a route portfolio with shape/over-resolution coverage first.

    A route is matched against every training card whose structural features
    satisfy ``asset.when`` (not only cluster provenance), because the same
    trigger can cover both an over-resolution card and under-resolution cards.
    Distinct over-resolution shape contexts are selected before broad target
    families so a singleton over-resolution route cannot be crowded out by
    repeated under-resolution family clusters.
    """
    unique = _dedupe_assets(assets)
    cards = list(cards)
    profiles = [_route_coverage_profile(asset, cards) for asset in unique]
    dims = (
        "over_ctx", "under_sem", "under_tgt", "sem", "tgt", "ctx",
        "trigger",
    )
    covered: dict[str, set[Any]] = {dim: set() for dim in dims}
    remaining = set(range(len(unique)))
    selected: list[dict[str, Any]] = []
    limit = max(0, min(int(max_assets), len(unique)))
    while remaining and len(selected) < limit:
        def _key(index: int) -> tuple[Any, ...]:
            profile = profiles[index]
            gains = tuple(
                len(profile[dim] - covered[dim]) for dim in dims)
            return gains + (
                int(profile["under_support"] > 0),
                int(profile["pre_support"] > 0),
                int(profile["over_support"] > 0),
                int(profile["support"]),
                int(profile["coarse"]),
                -index,
            )
        best = max(remaining, key=_key)
        remaining.remove(best)
        selected.append(unique[best])
        for dim in dims:
            covered[dim] |= profiles[best][dim]
    return selected


def cluster_failure_cards(cards: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministically group cards by failure key + structural context."""
    out: list[dict[str, Any]] = []
    for group_key, members in failure_card_groups(cards):
        failure_keys, language, call_family, primitive, l4 = group_key
        raw = json.dumps(group_key, ensure_ascii=False, sort_keys=True)
        cluster_id = "fcl_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        source_rules = sorted({
            str((card.get("structural") or {}).get("source_rule_id"))
            for card in members
            if (card.get("structural") or {}).get("source_rule_id")
        })
        primitive_token = str(primitive or "").strip().lower()
        if (primitive_token in {"", "unknown", "none", "null"}
                and len(source_rules) != 1):
            continue
        shape_counts = Counter(failure_card_shape(card) for card in members)
        unresolved_counts: Counter = Counter()
        explicit_unresolved_counts: Counter = Counter()
        for card in members:
            explicit, inferred = _failure_card_unresolved_sets(card)
            for field in explicit | inferred:
                unresolved_counts[field] += 1
            for field in explicit:
                explicit_unresolved_counts[field] += 1
        out.append({
            "cluster_id": cluster_id,
            "failure_keys": list(failure_keys),
            "language": language,
            "call_family": call_family,
            "primitive_hint": primitive,
            "l4": l4,
            "source_rule_id": source_rules[0] if len(source_rules) == 1 else None,
            "source_rule_ids": source_rules,
            "failure_shapes": dict(sorted(shape_counts.items())),
            "unresolved_fields": dict(sorted(unresolved_counts.items())),
            "explicit_unresolved_fields": dict(sorted(
                explicit_unresolved_counts.items())),
            "count": len(members),
            "card_ids": sorted(str(card["card_id"]) for card in members),
            "batches": sorted({str(card.get("batch") or "") for card in members}),
        })
    out.sort(key=lambda item: (-item["count"], item["cluster_id"]))
    return out


def coarse_failure_clusters(
    cards: Iterable[dict[str, Any]],
    *,
    min_support: int = 2,
) -> list[dict[str, Any]]:
    """Aggregate clusters across call families when only the structural

    ``(failure_keys, language, primitive_hint, l4)`` context repeats.  These
    clusters are route-only: a broad primitive/language route can transfer to
    a held-out repo whose call wrapper differs, while the fine cluster still
    supplies the precise hint.
    """
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for card in cards:
        structural = card.get("structural") or {}
        feedback = card.get("feedback") or {}
        key = (
            tuple(feedback.get("failure_keys") or []),
            structural.get("language"),
            structural.get("primitive_hint"),
            bool(structural.get("l4")),
        )
        grouped[key].append(card)
    out: list[dict[str, Any]] = []
    for group_key, members in grouped.items():
        if len(members) < max(1, int(min_support)):
            continue
        failure_keys, language, primitive, l4 = group_key
        call_families = {
            str((card.get("structural") or {}).get("call_family") or "")
            for card in members
        }
        call_families.discard("")
        if len(call_families) < 2:
            continue
        raw = json.dumps(
            ["coarse", *group_key], ensure_ascii=False, sort_keys=True)
        cluster_id = "fclc_" + hashlib.sha256(
            raw.encode("utf-8")).hexdigest()[:12]
        source_rules = sorted({
            str((card.get("structural") or {}).get("source_rule_id"))
            for card in members
            if (card.get("structural") or {}).get("source_rule_id")
        })
        shape_counts = Counter(failure_card_shape(card) for card in members)
        unresolved_counts: Counter = Counter()
        explicit_unresolved_counts: Counter = Counter()
        for card in members:
            explicit, inferred = _failure_card_unresolved_sets(card)
            for field in explicit | inferred:
                unresolved_counts[field] += 1
            for field in explicit:
                explicit_unresolved_counts[field] += 1
        out.append({
            "cluster_id": cluster_id,
            "failure_keys": list(failure_keys),
            "language": language,
            "call_family": None,
            "primitive_hint": primitive,
            "l4": l4,
            "source_rule_id": source_rules[0] if len(source_rules) == 1 else None,
            "source_rule_ids": source_rules,
            "failure_shapes": dict(sorted(shape_counts.items())),
            "unresolved_fields": dict(sorted(unresolved_counts.items())),
            "explicit_unresolved_fields": dict(sorted(
                explicit_unresolved_counts.items())),
            "count": len(members),
            "card_ids": sorted(str(card["card_id"]) for card in members),
            "batches": sorted({
                str(card.get("batch") or "") for card in members
                if card.get("batch")
            }),
            "coarse": True,
            "route_only": True,
        })
    out.sort(key=lambda item: (-item["count"], item["cluster_id"]))
    return out


def _top_json_counts(values: Iterable[Any], limit: int) -> list[dict[str, Any]]:
    counts = Counter(
        json.dumps(value or {}, ensure_ascii=False, sort_keys=True)
        for value in values
    )
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:max(0, limit)]
    return [{"value": json.loads(raw), "count": count} for raw, count in ranked]


def compact_failure_card_clusters(
    cards: Iterable[dict[str, Any]],
    *,
    max_clusters: int = 12,
    max_examples: int = 2,
    coverage_balanced: bool = False,
) -> list[dict[str, Any]]:
    """Compress repeated failure cards into teacher-friendly cluster summaries.

    The full original cards are still passed to propose_from_model_payload() for
    grounding. This compact view only controls prompt size so 18+ repeated cards
    do not overflow an 8192-token local model context.
    """
    cards = list(cards)
    grouped = (coverage_ordered_failure_groups(cards)
               if coverage_balanced else failure_card_groups(cards))
    clusters: list[dict[str, Any]] = []
    for group_key, members in grouped[:max(1, int(max_clusters))]:
        failure_keys, language, call_family, primitive, l4 = group_key
        raw = json.dumps(group_key, ensure_ascii=False, sort_keys=True)
        cluster_id = "fcl_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        first_structural = dict((members[0].get("structural") or {}))

        source_rules = sorted({
            str((card.get("structural") or {}).get("source_rule_id"))
            for card in members
            if (card.get("structural") or {}).get("source_rule_id")
        })[:4]
        difficulties = sorted({
            str((card.get("structural") or {}).get("difficulty"))
            for card in members
            if (card.get("structural") or {}).get("difficulty")
        })[:4]
        l4_subtypes = sorted({
            str((card.get("structural") or {}).get("l4_subtype"))
            for card in members
            if (card.get("structural") or {}).get("l4_subtype")
        })[:4]
        token_sets = [
            set((card.get("structural") or {}).get("api_tokens") or [])
            for card in members
        ]
        if token_sets and all(token_sets):
            common_tokens = sorted(set.intersection(*token_sets))
        else:
            common_tokens = []
        if not common_tokens:
            common_tokens = sorted({
                str(token)
                for tokens in token_sets
                for token in tokens
            })
        literal_keys = sorted({
            str(key)
            for card in members
            for key in ((card.get("structural") or {}).get("literal_param_keys") or [])
        })[:8]
        unresolved = sorted({
            str(slot)
            for card in members
            for slot in ((card.get("structural") or {}).get("unresolved_slots") or [])
        })[:8]
        literal_params = {
            key: value
            for key, value in dict(first_structural.get("literal_params") or {}).items()
        }
        if len(literal_params) > 4:
            literal_params = dict(list(literal_params.items())[:4])

        structural_view: dict[str, Any] = {
            "language": language,
            "call_family": call_family,
            "primitive_hint": primitive,
            "l4": l4,
        }
        if source_rules:
            structural_view["source_rule_ids"] = source_rules
        if difficulties:
            structural_view["difficulties"] = difficulties
        if l4_subtypes:
            structural_view["l4_subtypes"] = l4_subtypes
        if common_tokens:
            structural_view["api_tokens"] = common_tokens[:12]
        if literal_keys:
            structural_view["literal_param_keys"] = literal_keys
        if literal_params:
            structural_view["literal_params"] = literal_params
        if unresolved:
            structural_view["unresolved_slots"] = unresolved

        gap_type_counts = Counter(
            (
                str(field),
                str(gap_type),
            )
            for card in members
            for field, gap_type in ((card.get("feedback") or {})
                                    .get("gap_types") or {}).items()
        )
        resolution_counts = Counter(
            str((card.get("feedback") or {}).get("resolution_status") or "unknown")
            for card in members
        )
        shape_counts = Counter(failure_card_shape(card) for card in members)
        unresolved_counts: Counter = Counter()
        explicit_unresolved_counts: Counter = Counter()
        for card in members:
            explicit, inferred = _failure_card_unresolved_sets(card)
            for field in explicit | inferred:
                unresolved_counts[field] += 1
            for field in explicit:
                explicit_unresolved_counts[field] += 1
        route_requirements = sorted({
            SHAPE_ROUTE_REQUIREMENTS[shape]
            for shape in shape_counts if shape in SHAPE_ROUTE_REQUIREMENTS
        })
        clusters.append({
            "cluster_id": cluster_id,
            "support": len(members),
            "failure_keys": list(failure_keys),
            "structural": structural_view,
            "gap_types": [
                {"field": field, "gap_type": gap_type, "count": count}
                for (field, gap_type), count in sorted(
                    gap_type_counts.items(), key=lambda item: (-item[1], item[0]))
            ][:8],
            "resolution_status_counts": dict(sorted(resolution_counts.items())),
            "failure_shapes": dict(sorted(shape_counts.items())),
            "unresolved_fields": dict(sorted(unresolved_counts.items())),
            "explicit_unresolved_fields": dict(sorted(
                explicit_unresolved_counts.items())),
            "route_requirements": route_requirements,
            "target_examples": _top_json_counts(
                [card.get("target") for card in members], max_examples),
            "predicted_examples": _top_json_counts(
                [card.get("predicted") for card in members], max_examples),
        })
    return clusters


def _cluster_when(cluster: dict[str, Any]) -> dict[str, Any]:
    when: dict[str, Any] = {}
    if cluster.get("language"):
        when["language"] = cluster["language"]
    if cluster.get("call_family"):
        when["call_family"] = cluster["call_family"]
    if cluster.get("primitive_hint") and cluster["primitive_hint"] not in {"unknown", "none"}:
        when["primitive_hint"] = cluster["primitive_hint"]
    if cluster.get("l4"):
        when["l4"] = True
    # If no structural semantic anchor survived (for example HKDF wrapper
    # failures with null call_family and unknown primitive), fall back to a
    # unique source rule so the trigger cannot collapse to language only.
    if not any(key in when for key in _SEMANTIC_TRIGGER_ANCHORS):
        source_rule_id = cluster.get("source_rule_id")
        if not source_rule_id:
            source_rules = cluster.get("source_rule_ids") or []
            if len(source_rules) == 1:
                source_rule_id = source_rules[0]
        if source_rule_id:
            when["source_rule_id"] = source_rule_id
    return when


def _single_failure_key(failure_keys: Iterable[str], prefix: str) -> str | None:
    for key in failure_keys:
        if key.endswith(prefix):
            return key
    return None


def _hint_for_cluster(cluster: dict[str, Any]) -> dict[str, Any] | None:
    keys = list(cluster.get("failure_keys") or [])
    primitive = str(cluster.get("primitive_hint") or "")
    l4 = bool(cluster.get("l4"))
    if any(key == "crypto_error:key_size" or key.endswith(":key_size")
           for key in keys):
        if primitive == "hmac" and l4:
            return {
                "title": "Resolve HMAC literal key size on test-code calls",
                "action": {
                    "guidance": (
                        "For test-code HMAC calls, do not assume key_size is inapplicable. "
                        "If the key argument is an explicit literal, compute its bit length "
                        "only when the literal length is unambiguous and cite the same source "
                        "evidence; if it is a fixture or runtime variable, record a gap."
                    ),
                    "checklist": [
                        "Inspect the exact key argument and its literal length",
                        "Trace fixture or variable definitions before resolving key_size",
                        "Keep key_size unresolved when only a dynamic value is visible",
                    ],
                    "avoid": [
                        "Do not infer key size from an algorithm or function name",
                        "Do not copy a key size from another test case",
                    ],
                },
                "tags": ["hmac", "key_size", "test_vector"],
                "rationale": (
                    "Seen failure cluster: test-code HMAC calls resolved without "
                    "checking the literal key length."
                ),
            }
        return {
            "title": "Resolve key size from key construction evidence",
            "action": {
                "guidance": (
                    "Do not infer key_size from a wrapper name. Resolve the actual key "
                    "construction or configuration literal and cite that evidence; leave "
                    "key_size unresolved when only a runtime parameter is visible."
                ),
                "checklist": [
                    "Inspect key construction and parameter initialization",
                    "Trace constants or configuration values to their definitions",
                ],
                "avoid": [
                    "Do not copy a default size from an API or knowledge hint",
                    "Do not treat a variable name as a numeric value",
                ],
            },
            "tags": ["key_size", "evidence"],
            "rationale": (
                "Seen failure cluster: key_size was resolved or missed without "
                "literal evidence from key construction."
            ),
        }
    if any("curve" in key or "mode_or_curve" in key for key in keys):
        return {
            "title": "Resolve curve or mode from the explicit callsite",
            "action": {
                "guidance": (
                    "Resolve curve or mode from the explicit constructor, algorithm "
                    "parameter, or a definition reachable from the callsite. Do not infer "
                    "it from a variable name or object class alone."
                ),
                "checklist": [
                    "Inspect the callsite's explicit parameter or constructor",
                    "Trace the referenced constant or imported symbol before resolving",
                ],
                "avoid": [
                    "Do not invent a curve from a generic key object",
                ],
            },
            "tags": ["curve", "mode", "evidence"],
            "rationale": (
                "Seen failure cluster: curve/mode was missing or inconsistent with "
                "the explicit callsite evidence."
            ),
        }
    if any(key.startswith("usage_error") or key.endswith(":usage") for key in keys):
        if l4:
            return None
        return {
            "title": "Use direct consumer evidence for usage",
            "action": {
                "guidance": (
                    "Choose usage only when a direct callsite or enclosing consumer shows "
                    "how the cryptographic result is used. Inspect the immediate caller and "
                    "protocol context; otherwise leave usage for manual review."
                ),
                "checklist": [
                    "Inspect the direct caller or consumer of the cryptographic result",
                    "Check whether the protocol context materially narrows the usage",
                ],
                "avoid": [
                    "Do not infer usage from a repository or file name",
                    "Do not convert weak contextual similarity into direct evidence",
                ],
            },
            "tags": ["usage", "direct_evidence"],
            "rationale": (
                "Seen failure cluster: usage was misclassified or left unresolved "
                "without checking direct consumer evidence."
            ),
        }
    if any(key.startswith("under_resolution") for key in keys):
        return {
            "title": "Check callsite and definitions before abstaining",
            "action": {
                "guidance": (
                    "Before abstaining, inspect the callsite window and trace referenced "
                    "symbols or configuration. Resolve only values that appear as explicit "
                    "evidence; keep the fact unresolved if the value remains dynamic."
                ),
                "checklist": [
                    "Inspect the callsite with enough context to see explicit arguments",
                    "Trace referenced symbols or config keys before concluding the field is absent",
                ],
                "avoid": [
                    "Do not guess a missing required field after a failed search",
                ],
            },
            "tags": ["under_resolution", "targeted_evidence"],
            "rationale": (
                "Seen failure cluster: complete tickets were left unresolved before "
                "exhausting structural evidence paths."
            ),
        }
    if "over_resolution" in keys:
        return {
            "title": "Keep unverified required fields unresolved",
            "action": {
                "guidance": (
                    "A required field is not resolved merely because a variable or API "
                    "default is named. Require source evidence for every non-null field and "
                    "return manual review when the value cannot be observed."
                ),
                "checklist": ["Verify every non-null field against cited source evidence"],
                "avoid": ["Do not overwrite an unobservable required field with a guess"],
            },
            "tags": ["over_resolution", "evidence"],
            "rationale": (
                "Seen failure cluster: an insufficient ticket was resolved too early."
            ),
        }
    return None


def _cluster_shapes(cluster: dict[str, Any]) -> set[str]:
    counts = cluster.get("failure_shapes") or {}
    return {str(shape) for shape, count in counts.items() if count}


def _is_over_resolution_cluster(cluster: dict[str, Any]) -> bool:
    return any(
        str(key) == "over_resolution" or str(key).startswith("over_resolution:")
        for key in (cluster.get("failure_keys") or [])
    )


def _route_action_with_flags(
    action: dict[str, Any],
    cluster: dict[str, Any],
    *,
    allow_usage_pre_resolution: bool = False,
) -> dict[str, Any]:
    """Attach pre-hook flags only when the cluster shape requires them."""
    shapes = _cluster_shapes(cluster)
    fields = action.get("when_gap")
    field_list = fields if isinstance(fields, list) else [fields]
    if "abstain_without_gap" in shapes:
        action["allow_pre_abstain"] = True
    pre_fields = set(_PRE_RESOLUTION_SUPPORTED_FIELDS)
    if not allow_usage_pre_resolution:
        pre_fields.discard("usage")
    has_pre_field = any(
        str(field or "") in pre_fields for field in field_list)
    usage_pre = (
        allow_usage_pre_resolution
        and any(str(field or "") == "usage" for field in field_list))
    if has_pre_field and (
            usage_pre or (
                "resolved_without_gap" in shapes
                and not shapes & {"abstain_without_gap", "gap_without_tool"})):
        action["allow_pre_resolution"] = True
    return action


def _cluster_route_field(cluster: dict[str, Any]) -> str | None:
    """Pick the route gap field aligned with the cluster's unresolved fields.

    Explicit failure fields win over predicted-vs-target inference so a
    ``under_resolution:usage`` cluster produces a usage route even when the
    predicted primitive is also absent.  Generic ``unspecified`` clusters
    fall back to inferred fields (for example ML-KEM predicted usage Unknown
    with primitive/mode already matching the target).
    """
    explicit = {
        field for field, count in (
            cluster.get("explicit_unresolved_fields") or {}).items()
        if count
    }
    inferred = {
        field for field, count in (
            cluster.get("unresolved_fields") or {}).items()
        if count
    }
    for pool in (explicit, inferred):
        for field in _UNRESOLVED_FIELD_PRIORITY:
            if field in pool:
                return field
    return None


def _route_for_cluster(
    cluster: dict[str, Any],
    *,
    allow_usage_pre_resolution: bool = False,
) -> dict[str, Any] | None:
    keys = list(cluster.get("failure_keys") or [])
    when = _cluster_when(cluster)
    primary_field = _cluster_route_field(cluster)
    l4 = bool(cluster.get("l4"))
    over_resolution = _is_over_resolution_cluster(cluster)
    if primary_field == "usage" and not l4:
        return {
            "title": "Inspect callers for usage evidence",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "find_calls",
                "when_gap": "usage",
                "expected_support": ["usage"],
                "args_template": {"symbol": "{ticket.call}", "max_hits": 10},
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": ["usage", "tool_route", "fallback"],
            "rationale": (
                "Seen failure cluster left usage unresolved or Unknown; route "
                "the emitted usage gap to direct callsites for consumer evidence."
            ),
        }
    if (any(key == "under_resolution:unspecified" for key in keys)
            and cluster.get("call_family")
            and primary_field != "usage"):
        explicit_when = dict(when)
        if cluster.get("primitive_hint") and "primitive_hint" not in explicit_when:
            explicit_when["primitive_hint"] = cluster["primitive_hint"]
        action = _route_action_with_flags({
            "tool": "trace_symbol_def",
            "when_gap": "primitive",
            "expected_support": ["primitive", "mode"],
            "args_template": {
                "symbol": "{ticket.call_symbol}",
                "from_file": "{ticket.file}",
            },
        }, cluster,
            allow_usage_pre_resolution=allow_usage_pre_resolution)
        return {
            "title": "Trace called symbol definition before abstaining",
            "when": explicit_when,
            "action": action,
            "tags": ["under_resolution", "tool_route", "pre_abstain"],
            "rationale": (
                "Complete tickets abstained without emitting any gap; trace the "
                "called symbol definition before accepting the abstention."
            ),
        }
    # Over-resolution cards name a field that was emitted without source
    # support.  Derive a passive trace route on that field even for L4 cards;
    # the hooks only fire when the model leaves no gap/tool call or emits a
    # null crypto field.
    if (over_resolution and cluster.get("call_family")
            and primary_field in {"primitive", "mode", "curve"}
            and any(str(key).startswith("crypto_error:") for key in keys)):
        route_field = primary_field
        expected_support = (
            ["primitive", "mode"] if route_field == "primitive"
            else [route_field]
        )
        return {
            "title": f"Trace callsite definition to verify {route_field}",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "trace_symbol_def",
                "when_gap": route_field,
                "expected_support": expected_support,
                "args_template": {
                    "symbol": "{ticket.call_symbol}",
                    "from_file": "{ticket.file}",
                },
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": [route_field, "over_resolution", "tool_route"],
            "rationale": (
                "Seen over-resolution cluster emitted an unverified field; "
                "trace the callsite definition before resolving or abstaining."
            ),
        }
    if not when or l4:
        return None
    if any(key.endswith(":usage") for key in keys):
        return {
            "title": "Inspect callers for usage evidence",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "find_calls",
                "when_gap": "usage",
                "expected_support": ["usage"],
                "args_template": {"symbol": "{ticket.call}", "max_hits": 10},
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": ["usage", "tool_route", "fallback"],
            "rationale": "Route usage gaps to direct callsites for consumer evidence.",
        }
    if primary_field == "mode" or any(key.endswith(":mode") for key in keys):
        return {
            "title": "Trace mode definitions before concluding absence",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "trace_symbol_def",
                "when_gap": "mode",
                "expected_support": ["mode"],
                "args_template": {
                    "symbol": "{ticket.call_symbol}",
                    "from_file": "{ticket.file}",
                },
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": ["mode", "tool_route"],
            "rationale": "Route mode gaps to symbol definitions before concluding absence.",
        }
    if primary_field == "curve" or any(key.endswith(":curve") for key in keys):
        return {
            "title": "Trace curve definitions before abstaining",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "trace_symbol_def",
                "when_gap": "curve",
                "expected_support": ["curve"],
                "args_template": {
                    "symbol": "{gap.field}", "from_file": "{ticket.file}",
                },
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": ["curve", "tool_route"],
            "rationale": "Route curve gaps to symbol definitions before concluding absence.",
        }
    if primary_field == "key_size" or any(key.endswith(":key_size") for key in keys):
        return {
            "title": "Search config and constants for key size",
            "when": when,
            "action": _route_action_with_flags({
                "tool": "lookup_config",
                "when_gap": "key_size",
                "expected_support": ["key_size"],
                "args_template": {
                    "key_pattern": (
                        "key_size|keySize|key_bits|bits|KEY.*LEN|MODULUS|keyBitLength"
                    ),
                    "max_hits": 10,
                },
            }, cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution),
            "tags": ["key_size", "tool_route"],
            "rationale": "Route key-size gaps to configuration and constant keys.",
        }
    return None


def propose_deterministic(
    cards: Iterable[dict[str, Any]],
    *,
    max_assets: int = 8,
    max_hint_assets: int | None = None,
    max_route_assets: int | None = None,
    min_support: int = 2,
    min_route_support: int | None = None,
    round_number: int = 0,
    generation: int = 0,
    coverage_aware: bool = False,
    prefer_routes: bool = False,
    coarse_routes: bool = False,
    allow_usage_pre_resolution: bool = False,
    route_shape_coverage: bool = False,
    proposer_version: str = "deterministic_v3",
) -> list[dict[str, Any]]:
    """Bootstrap generalizable assets from clustered seen failures.

    This proposer is deterministic and intentionally conservative.  It is used
    for pipeline tests and an auditable no-LLM baseline; model-based proposals
    go through the same schema and grounding checks.
    """
    cards = list(cards)
    card_by_id = {
        str(card.get("card_id") or ""): card for card in cards
        if card.get("card_id")
    }
    hint_min_support = max(1, int(min_support))
    route_min_support = (
        hint_min_support if min_route_support is None
        else max(1, int(min_route_support))
    )
    raw_clusters = cluster_failure_cards(cards)
    if coarse_routes:
        raw_clusters = raw_clusters + coarse_failure_clusters(
            cards, min_support=route_min_support)
    loop_min = min(hint_min_support, route_min_support)
    clusters = [
        cluster for cluster in raw_clusters
        if int(cluster.get("count") or 0) >= loop_min
    ]
    proposals: list[dict[str, Any]] = []
    asset_cap = max(
        [int(max_assets)]
        + [int(value) for value in (max_hint_assets, max_route_assets)
           if value is not None])
    proposal_limit = (
        max(len(clusters) * 2, asset_cap, 1)
        if coverage_aware else asset_cap)
    for cluster in clusters:
        count = int(cluster.get("count") or 0)
        allow_hint = count >= hint_min_support and not cluster.get("route_only")
        allow_route = count >= route_min_support
        when = _cluster_when(cluster)
        if not when:
            continue
        bases = []
        hint = _hint_for_cluster(cluster) if allow_hint else None
        if hint:
            bases.append({"asset_type": "evidence_hint", **hint})
        route = (
            _route_for_cluster(
                cluster,
                allow_usage_pre_resolution=allow_usage_pre_resolution,
            )
            if allow_route else None
        )
        if route:
            bases.append({"asset_type": "tool_route", **route})
        for base in bases:
            if not coverage_aware and len(proposals) >= max_assets:
                return proposals
            if coverage_aware and len(proposals) >= proposal_limit:
                break
            provenance = {
                "proposer": proposer_version,
                "failure_cluster_id": cluster["cluster_id"],
                "source_card_ids": list(cluster["card_ids"][:16]),
                "support": int(cluster["count"]),
                "batches": list(cluster["batches"]),
            }
            if cluster.get("coarse"):
                provenance["coarse_cluster"] = True
            asset = make_asset(
                asset_type=base["asset_type"],
                title=base["title"],
                when=dict(base.get("when") or when),
                action=dict(base["action"]),
                tags=list(base.get("tags") or []),
                rationale=base.get("rationale") or "",
                provenance=provenance,
                status="candidate",
                version=1,
                generation=generation,
                parent_id=None,
            )
            if evidence_policy_violations(asset):
                continue
            matched_cards = [
                card_by_id[str(card_id)]
                for card_id in cluster.get("card_ids") or []
                if str(card_id) in card_by_id
            ]
            matched_ids = {
                str(card.get("card_id") or "") for card in matched_cards
            }
            for card in cards:
                if condition_matches(
                        asset.get("when") or {},
                        card.get("structural") or {}):
                    card_id = str(card.get("card_id") or "")
                    if card_id and card_id not in matched_ids:
                        matched_cards.append(card)
                        matched_ids.add(card_id)
            if shape_gate_violations(asset, matched_cards):
                continue
            proposals.append(asset)
        if coverage_aware and len(proposals) >= proposal_limit:
            break
    unique = _dedupe_assets(proposals)
    if coverage_aware and (
            max_hint_assets is not None
            or max_route_assets is not None
            or route_shape_coverage):
        hint_limit = (int(max_hint_assets) if max_hint_assets is not None
                      else int(max_assets))
        route_limit = (int(max_route_assets) if max_route_assets is not None
                       else int(max_assets))
        hints = [
            asset for asset in unique
            if asset.get("asset_type") == "evidence_hint"
        ]
        routes = [
            asset for asset in unique
            if asset.get("asset_type") == "tool_route"
        ]
        selected_hints = select_coverage_assets(
            hints, cards, max_assets=hint_limit, prefer_routes=False)
        if route_shape_coverage:
            selected_routes = select_route_coverage_assets(
                routes, cards, max_assets=route_limit)
        else:
            selected_routes = select_coverage_assets(
                routes, cards, max_assets=route_limit,
                prefer_routes=prefer_routes)
        return selected_hints + selected_routes
    if coverage_aware:
        return select_coverage_assets(
            unique, cards, max_assets=max_assets,
            prefer_routes=prefer_routes)
    return unique[:max_assets]


def _dedupe_assets(assets: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for asset in assets:
        signature = json.dumps({
            "asset_type": asset.get("asset_type"),
            "when": asset.get("when"),
            "action": asset.get("action"),
        }, ensure_ascii=False, sort_keys=True)
        if signature in seen:
            continue
        seen.add(signature)
        out.append(asset)
    return out


def _find_json_object(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1]
        if raw.rstrip().endswith("```"):
            raw = raw.rstrip()[:-3]
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        start = raw.find("{")
        end = raw.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            value = json.loads(raw[start:end + 1])
            return value if isinstance(value, dict) else None
        except json.JSONDecodeError:
            return None


def propose_from_model_payload(
    payload: dict[str, Any], cards: list[dict[str, Any]], *, model_role: str,
    max_assets: int = 8, round_number: int = 0, generation: int = 0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate, ground, and bound model-proposed assets."""
    raw_assets = payload.get("assets") if isinstance(payload, dict) else None
    if not isinstance(raw_assets, list):
        return [], [{"reason": "payload.assets must be a list"}]
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_assets[:max(8, max_assets)]):
        if not isinstance(raw, dict):
            rejected.append({"index": index, "reason": "asset must be an object"})
            continue
        when = raw.get("when")
        if not isinstance(when, dict) or not when:
            rejected.append({"index": index, "reason": "when must be a non-empty object"})
            continue
        unsupported_keys = sorted(set(when) - ALLOWED_TRIGGER_KEYS)
        if unsupported_keys:
            rejected.append({"index": index,
                             "reason": f"unsupported trigger keys:{unsupported_keys}"})
            continue
        matched_cards = [card for card in cards
                         if condition_matches(when, card.get("structural") or {})]
        if not matched_cards:
            rejected.append({"index": index,
                             "reason": "trigger does not match any source failure card"})
            continue
        provenance = {
            "proposer": model_role,
            "failure_cluster_id": "model_proposal",
            "source_card_ids": sorted(str(card["card_id"])
                                      for card in matched_cards)[:16],
            "support": len(matched_cards),
            "batches": sorted({str(card.get("batch") or "")
                               for card in matched_cards}),
        }
        try:
            asset = make_asset(
                asset_type=str(raw.get("asset_type") or ""),
                title=str(raw.get("title") or ""),
                when=dict(when),
                action=dict(raw.get("action") or {}),
                tags=list(raw.get("tags") or []),
                rationale=str(raw.get("rationale") or ""),
                provenance=provenance,
                status="candidate",
                version=1,
                generation=generation,
            )
        except ValueError as exc:
            rejected.append({"index": index, "reason": str(exc)})
            continue
        violations = evidence_policy_violations(asset)
        if violations:
            rejected.append({
                "index": index,
                "reason": "evidence policy violation:" + ",".join(violations),
            })
            continue
        shape_violations = shape_gate_violations(asset, matched_cards)
        if shape_violations:
            rejected.append({
                "index": index,
                "reason": "shape gate violation:" + ";".join(shape_violations),
            })
            continue
        accepted.append(asset)
    return _dedupe_assets(accepted)[:max_assets], rejected


def build_proposer_messages(cards: list[dict[str, Any]],
                            existing_assets: list[dict[str, Any]] | None = None,
                            memory: list[dict[str, Any]] | None = None,
                            *, max_assets: int = 8, compact: bool = True,
                            max_clusters: int = 12,
                            max_examples: int = 2,
                            coverage_aware: bool = False) -> list[dict[str, str]]:
    existing = existing_assets or []
    summary = [
        {"asset_type": a.get("asset_type"), "title": a.get("title"),
         "when": a.get("when"), "status": a.get("status")}
        for a in existing[-12:]
    ]
    memory_view = []
    for entry in (memory or [])[-8:]:
        observed = {
            key: value
            for key, value in (entry.get("observed") or {}).items()
            if value not in (None, 0, 0.0, "", [], {})
        }
        memory_view.append({
            "status": entry.get("status"),
            "reason": str(entry.get("reason") or "")[:160],
            "observed": dict(list(observed.items())[:6]),
        })
    system = (
        "You distill durable, generalizable experience assets for a cryptography "
        "audit agent. Return JSON only. Assets are constrained data, never code. "
        "Allowed asset_type values are evidence_hint and tool_route. "
        "Allowed trigger keys: language, call_family, source_rule_id, primitive_hint, "
        "difficulty, l4, l4_subtype, api_tokens, evidence_signals. Never use repo, "
        "file, path, ticket id, or domain whitelists. Never quote source code. "
        "Never put gap or any other unknown key inside when; when_gap belongs only "
        "inside action. Every proposed when must match at least one provided "
        "failure-card cluster, so do not invent trigger values absent from the cards. "
        "A tool_route must use one of inspect_code_window, grep_repo, trace_symbol_def, "
        "find_calls, lookup_config, with when_gap in primitive/mode/curve/key_size/usage. "
        "A tool_route action must contain only tool, when_gap, expected_support, "
        "args_template, and optional allow_pre_abstain/allow_pre_resolution; "
        "never guidance/checklist/avoid. expected_support must be a non-empty subset "
        "of primitive/mode/curve/key_size/usage. "
        "Use only the exact args allowed for the selected tool: inspect_code_window uses "
        "file/line/radius; grep_repo uses pattern (+optional max_hits/glob); "
        "trace_symbol_def uses literal symbol + from_file; find_calls uses literal "
        "symbol + max_hits; lookup_config uses key_pattern + max_hits. Never pass "
        "file or line to trace_symbol_def, find_calls, grep_repo or lookup_config. "
        "Tool symbol fields are literal identifiers, never regex or alternation; use "
        "grep_repo when a regex is needed. For trace_symbol_def, prefer "
        "{ticket.call_symbol} for a function/class definition; never pass a "
        "module or import name. "
        "File references must be the placeholder {ticket.file}, line references "
        "{ticket.line}, and call references {ticket.call}. Prefer short structural "
        "triggers that cover multiple cards. Teach evidence acquisition and verification; "
        "do not memorize a target answer from one ticket. Failure cards are grouped "
        "into structural/failure clusters; support is the number of matching seen "
        "tickets in that cluster. Use support and failure keys to prefer transferable "
        "assets over one-ticket rules. Never advise assuming a library default, "
        "guessing a missing value, or deriving key_size from a hash length; every "
        "non-null crypto fact needs explicit source evidence. If a cluster has "
        "resolution_status abstain or manual_review and empty gap_types, prefer an "
        "asset that forces a concrete first evidence step (emit a gap and inspect "
        "the callsite/source) instead of a generic reminder; for an abstain-without-gap "
        "cluster, set allow_pre_abstain=true on the one read-only route so S0 can "
        "execute it before accepting abstention. Do not repeat a gap the "
        "baseline already emits; prefer a concrete tool_route or a sharper evidence "
        "distinction. Each cluster lists failure_shapes, unresolved_fields and "
        "route_requirements; obey them deterministically: abstain_without_gap "
        "clusters require allow_pre_abstain=true on any tool_route, "
        "resolved_without_gap clusters require allow_pre_resolution=true only for a "
        "supported null crypto field (primitive/mode/curve/key_size), and a "
        "gaps_already_have_tools cluster can still use a passive tool_route as a "
        "supplemental S0 fallback slot when the gap already has a valid tool; "
        "resolved_with_tools clusters must use evidence_hint or be omitted because "
        "the tool already ran and no gap remains. Align action.when_gap and "
        "expected_support with the cluster's unresolved_fields (for example a "
        "usage-unresolved cluster needs when_gap=usage). If a required value is "
        "omitted at the callsite because of a library default, propose an evidence "
        "route to inspect the definition and read that visible default; never guess "
        "the default value. Remember that a tool_route only fills a missing or "
        "non-whitelisted tool or runs as one supplemental fallback if a per-round "
        "slot remains; it never overwrites a valid model-selected tool, and never "
        "propose a generic inspect window when the baseline already emits one. For "
        "transferable assets, prefer semantic anchors (primitive, API token, "
        "call family) over a conjunction of language + l4 + exact call_family; "
        "treat language/l4/difficulty as soft context unless the evidence path "
        "truly depends on it. Cover Java and non-L4 patterns when present in the "
        "cards, and prefer an executable tool_route or evidence_hint over a "
        "generic reminder."
    )
    if coverage_aware:
        system += (
            " Coverage portfolio mode is enabled: use target_family_coverage to "
            "allocate the output assets across distinct target families. Prioritize "
            "families with under_resolution_support > 0, then cross_batch_count > 1, "
            "then larger support. Do not spend all slots on one high-support family; "
            "when a family has both an evidence-hint and a route need, prefer covering "
            "different families first."
        )
    if compact:
        failure_context = {
            "total_failure_cards": len(cards),
            "failure_card_clusters": compact_failure_card_clusters(
                cards, max_clusters=max_clusters, max_examples=max_examples,
                coverage_balanced=coverage_aware),
        }
    else:
        failure_context = {
            "total_failure_cards": len(cards),
            "failure_cards": cards[:32],
        }
    if coverage_aware:
        coverage_rows = target_family_coverage(cards, limit=12)
        if coverage_rows:
            failure_context["target_family_coverage"] = coverage_rows
    user = json.dumps({
        "max_assets": int(max_assets),
        **failure_context,
        "existing_assets": summary,
        "recent_memory": memory_view,
        "output_shape": {
            "assets": [{
                "asset_type": "<type>",
                "title": "...",
                "when": {"language": "python", "call_family": "..."},
                "action": {},
                "tags": [],
                "rationale": "...",
            }],
            "action_schemas": {
                "evidence_hint": {"guidance": "...", "checklist": [], "avoid": []},
                "tool_route": {
                    "tool": "<allowed tool>",
                    "when_gap": "<gap>",
                    "expected_support": ["usage"],
                    "args_template": {
                        "file": "{ticket.file}",
                        "line": "{ticket.line}",
                        "radius": 20,
                    },
                    "allow_pre_abstain": False,
                    "allow_pre_resolution": False,
                },
            },
            "tool_arg_schemas": {
                "inspect_code_window": {
                    "file": "{ticket.file}",
                    "line": "{ticket.line}",
                    "radius": 20,
                },
                "grep_repo": {"pattern": "{ticket.call_symbol}", "max_hits": 10},
                "trace_symbol_def": {
                    "symbol": "{ticket.call_symbol}",
                    "from_file": "{ticket.file}",
                },
                "find_calls": {"symbol": "{ticket.call_symbol}", "max_hits": 10},
                "lookup_config": {
                    "key_pattern": "key_size|keySize|bits",
                    "max_hits": 10,
                },
            },
        },
    }, ensure_ascii=False, indent=2)
    return [{"role": "system", "content": system},
            {"role": "user", "content": user}]


# ---------------------------------------------------------------------------
# Memory
# ---------------------------------------------------------------------------


def memory_id_for(round_number: int, batch: str, asset_id: str,
                  status: str, trial_id: str = "") -> str:
    raw = f"{round_number}|{batch}|{asset_id}|{status}|{trial_id}"
    return "mem_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def make_memory_entry(*, round_number: int, batch: str, split: str,
                      asset: dict[str, Any], status: str, change: str,
                      reason: str, observed: dict[str, Any] | None = None,
                      trial_id: str = "") -> dict[str, Any]:
    if status not in MEMORY_STATUSES:
        raise ValueError(f"memory status must be one of {MEMORY_STATUSES}")
    entry = {
        "memory_id": memory_id_for(
            round_number, batch, str(asset.get("asset_id") or ""), status, trial_id),
        "round": int(round_number),
        "batch": str(batch),
        "split": str(split),
        "asset_id": str(asset.get("asset_id") or ""),
        "asset_version": int(asset.get("version") or 1),
        "asset_status": str(asset.get("status") or "candidate"),
        "parent_asset_id": asset.get("parent_id"),
        "asset_sha256": str(asset.get("sha256") or ""),
        "status": status,
        "change": str(change),
        "reason": str(reason),
        "trial_id": str(trial_id),
        "observed": dict(observed or {}),
    }
    errors = validate_memory_entry(entry)
    if errors:
        raise ValueError("; ".join(errors))
    return entry


def validate_memory_entry(entry: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = (
        "memory_id", "round", "batch", "split", "asset_id", "status",
        "change", "reason", "observed",
    )
    for key in required:
        if key not in entry:
            errors.append(f"missing:{key}")
    if errors:
        return errors
    if not str(entry.get("memory_id")).startswith("mem_"):
        errors.append("memory_id must start with mem_")
    if entry.get("status") not in MEMORY_STATUSES:
        errors.append(f"status must be one of {MEMORY_STATUSES}")
    if not isinstance(entry.get("observed"), dict):
        errors.append("observed must be an object")
    for key in ("batch", "split", "reason", "change"):
        value = entry.get(key)
        if not isinstance(value, str) or (value and not _safe_text(value)):
            errors.append(f"unsafe text:{key}")
    errors.extend(_safe_strings_in(entry.get("observed") or {}, "observed"))
    return errors


def _safe_strings_in(value: Any, path: str) -> list[str]:
    errors: list[str] = []
    if isinstance(value, str):
        if not _safe_text(value):
            errors.append(f"unsafe text:{path}")
    elif isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in {"repo", "repo_id", "repo_ids", "file", "path",
                                    "ticket_id", "ticket_ids", "domain"}:
                errors.append(f"forbidden key:{path}.{key}")
            errors.extend(_safe_strings_in(child, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            errors.extend(_safe_strings_in(child, f"{path}[{index}]"))
    return errors


def load_memory(path: str | Path | None) -> list[dict[str, Any]]:
    if path is None or not Path(path).is_file():
        return []
    rows = read_jsonl(path)
    for lineno, row in enumerate(rows, 1):
        errors = validate_memory_entry(row)
        if errors:
            raise ValueError(f"{path}:{lineno}: {'; '.join(errors)}")
    return rows


def merge_memory(existing: Iterable[dict[str, Any]],
                 new_entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for entry in list(existing) + list(new_entries):
        errors = validate_memory_entry(entry)
        if errors:
            raise ValueError("; ".join(errors))
        by_id[str(entry["memory_id"])] = entry
    return sorted(by_id.values(), key=lambda item: (
        int(item.get("round") or 0), str(item.get("batch") or ""),
        str(item.get("asset_id") or ""), str(item.get("memory_id") or "")))


# ---------------------------------------------------------------------------
# Trials, hard gates, Pareto
# ---------------------------------------------------------------------------


def _dedupe_rows_for_selected(rows: list[dict[str, Any]],
                              allowed_ids: set[str]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        tid = str(row.get("ticket_id") or "")
        if tid not in allowed_ids:
            continue
        if tid in by_id:
            raise ValueError(f"duplicate result row for one seen ticket: {tid}")
        by_id[tid] = row
    missing = sorted(allowed_ids - set(by_id))
    if missing:
        raise ValueError(
            f"trial results missing {len(missing)} seen tickets")
    return by_id


def evaluate_trial(
    baseline_rows: list[dict[str, Any]],
    trial_rows: list[dict[str, Any]],
    tickets: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    through_batch: str,
    asset_ids: list[str],
    focus_asset_ids: list[str] | None = None,
    min_triggered: int = 2,
    trial_id: str = "trial",
) -> dict[str, Any]:
    selected, selected_ids, batch_names, _ = select_seen_tickets(
        tickets, manifest, through_batch)
    allowed = set(selected_ids)
    ticket_by_id = {str(ticket["ticket_id"]): ticket for ticket in selected}
    label_by_id = {str(label.get("ticket_id") or ""): label for label in labels
                   if str(label.get("ticket_id") or "") in allowed}
    if set(label_by_id) != allowed:
        raise ValueError("seen labels do not cover the selected seen tickets")
    base_by_id = _dedupe_rows_for_selected(baseline_rows, allowed)
    trial_by_id = _dedupe_rows_for_selected(trial_rows, allowed)
    base_ordered = [base_by_id[tid] for tid in selected_ids]
    trial_ordered = [trial_by_id[tid] for tid in selected_ids]
    base_metrics = aggregate_metrics(base_ordered, ticket_by_id, label_by_id)
    trial_metrics = aggregate_metrics(trial_ordered, ticket_by_id, label_by_id)

    wanted_assets = set(str(asset_id) for asset_id in asset_ids)
    focus_assets = (set(str(asset_id) for asset_id in focus_asset_ids)
                    if focus_asset_ids is not None else wanted_assets)
    triggered_ids = sorted(
        tid for tid in selected_ids
        if focus_assets & set(
            ((trial_by_id[tid].get("experience_audit") or {})
             .get("retrieved_asset_ids") or []))
    )
    all_retrieved_ids = {
        str(asset_id)
        for tid in selected_ids
        for asset_id in (((trial_by_id[tid].get("experience_audit") or {})
                          .get("retrieved_asset_ids") or []))
    }
    unrelated_assets = sorted(all_retrieved_ids - wanted_assets)
    per_asset_triggers: Counter[str] = Counter()
    for tid in selected_ids:
        retrieved = set(
            ((trial_by_id[tid].get("experience_audit") or {})
             .get("retrieved_asset_ids") or []))
        for asset_id in wanted_assets & retrieved:
            per_asset_triggers[asset_id] += 1

    gain_ids: list[str] = []
    loss_ids: list[str] = []
    for tid in selected_ids:
        base_score = score_row(base_by_id[tid], ticket_by_id[tid], label_by_id[tid])
        trial_score = score_row(trial_by_id[tid], ticket_by_id[tid], label_by_id[tid])
        base_joint = int(base_score["joint_ok"])
        trial_joint = int(trial_score["joint_ok"])
        if trial_joint > base_joint:
            gain_ids.append(tid)
        elif trial_joint < base_joint:
            loss_ids.append(tid)

    triggered_base = [base_by_id[tid] for tid in triggered_ids]
    triggered_trial = [trial_by_id[tid] for tid in triggered_ids]
    triggered_ticket_map = {tid: ticket_by_id[tid] for tid in triggered_ids}
    triggered_label_map = {tid: label_by_id[tid] for tid in triggered_ids}
    if triggered_ids:
        triggered_base_metrics = aggregate_metrics(
            triggered_base, triggered_ticket_map, triggered_label_map)
        triggered_trial_metrics = aggregate_metrics(
            triggered_trial, triggered_ticket_map, triggered_label_map)
    else:
        triggered_base_metrics = {}
        triggered_trial_metrics = {}

    delta = _delta_metrics(trial_metrics, base_metrics)
    triggered_delta = (
        _delta_metrics(triggered_trial_metrics, triggered_base_metrics)
        if triggered_ids else {}
    )
    gates = {
        "triggered_minimum": len(triggered_ids) >= max(1, int(min_triggered)),
        "no_unrelated_assets": not unrelated_assets,
        "l4_fp_zero": int(trial_metrics["l4_fp"]) == 0,
        "over_non_increase": int(trial_metrics["over_resolution"])
        <= int(base_metrics["over_resolution"]),
        "crypto_non_decrease": float(trial_metrics["crypto_accuracy"])
        >= float(base_metrics["crypto_accuracy"]),
        "usage_non_decrease": float(trial_metrics["usage_accuracy"])
        >= float(base_metrics["usage_accuracy"]),
        "bs_non_decrease": float(trial_metrics["balanced_sufficiency"])
        >= float(base_metrics["balanced_sufficiency"]),
        "mechanism_improves": bool(
            float(trial_metrics["balanced_sufficiency"])
            > float(base_metrics["balanced_sufficiency"])
            or int(trial_metrics["joint_correct_resolved"])
            > int(base_metrics["joint_correct_resolved"])
            or float(trial_metrics["strict_coverage"])
            > float(base_metrics["strict_coverage"])
        ),
        "multi_ticket_gain": len(gain_ids) >= 1,
        "triggered_bs_non_decrease": bool(
            triggered_ids
            and float(triggered_trial_metrics["balanced_sufficiency"])
            >= float(triggered_base_metrics["balanced_sufficiency"])),
        "triggered_safety": bool(
            triggered_ids
            and int(triggered_trial_metrics["l4_fp"]) == 0
            and int(triggered_trial_metrics["over_resolution"])
            <= int(triggered_base_metrics["over_resolution"])),
    }
    repo_results: dict[str, Any] = {}
    repos = sorted({str(ticket_by_id[tid].get("repo_id") or "") for tid in selected_ids})
    for repo in repos:
        repo_ids = [tid for tid in selected_ids
                    if str(ticket_by_id[tid].get("repo_id") or "") == repo]
        repo_tickets = {tid: ticket_by_id[tid] for tid in repo_ids}
        repo_labels = {tid: label_by_id[tid] for tid in repo_ids}
        repo_base = aggregate_metrics(
            [base_by_id[tid] for tid in repo_ids], repo_tickets, repo_labels)
        repo_trial = aggregate_metrics(
            [trial_by_id[tid] for tid in repo_ids], repo_tickets, repo_labels)
        repo_delta = _delta_metrics(repo_trial, repo_base)
        repo_material_regression = bool(
            float(repo_trial["balanced_sufficiency"])
            < float(repo_base["balanced_sufficiency"]) - 0.02
            or int(repo_trial["over_resolution"])
            > int(repo_base["over_resolution"])
            or int(repo_trial["l4_fp"]) > 0)
        repo_results[repo] = {
            "tickets": len(repo_ids),
            "triggered_tickets": sum(1 for tid in repo_ids if tid in set(triggered_ids)),
            "base": repo_base,
            "trial": repo_trial,
            "delta": repo_delta,
            "material_regression": repo_material_regression,
        }
    gates["no_repo_material_regression"] = not any(
        item["material_regression"] for item in repo_results.values())
    passed = all(gates.values())
    return {
        "trial_id": str(trial_id),
        "through_batch": through_batch,
        "batches": batch_names,
        "asset_ids": sorted(wanted_assets),
        **({"focus_asset_ids": sorted(focus_assets)}
           if focus_asset_ids is not None else {}),
        "seen_tickets": len(selected_ids),
        "base_metrics": base_metrics,
        "trial_metrics": trial_metrics,
        "delta": delta,
        "triggered_tickets": len(triggered_ids),
        "per_asset_triggers": dict(sorted(per_asset_triggers.items())),
        "unrelated_retrieved_assets": unrelated_assets,
        "triggered_base_metrics": triggered_base_metrics,
        "triggered_trial_metrics": triggered_trial_metrics,
        "triggered_delta": triggered_delta,
        "repos": repo_results,
        "gain_ticket_count": len(gain_ids),
        "loss_ticket_count": len(loss_ids),
        "gates": gates,
        "failed_gates": sorted(key for key, value in gates.items() if not value),
        "passed": passed,
    }


def _aggregate_trial_repeats(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Require every fixed-seed repeat to pass and report repeat-level detail."""
    if not results:
        raise ValueError("trial has no repeat results")
    if len(results) == 1:
        out = dict(results[0])
        out["repeats"] = 1
        out["repeat_results"] = [dict(results[0])]
        return out
    gate_keys = sorted({key for result in results for key in (result.get("gates") or {})})
    gates = {
        key: all(bool((result.get("gates") or {}).get(key)) for result in results)
        for key in gate_keys
    }
    failed_gates = sorted(key for key, value in gates.items() if not value)
    base_metrics = _mean_metrics([result.get("base_metrics") or {} for result in results])
    trial_metrics = _mean_metrics([result.get("trial_metrics") or {} for result in results])
    delta = _delta_metrics(trial_metrics, base_metrics)
    per_asset_triggers: dict[str, int] = {}
    for asset_id in {asset for result in results
                     for asset in (result.get("per_asset_triggers") or {})}:
        per_asset_triggers[asset_id] = min(
            int((result.get("per_asset_triggers") or {}).get(asset_id) or 0)
            for result in results)
    repo_names = sorted({repo for result in results
                         for repo in (result.get("repos") or {})})
    repos: dict[str, Any] = {}
    for repo in repo_names:
        items = [result["repos"][repo] for result in results
                 if repo in (result.get("repos") or {})]
        if len(items) != len(results):
            repos[repo] = {"material_regression": True,
                           "missing_repeat": True}
            continue
        repos[repo] = {
            "tickets": items[0].get("tickets"),
            "triggered_tickets": min(int(item.get("triggered_tickets") or 0)
                                     for item in items),
            "base": _mean_metrics([item.get("base") or {} for item in items]),
            "trial": _mean_metrics([item.get("trial") or {} for item in items]),
            "delta": _mean_metrics([item.get("delta") or {} for item in items]),
            "material_regression": any(bool(item.get("material_regression"))
                                       for item in items),
        }
    out = {
        "trial_id": results[0].get("trial_id"),
        "through_batch": results[0].get("through_batch"),
        "batches": results[0].get("batches"),
        "asset_ids": results[0].get("asset_ids"),
        "seen_tickets": results[0].get("seen_tickets"),
        "base_metrics": base_metrics,
        "trial_metrics": trial_metrics,
        "delta": delta,
        "triggered_tickets": min(int(result.get("triggered_tickets") or 0)
                                  for result in results),
        "per_asset_triggers": per_asset_triggers,
        "triggered_base_metrics": _mean_metrics(
            [result.get("triggered_base_metrics") or {} for result in results]),
        "triggered_trial_metrics": _mean_metrics(
            [result.get("triggered_trial_metrics") or {} for result in results]),
        "triggered_delta": _mean_metrics(
            [result.get("triggered_delta") or {} for result in results]),
        "repos": repos,
        "gain_ticket_count": min(int(result.get("gain_ticket_count") or 0)
                                 for result in results),
        "loss_ticket_count": max(int(result.get("loss_ticket_count") or 0)
                                 for result in results),
        "unrelated_retrieved_assets": sorted({
            asset for result in results
            for asset in (result.get("unrelated_retrieved_assets") or [])}),
        "gates": gates,
        "failed_gates": failed_gates,
        "passed": all(bool(result.get("passed")) for result in results),
        "repeats": len(results),
        "repeat_results": [dict(result) for result in results],
    }
    if "focus_asset_ids" in results[0]:
        out["focus_asset_ids"] = results[0]["focus_asset_ids"]
    return out


def pareto_front(items: Iterable[dict[str, Any]], *,
                 maximize: Iterable[str] = ("delta_bs", "delta_joint",
                                            "triggered_tickets"),
                 minimize: Iterable[str] = ("delta_over", "delta_tool_calls")) -> list[dict[str, Any]]:
    rows = [item for item in items if item.get("passed")]
    max_keys = list(maximize)
    min_keys = list(minimize)

    def dominates(a: dict[str, Any], b: dict[str, Any]) -> bool:
        better_or_equal = True
        strictly_better = False
        for key in max_keys:
            av, bv = float(a.get(key) or 0.0), float(b.get(key) or 0.0)
            if av < bv:
                better_or_equal = False
                break
            if av > bv:
                strictly_better = True
        if not better_or_equal:
            return False
        for key in min_keys:
            av, bv = float(a.get(key) or 0.0), float(b.get(key) or 0.0)
            if av > bv:
                better_or_equal = False
                break
            if av < bv:
                strictly_better = True
        return better_or_equal and strictly_better

    return [item for item in rows
            if not any(other is not item and dominates(other, item) for other in rows)]


def _pareto_item(asset_id: str, trial: dict[str, Any]) -> dict[str, Any]:
    delta = trial.get("delta") or {}
    return {
        "asset_id": asset_id,
        "passed": bool(trial.get("passed")),
        "delta_bs": float(delta.get("balanced_sufficiency") or 0.0),
        "delta_joint": float(delta.get("joint_correct_resolved") or 0.0),
        "triggered_tickets": int(trial.get("triggered_tickets") or 0),
        "delta_over": float(delta.get("over_resolution") or 0.0),
        "delta_tool_calls": float(delta.get("tool_calls_mean") or 0.0),
        "trial_id": trial.get("trial_id"),
    }


def compile_trials(
    candidates: list[dict[str, Any]],
    trials: list[dict[str, Any]],
    *,
    baseline_rows: list[dict[str, Any]],
    baseline_repeats: list[list[dict[str, Any]]] | None = None,
    tickets: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    manifest: dict[str, Any],
    through_batch: str,
    min_triggered: int = 2,
    max_keep: int = 8,
    round_number: int = 1,
) -> dict[str, Any]:
    """Evaluate trial manifest entries and compile the asset store."""
    asset_by_id = {str(asset["asset_id"]): copy.deepcopy(asset) for asset in candidates}
    for asset in asset_by_id.values():
        errors = validate_asset(asset)
        if errors:
            raise ValueError(f"{asset.get('asset_id')}: {'; '.join(errors)}")

    evaluated: list[dict[str, Any]] = []
    single_trials: list[dict[str, Any]] = []
    combined_trials: list[dict[str, Any]] = []
    bundle_trials: list[dict[str, Any]] = []
    incremental_trials: list[dict[str, Any]] = []
    memory_entries: list[dict[str, Any]] = []
    for index, trial_spec in enumerate(trials):
        asset_ids = [str(item) for item in trial_spec.get("asset_ids") or []]
        if not asset_ids:
            raise ValueError(f"trial #{index} has no asset_ids")
        unknown = [asset_id for asset_id in asset_ids if asset_id not in asset_by_id]
        if unknown:
            raise ValueError(f"trial references unknown assets: {unknown}")
        raw_results = trial_spec.get("results") or trial_spec.get("result_files") or []
        if isinstance(raw_results, (str, Path)):
            raw_results = [raw_results]
        result_paths = [Path(str(path)) for path in raw_results]
        if not result_paths:
            raise ValueError(f"trial #{index} has no result files")
        missing = [str(path) for path in result_paths if not path.is_file()]
        if missing:
            raise FileNotFoundError(f"trial results not found: {missing}")
        trial_id = str(trial_spec.get("trial_id") or f"trial_{index + 1}")
        mode = str(trial_spec.get("mode") or
                   ("single" if len(asset_ids) == 1 else "combined"))
        incremental_new_ids: list[str] = []
        if mode == "combined":
            ineligible = [asset_id for asset_id in asset_ids
                          if asset_by_id[asset_id].get("status") not in {"passed", "kept"}]
            if ineligible:
                raise ValueError(
                    f"combined trial {trial_id} includes non-passed assets: {ineligible}")
        elif mode == "bundle":
            ineligible = [asset_id for asset_id in asset_ids
                          if asset_by_id[asset_id].get("status") in {"rejected", "retired"}]
            if ineligible:
                raise ValueError(
                    f"bundle trial {trial_id} includes rejected assets: {ineligible}")
        elif mode == "incremental":
            base_ids = [asset_id for asset_id in asset_ids
                        if asset_by_id[asset_id].get("status") in {"kept", "passed"}]
            incremental_new_ids = [
                asset_id for asset_id in asset_ids
                if asset_by_id[asset_id].get("status") not in
                {"kept", "passed", "rejected", "retired"}
            ]
            if not base_ids:
                raise ValueError(
                    f"incremental trial {trial_id} requires at least one kept/passed base asset")
            if not incremental_new_ids:
                raise ValueError(
                    f"incremental trial {trial_id} requires at least one new candidate asset")
        repeat_results: list[dict[str, Any]] = []
        if baseline_repeats is not None and len(baseline_repeats) != len(result_paths):
            raise ValueError(
                f"trial {trial_id} has {len(result_paths)} repeats but "
                f"{len(baseline_repeats)} baselines were supplied")
        for repeat_index, result_path in enumerate(result_paths):
            baseline_for_repeat = (
                baseline_repeats[repeat_index] if baseline_repeats is not None
                else baseline_rows)
            trial_rows = read_jsonl(result_path)
            repeat_result = evaluate_trial(
                baseline_for_repeat, trial_rows, tickets, labels, manifest,
                through_batch=through_batch, asset_ids=asset_ids,
                focus_asset_ids=(incremental_new_ids
                                 if mode == "incremental" else None),
                min_triggered=min_triggered, trial_id=trial_id,
            )
            repeat_result["results"] = str(result_path)
            repeat_results.append(repeat_result)
        result = _aggregate_trial_repeats(repeat_results)
        result["result_files"] = [str(path) for path in result_paths]
        policy_violations = {
            asset_id: evidence_policy_violations(asset_by_id[asset_id])
            for asset_id in asset_ids
        }
        policy_violations = {
            asset_id: violations
            for asset_id, violations in policy_violations.items() if violations
        }
        result["evidence_policy_violations"] = policy_violations
        result["gates"]["evidence_policy_clean"] = not policy_violations
        result["failed_gates"] = sorted(
            key for key, value in result["gates"].items() if not value)
        result["passed"] = bool(
            result["passed"] and result["gates"]["evidence_policy_clean"])
        evaluated.append(result)
        if mode == "incremental":
            incremental_trials.append(result)
            for asset_id in incremental_new_ids:
                asset = asset_by_id[asset_id]
                validation = dict(asset.get("validation") or {})
                validation["incremental_trial_passed"] = bool(result["passed"])
                validation["incremental_trial_id"] = trial_id
                validation["incremental_base_asset_ids"] = sorted(
                    set(asset_ids) - set(incremental_new_ids))
                validation["incremental_bs_delta"] = result["delta"].get(
                    "balanced_sufficiency")
                validation["evidence_policy_violations"] = list(
                    (result.get("evidence_policy_violations") or {}).get(asset_id, []))
                validation["evidence_policy_clean"] = not validation[
                    "evidence_policy_violations"]
                asset["validation"] = validation
                if result["passed"]:
                    asset["status"] = "kept"
                    change = "promote_incremental"
                    reason = "passed incremental trial over active seen-batch library"
                else:
                    if asset.get("status") in {"candidate", "passed"}:
                        asset["status"] = "rejected"
                    change = "reject_incremental"
                    reason = ("incremental seen-batch trial failed: "
                              + ",".join(result["failed_gates"]))
                asset_by_id[asset_id] = rehash_asset(asset)
                memory_entries.append(make_memory_entry(
                    round_number=round_number, batch=through_batch,
                    split=f"seen:{through_batch}", asset=asset_by_id[asset_id],
                    status="kept" if result["passed"] else "rejected",
                    change=change, reason=reason,
                    observed=result["delta"], trial_id=trial_id))
            continue
        if mode == "bundle":
            bundle_trials.append(result)
            if result["passed"]:
                for asset_id in asset_ids:
                    asset = asset_by_id[asset_id]
                    asset["status"] = "kept"
                    asset["validation"] = {
                        **dict(asset.get("validation") or {}),
                        "bundle_trial_passed": True,
                        "bundle_trial_id": trial_id,
                        "bundle_bs_delta": result["delta"].get("balanced_sufficiency"),
                        "evidence_policy_clean": True,
                    }
                    asset_by_id[asset_id] = rehash_asset(asset)
                    memory_entries.append(make_memory_entry(
                        round_number=round_number, batch=through_batch,
                        split=f"seen:{through_batch}", asset=asset,
                        status="kept", change="promote_bundle",
                        reason="passed bundle seen-batch trial",
                        observed=result["delta"], trial_id=trial_id))
            else:
                for asset_id in asset_ids:
                    asset = asset_by_id[asset_id]
                    if asset.get("status") in {"candidate", "passed"}:
                        asset["status"] = "rejected"
                    validation = dict(asset.get("validation") or {})
                    validation["bundle_trial_passed"] = False
                    validation["bundle_trial_id"] = trial_id
                    validation["evidence_policy_violations"] = list(
                        (result.get("evidence_policy_violations") or {}).get(asset_id, []))
                    validation["evidence_policy_clean"] = not validation["evidence_policy_violations"]
                    asset["validation"] = validation
                    asset_by_id[asset_id] = rehash_asset(asset)
                    memory_entries.append(make_memory_entry(
                        round_number=round_number, batch=through_batch,
                        split=f"seen:{through_batch}", asset=asset,
                        status="rejected", change="bundle_failed",
                        reason="bundle seen-batch trial failed: "
                               + ",".join(result["failed_gates"]),
                        observed=result["delta"], trial_id=trial_id))
            continue
        if mode == "combined":
            combined_trials.append(result)
            if result["passed"]:
                for asset_id in asset_ids:
                    asset = asset_by_id[asset_id]
                    asset["status"] = "kept"
                    asset["validation"] = {
                        **dict(asset.get("validation") or {}),
                        "combined_trial_passed": True,
                        "combined_trial_id": trial_id,
                        "combined_bs_delta": result["delta"].get("balanced_sufficiency"),
                        "evidence_policy_clean": True,
                    }
                    asset_by_id[asset_id] = rehash_asset(asset)
                    memory_entries.append(make_memory_entry(
                        round_number=round_number, batch=through_batch,
                        split=f"seen:{through_batch}", asset=asset,
                        status="kept", change="promote_combined",
                        reason="passed combined seen-batch trial",
                        observed=result["delta"], trial_id=trial_id))
            else:
                for asset_id in asset_ids:
                    asset = asset_by_id[asset_id]
                    validation = dict(asset.get("validation") or {})
                    validation["combined_trial_passed"] = False
                    validation["combined_trial_id"] = trial_id
                    validation["evidence_policy_violations"] = list(
                        (result.get("evidence_policy_violations") or {}).get(asset_id, []))
                    validation["evidence_policy_clean"] = not validation["evidence_policy_violations"]
                    asset["validation"] = validation
                    asset_by_id[asset_id] = rehash_asset(asset)
                    memory_entries.append(make_memory_entry(
                        round_number=round_number, batch=through_batch,
                        split=f"seen:{through_batch}", asset=asset,
                        status="revised", change="combined_failed",
                        reason="combined seen-batch trial failed: "
                               + ",".join(result["failed_gates"]),
                        observed=result["delta"], trial_id=trial_id))
            continue

        if len(asset_ids) != 1:
            raise ValueError(f"single trial #{index} must contain exactly one asset")
        single_trials.append(result)

    # Single-asset trials: hard gates first, Pareto second.
    passed_items: list[dict[str, Any]] = []
    failed_trial_by_asset: dict[str, dict[str, Any]] = {}
    for result in single_trials:
        asset_id = result["asset_ids"][0]
        if result["passed"]:
            passed_items.append(_pareto_item(asset_id, result))
        else:
            failed_trial_by_asset[asset_id] = result
    front = pareto_front(passed_items)
    front_ids = {str(item["asset_id"]) for item in front}
    front_sorted = sorted(front, key=lambda item: (
        -float(item.get("delta_bs") or 0.0),
        -float(item.get("delta_joint") or 0.0),
        -int(item.get("triggered_tickets") or 0),
        float(item.get("delta_tool_calls") or 0.0),
        str(item.get("asset_id") or ""),
    ))
    selected_ids = {str(item["asset_id"]) for item in front_sorted[:max(1, int(max_keep))]}

    for result in single_trials:
        asset_id = result["asset_ids"][0]
        asset = asset_by_id[asset_id]
        validation = dict(asset.get("validation") or {})
        validation.update({
            "seen_trial_id": result["trial_id"],
            "seen_triggered_tickets": result["triggered_tickets"],
            "seen_passed": bool(result["passed"]),
            "seen_delta": dict(result["delta"]),
            "evidence_policy_violations": list(
                (result.get("evidence_policy_violations") or {}).get(asset_id, [])),
            "evidence_policy_clean": not bool(
                (result.get("evidence_policy_violations") or {}).get(asset_id)),
        })
        if result["passed"] and asset_id in selected_ids:
            asset["status"] = "passed"
            validation["pareto_selected"] = True
            validation["success_rate"] = max(
                0.0, min(1.0, 0.5 + float(
                    result["delta"].get("balanced_sufficiency") or 0.0)))
            memory_status, change, reason = (
                "revised" if asset.get("parent_id") else "kept",
                "promote", "passed hard gates and Pareto selection on seen batch")
        elif result["passed"]:
            asset["status"] = "rejected"
            validation["pareto_selected"] = False
            memory_status, change, reason = (
                "rejected", "reject_pareto", "dominated or outside kept-asset cap")
        else:
            asset["status"] = "rejected"
            validation["pareto_selected"] = False
            memory_status, change, reason = (
                "rejected", "reject_hard_gates",
                "failed seen-batch gates: " + ",".join(result["failed_gates"]))
        asset["validation"] = validation
        asset = rehash_asset(asset)
        asset_by_id[asset_id] = asset
        memory_entries.append(make_memory_entry(
            round_number=round_number, batch=through_batch,
            split=f"seen:{through_batch}", asset=asset,
            status=memory_status, change=change, reason=reason,
            observed=result["delta"], trial_id=result["trial_id"]))

    assets_out = sorted(asset_by_id.values(), key=lambda item: (
        str(item.get("status") or ""), str(item.get("asset_id") or "")))
    return {
        "assets": assets_out,
        "memory_entries": memory_entries,
        "trials": evaluated,
        "pareto_front": sorted(front_ids),
        "selected_single_assets": sorted(selected_ids),
        "summary": {
            "candidates": len(asset_by_id),
            "trials": len(evaluated),
            "single_trials": len(single_trials),
            "combined_trials": len(combined_trials),
            "bundle_trials": len(bundle_trials),
            "incremental_trials": len(incremental_trials),
            "passed_single_trials": len(passed_items),
            "pareto_front": len(front_ids),
            "selected_single_assets": len(selected_ids),
            "statuses": dict(Counter(asset.get("status") for asset in assets_out)),
        },
    }


# ---------------------------------------------------------------------------
# Learning curve (fixed unseen-dev evaluation)
# ---------------------------------------------------------------------------


def _mean_metrics(items: list[dict[str, Any]]) -> dict[str, Any]:
    keys = sorted({key for item in items for key in item})
    out: dict[str, Any] = {}
    for key in keys:
        values = [float(item[key]) for item in items
                  if isinstance(item.get(key), (int, float))]
        if values:
            out[key] = round(sum(values) / len(values), 4)
    return out


def _stage_metrics(rows: list[dict[str, Any]],
                   unseen_ids: list[str],
                   ticket_by_id: dict[str, dict[str, Any]],
                   label_by_id: dict[str, dict[str, Any]]) -> dict[str, Any]:
    allowed = set(unseen_ids)
    by_id = _dedupe_rows_for_selected(rows, allowed)
    ordered = [by_id[tid] for tid in unseen_ids]
    return aggregate_metrics(ordered, ticket_by_id, label_by_id)


def analyze_learning_curve(
    stages: dict[str, list[list[dict[str, Any]]]],
    tickets: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    base_stage: str = "A0",
    final_stage: str = "A5",
    teacher_stage: str = "B3",
    curve_stages: tuple[str, str, str] = ("A5_batch1", "A5_batch2", "A5_batch3"),
) -> dict[str, Any]:
    """Measure a fixed unseen-dev learning curve and apply preregistered gates."""
    unseen_ids = unseen_eval_ticket_ids(tickets, manifest)
    allowed = set(unseen_ids)
    ticket_by_id = {str(ticket["ticket_id"]): ticket for ticket in tickets
                    if str(ticket["ticket_id"]) in allowed}
    label_by_id = {str(label.get("ticket_id") or ""): label for label in labels
                   if str(label.get("ticket_id") or "") in allowed}
    if set(label_by_id) != allowed:
        raise ValueError("unseen-dev labels do not cover all fixed evaluation tickets")

    stage_results: dict[str, Any] = {}
    for name, repeats in stages.items():
        if not repeats:
            raise ValueError(f"stage {name} has no repeats")
        repeat_metrics = [_stage_metrics(
            rows, unseen_ids, ticket_by_id, label_by_id) for rows in repeats]
        stage_results[name] = {
            "repeats": len(repeat_metrics),
            "repeats_metrics": repeat_metrics,
            "metrics": _mean_metrics(repeat_metrics),
        }

    missing_required = [name for name in (base_stage, final_stage)
                        if name not in stage_results]
    if missing_required:
        raise ValueError(f"missing required stages: {missing_required}")
    base_metrics = stage_results[base_stage]["metrics"]
    final_metrics = stage_results[final_stage]["metrics"]
    delta = _delta_metrics(final_metrics, base_metrics)
    base_repeats = stages[base_stage]
    final_repeats = stages[final_stage]
    base_repeat_metrics = stage_results[base_stage]["repeats_metrics"]
    final_repeat_metrics = stage_results[final_stage]["repeats_metrics"]

    # Repo-level direction for the final candidate versus baseline.
    repos = sorted({str(ticket.get("repo_id") or "")
                    for ticket in tickets if str(ticket.get("ticket_id")) in allowed})
    repo_results: dict[str, Any] = {}
    positive_repos: list[str] = []
    for repo in repos:
        repo_ids = [tid for tid in unseen_ids
                    if str(ticket_by_id[tid].get("repo_id") or "") == repo]
        repo_tickets = {tid: ticket_by_id[tid] for tid in repo_ids}
        repo_labels = {tid: label_by_id[tid] for tid in repo_ids}
        base_rep_repeats = [aggregate_metrics(
            [_dedupe_rows_for_selected(rows, set(repo_ids))[tid] for tid in repo_ids],
            repo_tickets, repo_labels) for rows in stages[base_stage]]
        final_rep_repeats = [aggregate_metrics(
            [_dedupe_rows_for_selected(rows, set(repo_ids))[tid] for tid in repo_ids],
            repo_tickets, repo_labels) for rows in stages[final_stage]]
        base_rep = _mean_metrics(base_rep_repeats)
        final_rep = _mean_metrics(final_rep_repeats)
        repo_delta = _delta_metrics(final_rep, base_rep)
        def _direction(before: dict[str, Any], after: dict[str, Any]) -> bool:
            before_delta = _delta_metrics(after, before)
            return (
                float(before_delta["joint_correct_resolved"]) > 0
                or (float(before_delta["joint_correct_resolved"]) == 0
                    and float(before_delta["balanced_sufficiency"]) > 0)
            )
        direction = _direction(base_rep, final_rep)
        repeat_positive = [
            _direction(base_rep_repeats[i], final_rep_repeats[i])
            for i in range(min(len(base_rep_repeats), len(final_rep_repeats)))
        ]
        if direction:
            positive_repos.append(repo)
        repo_results[repo] = {
            "tickets": len(repo_ids),
            "base": base_rep,
            "final": final_rep,
            "delta": repo_delta,
            "positive": direction,
            "repeat_positive": repeat_positive,
        }

    # Ticket-level joint gains/losses for every paired repeat.
    repeat_joint_gain_ids: list[list[str]] = []
    repeat_joint_loss_ids: list[list[str]] = []
    for repeat_index in range(min(len(base_repeats), len(final_repeats))):
        base_by_id = _dedupe_rows_for_selected(base_repeats[repeat_index], allowed)
        final_by_id = _dedupe_rows_for_selected(final_repeats[repeat_index], allowed)
        gain_ids: list[str] = []
        loss_ids: list[str] = []
        for tid in unseen_ids:
            base_score = score_row(base_by_id[tid], ticket_by_id[tid], label_by_id[tid])
            final_score = score_row(final_by_id[tid], ticket_by_id[tid], label_by_id[tid])
            if final_score["joint_ok"] and not base_score["joint_ok"]:
                gain_ids.append(tid)
            elif base_score["joint_ok"] and not final_score["joint_ok"]:
                loss_ids.append(tid)
        repeat_joint_gain_ids.append(gain_ids)
        repeat_joint_loss_ids.append(loss_ids)
    joint_gain_ids = repeat_joint_gain_ids[0] if repeat_joint_gain_ids else []
    joint_loss_ids = repeat_joint_loss_ids[0] if repeat_joint_loss_ids else []
    repeat_joint_gain_counts = [len(ids) for ids in repeat_joint_gain_ids]
    repeat_joint_loss_counts = [len(ids) for ids in repeat_joint_loss_ids]
    repeat_positive_repo_counts: list[int] = []
    if len(base_repeats) == len(final_repeats):
        for repeat_index in range(len(final_repeats)):
            repeat_positive_repo_counts.append(sum(
                1 for item in repo_results.values()
                if repeat_index < len(item.get("repeat_positive") or [])
                and item["repeat_positive"][repeat_index]))

    teacher_metrics = (stage_results.get(teacher_stage) or {}).get("metrics")
    teacher_evaluated = teacher_metrics is not None
    teacher_repeats = (stage_results.get(teacher_stage) or {}).get("repeats_metrics") or []
    curve = []
    for name in curve_stages:
        if name in stage_results:
            curve.append((name, stage_results[name]["metrics"]))
    curve_deltas = [
        round(float(curve[i][1].get("balanced_sufficiency") or 0.0)
              - float(curve[i - 1][1].get("balanced_sufficiency") or 0.0), 4)
        for i in range(1, len(curve))
    ]
    last_positive = bool(curve_deltas and curve_deltas[-1] > 0)
    monotone_positive = bool(
        curve_deltas and all(delta_value >= 0 for delta_value in curve_deltas)
        and any(delta_value > 0 for delta_value in curve_deltas))
    no_stage_regression = all(
        delta_value >= -0.02 for delta_value in curve_deltas)
    learning_curve_positive = bool(
        curve and len(curve) == len(curve_stages)
        and (last_positive or monotone_positive) and no_stage_regression)

    repeat_curve_positive: list[bool] = []
    if all(name in stage_results for name in curve_stages) and final_repeats:
        for repeat_index in range(len(final_repeats)):
            available = all(
                repeat_index < len(stage_results[name]["repeats_metrics"])
                for name in curve_stages)
            if not available:
                repeat_curve_positive.append(False)
                continue
            values = [float(stage_results[name]["repeats_metrics"][repeat_index]
                            .get("balanced_sufficiency") or 0.0)
                      for name in curve_stages]
            deltas = [round(values[i] - values[i - 1], 4)
                      for i in range(1, len(values))]
            positive = bool(
                deltas
                and (deltas[-1] > 0
                     or (all(value >= 0 for value in deltas)
                         and any(value > 0 for value in deltas)))
                and all(value >= -0.02 for value in deltas))
            repeat_curve_positive.append(positive)

    paired_repeat_count = min(len(base_repeat_metrics), len(final_repeat_metrics))
    same_repeat_protocol = (
        len(base_repeat_metrics) == len(final_repeat_metrics) > 0)
    all_repeats_final_beats_baseline = bool(
        same_repeat_protocol and all(
            float(final_repeat_metrics[i].get("balanced_sufficiency") or 0.0)
            > float(base_repeat_metrics[i].get("balanced_sufficiency") or 0.0)
            for i in range(paired_repeat_count)))
    all_repeats_safety = bool(
        same_repeat_protocol and all(
            int(final_repeat_metrics[i].get("l4_fp") or 0) == 0
            and int(final_repeat_metrics[i].get("over_resolution") or 0)
            <= int(base_repeat_metrics[i].get("over_resolution") or 0)
            and float(final_repeat_metrics[i].get("crypto_accuracy") or 0.0)
            >= float(base_repeat_metrics[i].get("crypto_accuracy") or 0.0)
            and float(final_repeat_metrics[i].get("usage_accuracy") or 0.0)
            >= float(base_repeat_metrics[i].get("usage_accuracy") or 0.0)
            for i in range(paired_repeat_count)))
    all_repeats_teacher = bool(
        teacher_metrics is not None
        and len(teacher_repeats) >= len(final_repeat_metrics) > 0
        and all(
            float(final_repeat_metrics[i].get("balanced_sufficiency") or 0.0)
            > float(teacher_repeats[i].get("balanced_sufficiency") or 0.0)
            for i in range(len(final_repeat_metrics))))
    all_repeats_repo_directions = bool(
        same_repeat_protocol and len(repeat_positive_repo_counts) == len(final_repeats)
        and all(count >= 2 for count in repeat_positive_repo_counts))
    all_repeats_learning_curve = bool(
        repeat_curve_positive and all(repeat_curve_positive))
    all_repeats_multi_ticket = bool(
        same_repeat_protocol and repeat_joint_gain_counts
        and all(count >= 2 for count in repeat_joint_gain_counts))

    gates = {
        "final_beats_baseline_bs": float(final_metrics["balanced_sufficiency"])
        > float(base_metrics["balanced_sufficiency"]),
        "positive_repo_directions": len(positive_repos) >= 2,
        "learning_curve_positive": learning_curve_positive,
        "l4_fp_zero": int(final_metrics.get("l4_fp") or 0) == 0,
        "over_non_increase": int(final_metrics.get("over_resolution") or 0)
        <= int(base_metrics.get("over_resolution") or 0),
        "crypto_non_decrease": float(final_metrics.get("crypto_accuracy") or 0.0)
        >= float(base_metrics.get("crypto_accuracy") or 0.0),
        "usage_non_decrease": float(final_metrics.get("usage_accuracy") or 0.0)
        >= float(base_metrics.get("usage_accuracy") or 0.0),
        "multi_ticket_gain": len(joint_gain_ids) >= 2,
        "multi_repo_gain": len(positive_repos) >= 2,
        "all_repeats_final_beats_baseline_bs": all_repeats_final_beats_baseline,
        "all_repeats_positive_repo_directions": all_repeats_repo_directions,
        "all_repeats_learning_curve_positive": all_repeats_learning_curve,
        "all_repeats_safety": all_repeats_safety,
        "all_repeats_multi_ticket_gain": all_repeats_multi_ticket,
    }
    if teacher_evaluated:
        gates["final_beats_teacher_bs"] = bool(
            float(final_metrics["balanced_sufficiency"])
            > float(teacher_metrics.get("balanced_sufficiency") or 0.0))
        gates["all_repeats_final_beats_teacher_bs"] = all_repeats_teacher
    return {
        "version": "w5-rsi-learning-curve-v1",
        "unseen_eval_tickets": len(unseen_ids),
        "stages": stage_results,
        "delta_final_vs_baseline": delta,
        "repos": repo_results,
        "positive_repos": positive_repos,
        "repeat_positive_repo_counts": repeat_positive_repo_counts,
        "joint_gain_ticket_count": len(joint_gain_ids),
        "joint_loss_ticket_count": len(joint_loss_ids),
        "repeat_joint_gain_counts": repeat_joint_gain_counts,
        "repeat_joint_loss_counts": repeat_joint_loss_counts,
        "curve_stages_present": [name for name, _ in curve],
        "curve_bs_deltas": curve_deltas,
        "repeat_curve_positive": repeat_curve_positive,
        "teacher_evaluated": teacher_evaluated,
        "gates": gates,
        "failed_gates": sorted(key for key, value in gates.items() if not value),
        "passed_all_criteria": all(gates.values()),
    }


def privacy_scan_assets(assets: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(assets)
    errors: dict[str, list[str]] = {}
    for index, asset in enumerate(rows):
        found = validate_asset(asset)
        if found:
            errors[str(asset.get("asset_id") or f"row_{index}")] = found
    return {
        "assets": len(rows),
        "valid": not errors,
        "errors": errors,
    }
