#!/usr/bin/env python3
"""Verify the frozen seen-expansion v3 P0 guarded 23-fold candidate store.

The v3 P0 store is byte-identical to the frozen deterministic_v2 candidate
store (644 candidate rows / 36 unique assets across 23 folds), while runtime
retrieval/route guards, the conservative observed-phase preflight, the empty
non-under allowlist policy, and the no-asset prompt identity are frozen
separately.  This verifier fails if any frozen input changed, if S5 policy
values differ, if the observed-phase envelope contains a non-under event, or
if the no-asset prompt is not byte-identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from m2agent.experience import load_assets  # noqa: E402
from m2agent.s0 import (  # noqa: E402
    EvidenceUnit,
    build_messages,
    system_prompt_for_profile,
)

EXPECTED_FOLDS = 23
EXPECTED_ROWS = 644
EXPECTED_UNIQUE = 36
EXPECTED_TYPES = {"evidence_hint": 276, "tool_route": 368}
EXPECTED_PREFLIGHT_VERSION = "w5-seen-expansion-v3-p0-preflight-v2"
EXPECTED_PREFLIGHT_FOLDS = 23
EXPECTED_PREFLIGHT_TICKETS = 566
EXPECTED_ENVELOPE_EVENTS = 8
EXPECTED_ENVELOPE_UNDER = 8
EXPECTED_ENVELOPE_NON_UNDER = 0
EXPECTED_PHASE_COUNTS = {"fallback": 8}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_file_map(
    base: Path,
    entries: dict[str, str],
    *,
    require: bool,
    label: str,
    errors: list[str],
    checked: list[dict[str, str]],
) -> None:
    for rel, expected in sorted(entries.items()):
        path = base / rel
        if not path.is_file():
            if require:
                errors.append(f"missing {label} file: {rel}")
            continue
        actual = _sha256(path)
        if actual != expected:
            errors.append(
                f"{label} hash mismatch: {rel} expected={expected} actual={actual}")
        checked.append({"path": rel, "sha256": actual, "scope": label})


def _prompt_identity_errors(scope: dict) -> list[str]:
    errors: list[str] = []
    ticket = {
        "ticket_id": "T-freeze-prompt",
        "repo_id": "repo_freeze",
        "file": "src/example.py",
        "line": 1,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "AES",
            "call": "Cipher.getInstance",
            "unresolved_slots": ["usage"],
            "literal_params": {},
        },
    }
    evidence = [EvidenceUnit(
        evidence_id="ev_0",
        kind="local",
        summary="initial candidate window",
        file_path="src/example.py",
        start_line=1,
        end_line=1,
        raw_code="",
        source_tool="preview",
    )]
    base_messages = build_messages(
        ticket, {}, evidence, schema_profile="expansion-v1")
    empty_messages = build_messages(
        ticket, {}, evidence, experience_hints=[],
        schema_profile="expansion-v1")
    none_messages = build_messages(
        ticket, {}, evidence, experience_hints=None,
        schema_profile="expansion-v1")
    if not (base_messages == empty_messages == none_messages):
        errors.append("no-asset prompt is not byte-identical for None/[] hints")
    if base_messages[0]["content"] != system_prompt_for_profile("expansion-v1"):
        errors.append("no-asset system prompt differs from expansion-v1 base prompt")
    if "Retrieved experience hints" in base_messages[0]["content"]:
        errors.append("no-asset system prompt unexpectedly contains experience hints")
    if "Retrieved experience hints" in base_messages[1]["content"]:
        errors.append("no-asset user prompt unexpectedly contains experience hints")
    prompt_hashes = {
        "expansion_v1_system_prompt_sha256": hashlib.sha256(
            system_prompt_for_profile("expansion-v1").encode("utf-8")).hexdigest(),
        "legacy_system_prompt_sha256": hashlib.sha256(
            system_prompt_for_profile("legacy").encode("utf-8")).hexdigest(),
        "expansion_v1_no_asset_messages_sha256": hashlib.sha256(
            json.dumps(base_messages, ensure_ascii=False, sort_keys=True)
            .encode("utf-8")).hexdigest(),
    }
    recorded = scope.get("no_asset_prompt") or {}
    for key, actual in prompt_hashes.items():
        expected = recorded.get(key)
        if expected and expected != actual:
            errors.append(
                f"prompt hash mismatch for {key}: expected={expected} actual={actual}")
    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--server-root", default=str(SERVER_ROOT))
    ap.add_argument("--workspace-root", default=None)
    ap.add_argument("--require-workspace", action="store_true")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        raise SystemExit(f"freeze manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    server_root = Path(args.server_root).resolve()
    workspace_root = (
        Path(args.workspace_root).resolve()
        if args.workspace_root else server_root.parent.parent)
    errors: list[str] = []
    checked: list[dict[str, str]] = []

    if manifest.get("version") != "w5-rsi-p0-guard-freeze-v3":
        errors.append(
            f"unexpected manifest version: {manifest.get('version')!r}")
    scope = manifest.get("scope") or {}
    _check_file_map(
        server_root, manifest.get("server_sha256") or {},
        require=True, label="server", errors=errors, checked=checked)
    _check_file_map(
        workspace_root, manifest.get("workspace_sha256") or {},
        require=bool(args.require_workspace), label="workspace",
        errors=errors, checked=checked)

    for key, expected in (
        ("folds", EXPECTED_FOLDS),
        ("candidate_rows", EXPECTED_ROWS),
        ("unique_assets", EXPECTED_UNIQUE),
    ):
        if int(scope.get(key) or 0) != expected:
            errors.append(
                f"scope {key} mismatch: expected={expected} actual={scope.get(key)}")
    if scope.get("candidate_by_type") != EXPECTED_TYPES:
        errors.append(
            f"scope candidate_by_type mismatch: expected={EXPECTED_TYPES} "
            f"actual={scope.get('candidate_by_type')}")

    candidates_root = server_root / str(scope.get("candidates_root") or "")
    source_root = server_root / str(scope.get("source_candidates_root") or "")
    candidate_files = sorted(candidates_root.glob("fold_*/candidates.jsonl"))
    if len(candidate_files) != EXPECTED_FOLDS:
        errors.append(
            f"expected {EXPECTED_FOLDS} candidate files, found {len(candidate_files)}")
    row_count = 0
    by_type: Counter[str] = Counter()
    unique_ids: set[str] = set()
    identical_to_source = 0
    for path in candidate_files:
        try:
            assets = load_assets(path)
        except (OSError, ValueError) as exc:
            errors.append(f"invalid candidate file {path}: {exc}")
            continue
        rel = str(path.relative_to(server_root))
        if rel not in (manifest.get("server_sha256") or {}):
            errors.append(f"candidate file not listed in freeze manifest: {rel}")
        source_path = source_root / path.parent.name / path.name
        if source_path.is_file():
            if _sha256(path) == _sha256(source_path):
                identical_to_source += 1
            else:
                errors.append(f"P0 candidate differs from v3 source: {rel}")
        else:
            errors.append(f"missing v3 source candidate file: {source_path}")
        row_count += len(assets)
        for asset in assets:
            unique_ids.add(str(asset.get("asset_id") or ""))
            by_type[str(asset.get("asset_type") or "")] += 1
            if asset.get("status") != "candidate":
                errors.append(
                    f"non-candidate status in folded store: {asset.get('asset_id')}")
    if row_count != EXPECTED_ROWS:
        errors.append(
            f"candidate row count mismatch: expected={EXPECTED_ROWS} actual={row_count}")
    if len(unique_ids) != EXPECTED_UNIQUE:
        errors.append(
            f"unique asset count mismatch: expected={EXPECTED_UNIQUE} "
            f"actual={len(unique_ids)}")
    if dict(by_type) != EXPECTED_TYPES:
        errors.append(
            f"candidate type counts mismatch: expected={EXPECTED_TYPES} "
            f"actual={dict(by_type)}")
    if identical_to_source != len(candidate_files):
        errors.append(
            f"not all P0 candidate files byte-identical to v3 source: "
            f"{identical_to_source}/{len(candidate_files)}")

    config_rel = str(scope.get("config") or "")
    config_path = server_root / config_rel
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            if config.get("candidate_id") != scope.get("config_candidate_id"):
                errors.append(
                    f"config candidate_id mismatch: {config.get('candidate_id')!r}")
            cfg = config.get("config") or {}
            s5 = cfg.get("S5") or {}
            if s5.get("experience_retrieval") != "two_stage_exact_language":
                errors.append(f"config S5 retrieval mismatch: {s5!r}")
            if s5.get("experience_route_policy") != "p0_guard_v1":
                errors.append(f"config S5 route policy mismatch: {s5!r}")
            s3 = cfg.get("S3") or {}
            if s3.get("schema_profile") != "expansion-v1":
                errors.append(f"config S3 schema profile mismatch: {s3!r}")
            if s3.get("crypto_fix_rules_version") != "w5-pqc-name-fix-v1":
                errors.append(f"config S3 crypto rules mismatch: {s3!r}")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse frozen config: {exc}")
    else:
        errors.append(f"missing frozen config: {config_rel}")

    preflight_policy = None
    preflight_server_rel = str(scope.get("preflight_server") or "")
    preflight_path = (
        server_root / preflight_server_rel
        if preflight_server_rel else workspace_root / str(scope.get("preflight") or "")
    )
    if preflight_server_rel and preflight_server_rel not in (
            manifest.get("server_sha256") or {}):
        errors.append(
            f"server preflight copy not listed in freeze manifest: "
            f"{preflight_server_rel}")
    if preflight_path.is_file():
        try:
            preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
            preflight_policy = preflight.get("policy")
            summary = preflight.get("summary") or {}
            if preflight.get("version") != EXPECTED_PREFLIGHT_VERSION:
                errors.append(
                    f"unexpected P0 preflight version: {preflight.get('version')!r}")
            if not preflight.get("passed_all_gates"):
                errors.append("P0 preflight did not pass all gates")
            if preflight.get("gate_failures"):
                errors.append(
                    f"P0 preflight has gate_failures: {preflight.get('gate_failures')!r}")
            gates = preflight.get("gates") or {}
            if not gates or not all(bool(value) for value in gates.values()):
                errors.append("P0 preflight has non-true gates")
            if preflight.get("non_under_events"):
                errors.append("P0 preflight observed non-under events")
            if int(summary.get("folds") or 0) != EXPECTED_PREFLIGHT_FOLDS:
                errors.append("P0 preflight fold count mismatch")
            if int(summary.get("tickets") or 0) != EXPECTED_PREFLIGHT_TICKETS:
                errors.append("P0 preflight ticket count mismatch")
            if int(summary.get("candidate_rows") or 0) != EXPECTED_ROWS:
                errors.append("P0 preflight candidate_rows mismatch")
            if int(summary.get("unique_assets") or 0) != EXPECTED_UNIQUE:
                errors.append("P0 preflight unique_assets mismatch")
            if int(summary.get("envelope_events") or 0) != EXPECTED_ENVELOPE_EVENTS:
                errors.append("P0 preflight envelope_events is not 8")
            if int(summary.get("envelope_events_under") or 0) != EXPECTED_ENVELOPE_UNDER:
                errors.append("P0 preflight envelope_events_under is not 8")
            if int(summary.get("envelope_events_non_under") or 0) != EXPECTED_ENVELOPE_NON_UNDER:
                errors.append("P0 preflight envelope non-under count is not zero")
            if summary.get("envelope_events_by_phase") != EXPECTED_PHASE_COUNTS:
                errors.append("P0 preflight observed phase counts mismatch")
            if summary.get("envelope_events_under_by_phase") != EXPECTED_PHASE_COUNTS:
                errors.append("P0 preflight observed under phase counts mismatch")
            if int(summary.get("cross_language_retrieved") or 0) != 0:
                errors.append("P0 preflight cross-language retrieved is not zero")
            if int(summary.get("structurally_mismatch_routes_rendered") or 0) != 0:
                errors.append("P0 preflight structurally mismatched route rendered")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse preflight: {exc}")
    else:
        errors.append(f"missing P0 preflight: {preflight_path}")

    policy_path = server_root / str(scope.get("non_under_policy") or "")
    if policy_path.is_file():
        try:
            policy = json.loads(policy_path.read_text(encoding="utf-8"))
            if policy.get("version") != "w5-rsi-p0-non-under-policy-v3":
                errors.append(
                    f"unexpected policy version: {policy.get('version')!r}")
            if policy.get("allowlist_tuples") != []:
                errors.append("P0 non-under allowlist must be empty")
            if preflight_policy is not None and policy.get("policy") != preflight_policy:
                errors.append("policy body differs from P0 preflight policy")
            budget = policy.get("budget") or {}
            if int(budget.get("max_non_under_events_per_ticket_per_seed") or -1) != 1:
                errors.append("P0 per-ticket budget is not 1")
            if int(budget.get("max_non_under_events_per_seed") or -1) != 15:
                errors.append("P0 per-seed budget is not 15")
            if int(budget.get("max_non_under_events_total_across_3_seeds") or -1) != 45:
                errors.append("P0 3-seed budget is not 45")
            if int(budget.get("max_cross_language_route_events", -1)) != 0:
                errors.append("P0 cross-language budget is not 0")
            if int(budget.get("max_new_resolutions_on_allowlist_tickets", -1)) != 0:
                errors.append("P0 new-resolution budget is not 0")
            if int(budget.get("max_correct_losses_on_allowlist_tickets", -1)) != 0:
                errors.append("P0 correct-loss budget is not 0")
            envelope = policy.get("envelope_summary") or {}
            if int(envelope.get("envelope_events") or 0) != EXPECTED_ENVELOPE_EVENTS:
                errors.append("policy envelope_events is not 8")
            if int(envelope.get("envelope_events_under") or 0) != EXPECTED_ENVELOPE_UNDER:
                errors.append("policy envelope_events_under is not 8")
            if int(envelope.get("envelope_events_non_under") or 0) != EXPECTED_ENVELOPE_NON_UNDER:
                errors.append("policy envelope non-under count is not zero")
            if int(envelope.get("worst_case_non_under_total_3seeds") or 0) != 0:
                errors.append("policy worst-case non-under 3-seed count is not zero")
            limitations = policy.get("known_limitations") or {}
            fold22 = limitations.get("fold22_cross_batch_label_conflict") or {}
            if int(fold22.get("old_seen146_complete_under_ticket_count") or 0) != 13:
                errors.append("policy fold22 old under ticket count is not 13")
            if int(fold22.get("retained_pre_abstain_assets") or 0) != 0:
                errors.append("policy fold22 retained pre-abstain assets is not 0")
            if fold22.get("frozen_labels_rewritten") is not False:
                errors.append("policy fold22 must record frozen_labels_rewritten=false")
            fold04 = limitations.get("fold04_argon2_coverage_gap") or {}
            if fold04.get("coverage_gap_status") != "OPEN_COVERAGE_GAP":
                errors.append("policy fold04 coverage gap status is not OPEN_COVERAGE_GAP")
            if int(fold04.get("under_tickets") or 0) != 1 or int(fold04.get("retrieved_two_stage") or 0) != 0:
                errors.append("policy fold04 gap counts mismatch")
            scale = limitations.get("route_event_scale") or {}
            if int(scale.get("observed_envelope_events") or 0) != EXPECTED_ENVELOPE_EVENTS:
                errors.append("policy route_event_scale observed events is not 8")
            if int(scale.get("observed_envelope_events_under") or 0) != EXPECTED_ENVELOPE_UNDER:
                errors.append("policy route_event_scale under events is not 8")
            if int(scale.get("observed_envelope_events_non_under") or 0) != 0:
                errors.append("policy route_event_scale non-under events is not 0")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse policy: {exc}")
    else:
        errors.append(f"missing P0 non-under policy: {policy_path}")
    errors.extend(_prompt_identity_errors(scope))

    report = {
        "version": "w5-rsi-p0-guard-freeze-check-v3",
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256(manifest_path),
        "server_root": str(server_root),
        "workspace_root": str(workspace_root),
        "checked_files": len(checked),
        "candidate_folds": len(candidate_files),
        "candidate_rows": row_count,
        "unique_assets": len(unique_ids),
        "candidate_by_type": dict(by_type),
        "candidate_files_identical_to_source": identical_to_source,
        "prompt_identity_ok": not any("prompt" in item for item in errors),
        "passed": not errors,
        "errors": errors,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
