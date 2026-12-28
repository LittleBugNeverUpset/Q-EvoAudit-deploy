#!/usr/bin/env python3
"""Verify the frozen P0 guarded 23-fold candidate store, config, preflight and policy.

P0 is a zero-GPU policy/freeze step: the candidate assets are byte-identical to
the frozen v5 store, while runtime retrieval/route guards and the conservative
observed-phase preflight are versioned separately.  This verifier fails if any
frozen input changed, if S5 policy values differ, if the observed-phase envelope
contains a non-under event, or if the no-asset prompt is not byte-identical.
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

    if manifest.get("version") != "w5-rsi-p0-guard-freeze-v1":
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

    candidates_root = server_root / str(scope.get("candidates_root") or "")
    source_root = server_root / str(scope.get("source_v5_candidates_root") or "")
    candidate_files = sorted(candidates_root.glob("fold_*/candidates.jsonl"))
    if len(candidate_files) != int(scope.get("folds") or 0):
        errors.append(
            f"expected {scope.get('folds')} candidate files, found {len(candidate_files)}")
    row_count = 0
    by_type: Counter[str] = Counter()
    unique_ids: set[str] = set()
    identical_to_v5 = 0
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
                identical_to_v5 += 1
            else:
                errors.append(f"P0 candidate differs from v5 source: {rel}")
        else:
            errors.append(f"missing v5 source candidate file: {source_path}")
        row_count += len(assets)
        for asset in assets:
            unique_ids.add(str(asset.get("asset_id") or ""))
            by_type[str(asset.get("asset_type") or "")] += 1
            if asset.get("status") != "candidate":
                errors.append(
                    f"non-candidate status in folded store: {asset.get('asset_id')}")
    if row_count != int(scope.get("candidate_rows") or 0):
        errors.append(
            f"candidate row count mismatch: expected={scope.get('candidate_rows')} "
            f"actual={row_count}")
    if len(unique_ids) != int(scope.get("unique_assets") or 0):
        errors.append(
            f"unique asset count mismatch: expected={scope.get('unique_assets')} "
            f"actual={len(unique_ids)}")
    expected_types = scope.get("candidate_by_type") or {}
    if dict(by_type) != expected_types:
        errors.append(
            f"candidate type counts mismatch: expected={expected_types} "
            f"actual={dict(by_type)}")
    if identical_to_v5 != len(candidate_files):
        errors.append(
            f"not all P0 candidate files byte-identical to v5: {identical_to_v5}/"
            f"{len(candidate_files)}")

    config_rel = str(scope.get("config") or "")
    config_path = server_root / config_rel
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            if config.get("candidate_id") != scope.get("config_candidate_id"):
                errors.append(
                    f"config candidate_id mismatch: {config.get('candidate_id')!r}")
            s5 = (config.get("config") or {}).get("S5") or {}
            if s5.get("experience_retrieval") != "two_stage_exact_language":
                errors.append(f"config S5 retrieval mismatch: {s5!r}")
            if s5.get("experience_route_policy") != "p0_guard_v1":
                errors.append(f"config S5 route policy mismatch: {s5!r}")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse frozen config: {exc}")

    preflight_path = workspace_root / str(scope.get("preflight") or "")
    if preflight_path.is_file():
        try:
            preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
            summary = preflight.get("summary") or {}
            if not preflight.get("passed_all_gates"):
                errors.append("P0 preflight did not pass all gates")
            if preflight.get("non_under_events"):
                errors.append("P0 preflight observed non-under events")
            if int(summary.get("envelope_events_non_under") or 0) != 0:
                errors.append("P0 preflight envelope non-under count is not zero")
            if int(summary.get("cross_language_retrieved") or 0) != 0:
                errors.append("P0 preflight cross-language retrieved is not zero")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse preflight: {exc}")
    else:
        errors.append(f"missing P0 preflight: {preflight_path}")

    policy_path = server_root / str(scope.get("non_under_policy") or "")
    if policy_path.is_file():
        try:
            policy = json.loads(policy_path.read_text(encoding="utf-8"))
            if policy.get("allowlist_tuples") != []:
                errors.append("P0 non-under allowlist must be empty")
            budget = policy.get("budget") or {}
            if int(budget.get("max_non_under_events_per_ticket_per_seed") or -1) != 1:
                errors.append("P0 per-ticket budget is not 1")
            if int(budget.get("max_non_under_events_per_seed") or -1) != 15:
                errors.append("P0 per-seed budget is not 15")
            if int(budget.get("max_non_under_events_total_across_3_seeds") or -1) != 45:
                errors.append("P0 3-seed budget is not 45")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse policy: {exc}")
    else:
        errors.append(f"missing P0 non-under policy: {policy_path}")
    errors.extend(_prompt_identity_errors(scope))

    report = {
        "version": "w5-rsi-p0-guard-freeze-check-v1",
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256(manifest_path),
        "server_root": str(server_root),
        "workspace_root": str(workspace_root),
        "checked_files": len(checked),
        "candidate_folds": len(candidate_files),
        "candidate_rows": row_count,
        "unique_assets": len(unique_ids),
        "candidate_by_type": dict(by_type),
        "candidate_files_identical_to_v5": identical_to_v5,
        "prompt_identity_ok": not any("prompt" in item for item in errors),
        "passed": not errors,
        "errors": errors,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
