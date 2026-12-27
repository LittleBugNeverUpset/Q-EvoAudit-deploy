#!/usr/bin/env python3
"""Verify the frozen v5 23-fold candidate store, config, code and prompt.

This is the precondition check for the single GPU stochastic LORO run in the
v5 pre-registration. It refuses to pass if any frozen input byte changed or if
the no-asset S0 prompt is not byte-identical to the base profile prompt.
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
    ap.add_argument("--workspace-root", default=None,
                    help="workspace root for optional data-module reference hashes")
    ap.add_argument("--require-workspace", action="store_true",
                    help="fail if workspace-level data-module reference files are absent")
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

    if manifest.get("version") != "w5-rsi-v5-freeze-v1":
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
    candidate_files = sorted(candidates_root.glob("fold_*/candidates.jsonl"))
    if len(candidate_files) != int(scope.get("folds") or 0):
        errors.append(
            f"expected {scope.get('folds')} candidate files, found {len(candidate_files)}")
    row_count = 0
    by_type: Counter[str] = Counter()
    unique_ids: set[str] = set()
    for path in candidate_files:
        try:
            assets = load_assets(path)
        except (OSError, ValueError) as exc:
            errors.append(f"invalid candidate file {path}: {exc}")
            continue
        rel = str(path.relative_to(server_root))
        if rel not in (manifest.get("server_sha256") or {}):
            errors.append(f"candidate file not listed in freeze manifest: {rel}")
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

    config_rel = str(scope.get("config") or "")
    config_path = server_root / config_rel
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            expected_cfg_id = scope.get("config_candidate_id")
            if expected_cfg_id and config.get("candidate_id") != expected_cfg_id:
                errors.append(
                    f"config candidate_id mismatch: expected={expected_cfg_id} "
                    f"actual={config.get('candidate_id')}")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse frozen config: {exc}")
    errors.extend(_prompt_identity_errors(scope))

    report = {
        "version": "w5-rsi-v5-freeze-check-v1",
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256(manifest_path),
        "server_root": str(server_root),
        "workspace_root": str(workspace_root),
        "checked_files": len(checked),
        "candidate_folds": len(candidate_files),
        "candidate_rows": row_count,
        "unique_assets": len(unique_ids),
        "candidate_by_type": dict(by_type),
        "prompt_identity_ok": not any(
            "prompt" in item for item in errors),
        "passed": not errors,
        "errors": errors,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
