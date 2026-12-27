import json
from pathlib import Path

from m2agent.experience import make_asset
from scripts.audit_v5_non_under_fallback import main


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )


def _ticket(tid: str, primitive: str) -> dict:
    return {
        "ticket_id": tid,
        "repo_id": "repo_a",
        "commit": "abc",
        "file": f"src/{tid}.py",
        "line": 10,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "source_rule_id": f"rule_{tid}",
        "candidate": {
            "primitive": primitive,
            "call": "hash_secret",
            "unresolved_slots": ["usage"],
            "literal_params": {},
        },
    }


def _label(tid: str, *, status: str, primitive: str, mode=None,
           usage=None) -> dict:
    return {
        "ticket_id": tid,
        "primitive": primitive,
        "mode_or_curve": mode,
        "key_size": 256 if primitive == "AES" else None,
        "usage_context": usage,
        "fact_status": status,
    }


def _row(tid: str, *, resolved: bool, primitive: str, mode=None,
         usage=None, audit=None) -> dict:
    row = {
        "ticket_id": tid,
        "repo_id": "repo_a",
        "resolution_status": "resolved" if resolved else "abstain",
        "status": "accepted" if resolved else "abstain",
        "fact": {
            "primitive": primitive,
            "mode": mode,
            "curve": None,
            "key_size": 256 if primitive == "AES" else None,
            "usage": usage,
        },
        "gaps": [],
    }
    if audit is not None:
        row["experience_audit"] = audit
    return row


def _route_asset(language: str = "python", primitive_hint: str = "argon2"):
    return make_asset(
        asset_type="tool_route",
        title="Trace mode definitions before concluding absence",
        when={
            "language": language,
            "call_family": "hash_secret",
            "primitive_hint": primitive_hint,
        },
        action={
            "tool": "trace_symbol_def",
            "when_gap": "mode",
            "expected_support": ["mode"],
            "args_template": {
                "from_file": "{ticket.file}",
                "symbol": "{ticket.call_symbol}",
            },
            "allow_pre_abstain": False,
            "allow_pre_resolution": False,
        },
        status="candidate",
    )


def _fixture(tmp_path: Path, *, language: str = "python") -> dict:
    fold_id = "fold_01_repo_a"
    asset = _route_asset(language=language)
    asset2 = _route_asset(language="python", primitive_hint="pbkdf2")
    asset_id = asset["asset_id"]
    asset2_id = asset2["asset_id"]
    tickets = [_ticket("T-non", "Argon2"), _ticket("T-ok", "AES")]
    labels = [
        _label("T-non", status="Insufficient", primitive="Argon2"),
        _label("T-ok", status="Complete", primitive="AES", mode="GCM",
               usage="Data_At_Rest_Encryption"),
    ]
    folds_dir = tmp_path / "folds"
    fold_dir = folds_dir / fold_id
    candidates_root = tmp_path / "candidates"
    results_root = tmp_path / "results"
    eval_path = fold_dir / "eval_repo.jsonl"
    _write_jsonl(eval_path, tickets)
    _write_jsonl(candidates_root / fold_id / "candidates.jsonl",
                 [asset, asset2])
    (fold_dir / "fold_manifest.json").write_text(json.dumps({
        "fold_id": fold_id,
        "heldout_repo": "repo_a",
        "files": {"eval_repo": {"path": str(eval_path)}},
    }), encoding="utf-8")

    control_non = _row("T-non", resolved=False, primitive="Argon2")
    trial_non = _row(
        "T-non", resolved=False, primitive="Argon2",
        audit={
            "retrieved_count": 1,
            "retrieved_asset_ids": [asset_id],
            "injected_count": 1,
            "injected_asset_ids": [asset_id],
            "routes_applied": [{
                "asset_id": asset_id,
                "gap_field": "mode",
                "tool": "trace_symbol_def",
                "phase": "fallback",
                "round": 1,
            }],
            "delivery": "system_checklist",
        })
    ok_row = _row(
        "T-ok", resolved=True, primitive="AES", mode="GCM",
        usage="Data_At_Rest_Encryption")
    for rep in (1, 2):
        trial_dir = results_root / fold_id / f"rep{rep}"
        control_dir = results_root / fold_id / "a0_control" / f"rep{rep}"
        _write_jsonl(trial_dir / "results.jsonl", [trial_non, ok_row])
        _write_jsonl(control_dir / "results.jsonl", [control_non, ok_row])
        (trial_dir / "meta.txt").write_text(
            f"seed: {100 + rep}\ntemperature: 0.3\n", encoding="utf-8")
        (control_dir / "meta.txt").write_text(
            f"seed: {100 + rep}\ntemperature: 0.3\n", encoding="utf-8")

    preflight = {
        "folds": [{
            "fold_id": fold_id,
            "tickets": [
                {
                    "ticket_id": "T-non",
                    "two_stage": {
                        "retrieved_ids": [asset_id],
                        "rendered_ids": [asset_id],
                        "action_events": [{
                            "phase": "fallback",
                            "asset_id": asset_id,
                            "field": "mode",
                            "tool": "trace_symbol_def",
                        }],
                    },
                },
                {
                    "ticket_id": "T-ok",
                    "two_stage": {
                        "retrieved_ids": [],
                        "rendered_ids": [],
                        "action_events": [],
                    },
                },
            ],
        }],
    }
    preflight_path = tmp_path / "preflight.json"
    preflight_path.write_text(json.dumps(preflight), encoding="utf-8")
    audit = {
        "version": "w5-rsi-v5-non-under-fallback-audit-v1",
        "allowed_events": [{
            "fold_id": fold_id,
            "ticket_id": "T-non",
            "asset_id": asset_id,
            "phase": "fallback",
            "gap_field": "mode",
            "tool": "trace_symbol_def",
        }],
        "policy": {
            "budget": {
                "max_non_under_events_per_ticket_per_seed": 1,
                "max_non_under_events_per_seed": 15,
            },
        },
    }
    audit_path = tmp_path / "audit.json"
    audit_path.write_text(json.dumps(audit), encoding="utf-8")
    labels_path = tmp_path / "labels.jsonl"
    _write_jsonl(labels_path, labels)
    return {
        "folds_dir": folds_dir,
        "candidates_root": candidates_root,
        "results_root": results_root,
        "labels": labels_path,
        "preflight": preflight_path,
        "audit": audit_path,
        "out_json": tmp_path / "out.json",
        "out_md": tmp_path / "out.md",
        "fold_id": fold_id,
        "asset_id": asset_id,
        "asset2_id": asset2_id,
    }


def _run(fixture: dict) -> dict:
    rc = main([
        "--audit", str(fixture["audit"]),
        "--results-root", str(fixture["results_root"]),
        "--folds-dir", str(fixture["folds_dir"]),
        "--candidates-root", str(fixture["candidates_root"]),
        "--labels", str(fixture["labels"]),
        "--preflight", str(fixture["preflight"]),
        "--reps", "2",
        "--out-json", str(fixture["out_json"]),
        "--out-md", str(fixture["out_md"]),
    ])
    assert rc == 0
    return json.loads(fixture["out_json"].read_text(encoding="utf-8"))


def test_v5_non_under_audit_accepts_exact_allowlist_event(tmp_path):
    fixture = _fixture(tmp_path)
    report = _run(fixture)
    assert report["passed_all_constraints"] is True
    summary = report["summary"]
    assert summary["observed_non_under_event_count"] == 2
    assert summary["observed_allowlisted_event_count"] == 2
    assert summary["unexpected_non_under_event_count"] == 0
    assert summary["new_resolution_count"] == 0
    assert summary["correct_loss_count"] == 0
    assert summary["checklist_rows_checked"] == 4
    assert summary["checklist_mismatch_count"] == 0
    assert report["gates"]["allowlisted_non_under_events_only"] is True
    assert report["gates"]["non_under_outcome_guard"] is True
    assert report["gates"]["checklist_matches_preflight"] is True


def test_v5_non_under_audit_rejects_unexpected_asset(tmp_path):
    fixture = _fixture(tmp_path)
    trial_path = (fixture["results_root"] / fixture["fold_id"] /
                  "rep1" / "results.jsonl")
    rows = [json.loads(line) for line in trial_path.read_text().splitlines()]
    rows[0]["experience_audit"]["routes_applied"][0]["asset_id"] = (
        fixture["asset2_id"])
    _write_jsonl(trial_path, rows)
    report = _run(fixture)
    assert report["passed_all_constraints"] is False
    assert report["gates"]["allowlisted_non_under_events_only"] is False
    assert any(item["kind"] == "unexpected_non_under_event"
               for item in report["violations"])


def test_v5_non_under_audit_rejects_per_ticket_budget_overflow(tmp_path):
    fixture = _fixture(tmp_path)
    trial_path = (fixture["results_root"] / fixture["fold_id"] /
                  "rep1" / "results.jsonl")
    rows = [json.loads(line) for line in trial_path.read_text().splitlines()]
    rows[0]["experience_audit"]["routes_applied"].append(
        dict(rows[0]["experience_audit"]["routes_applied"][0]))
    _write_jsonl(trial_path, rows)
    report = _run(fixture)
    assert report["gates"]["non_under_event_budget_valid"] is False
    assert any(item["kind"] == "per_ticket_budget_exceeded"
               for item in report["violations"])


def test_v5_non_under_audit_rejects_new_resolution(tmp_path):
    fixture = _fixture(tmp_path)
    trial_path = (fixture["results_root"] / fixture["fold_id"] /
                  "rep1" / "results.jsonl")
    rows = [json.loads(line) for line in trial_path.read_text().splitlines()]
    rows[0]["resolution_status"] = "resolved"
    rows[0]["status"] = "accepted"
    rows[0]["fact"]["metric"] = 1.0
    rows[0]["fact"]["usage"] = "Password_Hashing"
    _write_jsonl(trial_path, rows)
    report = _run(fixture)
    assert report["gates"]["non_under_outcome_guard"] is False
    assert report["summary"]["new_resolution_count"] == 1
    assert any(item["kind"] == "non_under_new_resolution"
               for item in report["violations"])


def test_v5_non_under_audit_rejects_checklist_mismatch(tmp_path):
    fixture = _fixture(tmp_path)
    trial_path = (fixture["results_root"] / fixture["fold_id"] /
                  "rep1" / "results.jsonl")
    rows = [json.loads(line) for line in trial_path.read_text().splitlines()]
    rows[1]["experience_audit"] = {
        "retrieved_asset_ids": [fixture["asset_id"]],
        "injected_asset_ids": [fixture["asset_id"]],
        "delivery": "system_checklist",
        "routes_applied": [],
    }
    _write_jsonl(trial_path, rows)
    report = _run(fixture)
    assert report["gates"]["checklist_matches_preflight"] is False
    assert report["summary"]["checklist_mismatch_count"] > 0


def test_v5_non_under_audit_rejects_cross_language_route(tmp_path):
    fixture = _fixture(tmp_path, language="java")
    report = _run(fixture)
    assert report["gates"]["cross_language_routes_zero"] is False
    assert report["summary"]["cross_language_route_event_count"] == 2
    assert any(item["kind"] == "cross_language_route"
               for item in report["violations"])
