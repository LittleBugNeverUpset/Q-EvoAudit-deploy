import json
from pathlib import Path

from m2agent.experience import make_asset
from scripts.evaluate_rsi_loro import main


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )


def _ticket(tid: str, primitive: str, usage: str) -> dict:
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
            "call": "Cipher.getInstance",
            "unresolved_slots": ["usage"],
            "literal_params": {},
        },
    }


def _label(tid: str, primitive: str, mode: str, usage: str) -> dict:
    return {
        "ticket_id": tid,
        "primitive": primitive,
        "mode_or_curve": mode,
        "key_size": 256 if primitive == "AES" else None,
        "usage_context": usage,
        "fact_status": "Complete",
    }


def _result(tid: str, *, resolved: bool, primitive: str, mode: str | None,
            usage: str, asset_id: str | None = None) -> dict:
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
    if asset_id:
        row["experience_audit"] = {
            "retrieved_asset_ids": [asset_id],
            "injected_asset_ids": [asset_id],
            "routes_applied": [],
        }
    return row


def test_loro_evaluator_separates_asset_gains_from_untouched_noise(tmp_path):
    ticket_a = _ticket("T-a", "AES", "Data_At_Rest_Encryption")
    ticket_b = _ticket("T-b", "HMAC", "Authentication_Signature")
    ticket_c = _ticket("T-c", "HMAC", "Authentication_Signature")
    tickets = [ticket_a, ticket_b, ticket_c]
    labels = [
        _label("T-a", "AES", "GCM", "Data_At_Rest_Encryption"),
        _label("T-b", "HMAC", "HMAC-SHA256", "Authentication_Signature"),
        _label("T-c", "HMAC", "HMAC-SHA256", "Authentication_Signature"),
    ]
    asset = make_asset(
        asset_type="evidence_hint",
        title="Check direct evidence before resolving",
        when={"language": "python"},
        action={"guidance": "Resolve only from explicit source evidence."},
        status="candidate",
    )

    fold_id = "fold_01_repo_a"
    folds_dir = tmp_path / "folds"
    fold_dir = folds_dir / fold_id
    candidates_root = tmp_path / "candidates"
    results_root = tmp_path / "results"
    eval_path = fold_dir / "eval_repo.jsonl"
    _write_jsonl(eval_path, tickets)
    base_a = _result("T-a", resolved=False, primitive="AES", mode=None, usage="Unknown")
    trial_a = _result(
        "T-a", resolved=True, primitive="AES", mode="GCM",
        usage="Data_At_Rest_Encryption", asset_id=asset["asset_id"],
    )
    base_b = _result("T-b", resolved=True, primitive="HMAC", mode="HMAC-SHA256",
                     usage="Authentication_Signature")
    trial_b = _result("T-b", resolved=False, primitive="HMAC", mode=None,
                      usage="Authentication_Signature")
    base_c = _result("T-c", resolved=True, primitive="HMAC", mode="HMAC-SHA256",
                     usage="Authentication_Signature")
    trial_c = dict(base_c)
    fold_manifest = {
        "fold_id": fold_id,
        "heldout_repo": "repo_a",
        "files": {
            "eval_repo": {"path": str(eval_path)},
            "baseline_A0_rep1": {"path": str(fold_dir / "baseline_A0_rep1.jsonl")},
            "baseline_A0_rep2": {"path": str(fold_dir / "baseline_A0_rep2.jsonl")},
        },
    }
    (fold_dir / "fold_manifest.json").write_text(
        json.dumps(fold_manifest), encoding="utf-8")
    _write_jsonl(candidates_root / fold_id / "candidates.jsonl", [asset])
    _write_jsonl(fold_dir / "baseline_A0_rep1.jsonl", [base_a, base_b, base_c])
    _write_jsonl(fold_dir / "baseline_A0_rep2.jsonl", [base_a, base_b, base_c])
    _write_jsonl(results_root / fold_id / "rep1" / "results.jsonl",
                 [trial_a, trial_b, trial_c])
    _write_jsonl(results_root / fold_id / "rep2" / "results.jsonl",
                 [trial_a, trial_b, trial_c])
    _write_jsonl(results_root / fold_id / "a0_control" / "rep1" / "results.jsonl",
                 [base_a, base_b, base_c])
    _write_jsonl(results_root / fold_id / "a0_control" / "rep2" / "results.jsonl",
                 [base_a, base_b, base_c])
    tickets_path = tmp_path / "tickets.jsonl"
    labels_path = tmp_path / "labels.jsonl"
    _write_jsonl(tickets_path, tickets)
    _write_jsonl(labels_path, labels)
    out_json = tmp_path / "eval.json"
    out_md = tmp_path / "eval.md"

    rc = main([
        "--folds-dir", str(folds_dir),
        "--candidates-root", str(candidates_root),
        "--results-root", str(results_root),
        "--tickets", str(tickets_path),
        "--labels", str(labels_path),
        "--min-positive-repos", "1",
        "--min-joint-gain", "1",
        "--out-json", str(out_json),
        "--out-md", str(out_md),
    ])
    assert rc == 0
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["asset_joint_gain_ticket_count"] == 1
    assert report["asset_joint_loss_ticket_count"] == 0
    assert report["asset_correct_gain_ticket_count"] == 1
    assert report["asset_correct_loss_ticket_count"] == 0
    assert report["untouched_joint_loss_ticket_count"] == 1
    assert report["untouched_correct_loss_ticket_count"] == 1
    assert report["untouched_outcome_change_count"] == 1
    assert report["asset_positive_repos"] == ["repo_a"]
    assert report["session_control_used_folds"] == 1
    assert report["folds"][0]["baseline_source"] == "same_session_control"
    assert report["gates"]["paired_session_control"] is True
    assert report["gates"]["positive_repo_directions"] is True
    assert report["gates"]["multi_ticket_gain"] is True
    assert report["gates"]["no_joint_loss"] is True
    assert report["gates"]["untouched_tickets_unchanged"] is False
    assert report["passed_all_criteria"] is False
