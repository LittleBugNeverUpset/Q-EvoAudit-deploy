import json
from pathlib import Path

from m2agent.experience import make_asset
from scripts.diagnose_rsi_loro import main


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )


def _ticket(tid: str, *, status: str = "Complete") -> dict:
    return {
        "ticket_id": tid,
        "repo_id": "repo_a",
        "file": f"src/{tid}.py",
        "line": 10,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "source_rule_id": "rule_a",
        "candidate": {
            "primitive": "AES",
            "call": "Cipher.getInstance",
            "unresolved_slots": ["usage"],
            "literal_params": {},
        },
    }


def _label(tid: str, *, status: str = "Complete") -> dict:
    return {
        "ticket_id": tid,
        "primitive": "AES",
        "mode_or_curve": "GCM",
        "key_size": 256,
        "usage_context": "Data_At_Rest_Encryption",
        "fact_status": status,
    }


def _row(tid: str, *, resolved: bool, asset_id: str | None = None) -> dict:
    row = {
        "ticket_id": tid,
        "resolution_status": "resolved" if resolved else "abstain",
        "fact": {
            "primitive": "AES" if resolved else None,
            "mode": "GCM" if resolved else None,
            "curve": None,
            "key_size": 256 if resolved else None,
            "usage": "Data_At_Rest_Encryption" if resolved else "Unknown",
        },
        "experience_audit": {},
    }
    if asset_id:
        row["experience_audit"] = {
            "retrieved_asset_ids": [asset_id],
            "injected_asset_ids": [asset_id],
            "routes_applied": [{"asset_id": asset_id, "tool": "inspect_code_window"}],
        }
    return row


def test_loro_diagnostics_reports_paired_control_target_family_and_route(tmp_path):
    fold_id = "fold_01_repo_a"
    folds_dir = tmp_path / "folds"
    fold_dir = folds_dir / fold_id
    fold_dir.mkdir(parents=True)
    ticket_a = _ticket("T-a")
    ticket_b = _ticket("T-b")
    tickets = [ticket_a, ticket_b]
    labels = [_label("T-a"), _label("T-b", status="Insufficient")]
    _write_jsonl(fold_dir / "eval_repo.jsonl", tickets)
    cards = [{
        "card_id": "c1",
        "structural": {"language": "python", "call_family": "jwt.encode"},
        "target": {"primitive": "AES", "usage_context": "Data_At_Rest_Encryption"},
    }]
    _write_jsonl(fold_dir / "train_failure_cards.jsonl", cards)
    asset = make_asset(
        asset_type="evidence_hint",
        title="Inspect AES usage consumer",
        when={"language": "python", "call_family": "jwt.encode"},
        action={"guidance": "Inspect the direct consumer before resolving usage."},
        provenance={"source_card_ids": ["c1"]},
        status="candidate",
    )
    candidates_root = tmp_path / "candidates"
    _write_jsonl(candidates_root / fold_id / "candidates.jsonl", [asset])
    # fold_manifest is a JSON object, not JSONL.
    (fold_dir / "fold_manifest.json").write_text(json.dumps({
        "fold_id": fold_id,
        "heldout_repo": "repo_a",
        "files": {},
    }), encoding="utf-8")

    base_rows = [_row("T-a", resolved=False), _row("T-b", resolved=False)]
    trial_rows = [_row("T-a", resolved=True, asset_id=asset["asset_id"]),
                  _row("T-b", resolved=False)]
    for name in ("baseline_A0_rep1.jsonl", "baseline_A0_rep2.jsonl"):
        _write_jsonl(fold_dir / name, base_rows)
    results_root = tmp_path / "results"
    for rep in ("rep1", "rep2"):
        _write_jsonl(results_root / fold_id / "a0_control" / rep / "results.jsonl", base_rows)
        _write_jsonl(results_root / fold_id / rep / "results.jsonl", trial_rows)
    tickets_path = tmp_path / "tickets.jsonl"
    labels_path = tmp_path / "labels.jsonl"
    _write_jsonl(tickets_path, tickets)
    _write_jsonl(labels_path, labels)

    out_json = tmp_path / "diagnostics.json"
    out_md = tmp_path / "diagnostics.md"
    rc = main([
        "--folds-dir", str(folds_dir),
        "--candidates-root", str(candidates_root),
        "--results-root", str(results_root),
        "--tickets", str(tickets_path),
        "--labels", str(labels_path),
        "--out-json", str(out_json),
        "--out-md", str(out_md),
    ])
    assert rc == 0
    report = json.loads(out_json.read_text(encoding="utf-8"))
    summary = report["summary"]
    assert summary["folds"] == 1
    assert summary["session_control_complete_folds"] == 1
    assert summary["asset_triggered_tickets"] == 1
    assert summary["route_executions"] == 1
    assert summary["base_under_tickets"] == 1
    assert summary["under_family_available"] == 1
    assert summary["under_family_retrieved"] == 1
    assert summary["under_family_injected"] == 1
    assert summary["under_route_execution_tickets"] == 1
    assert summary["target_family_recall_rate"] == 1.0
    assert summary["asset_joint_gain_tickets"] == 1
    assert summary["asset_joint_loss_tickets"] == 0
    assert summary["asset_correct_gain_tickets"] == 1
    assert summary["asset_correct_loss_tickets"] == 0
    assert summary["untouched_outcome_changes"] == 0
    assert report["folds"][0]["control_repeats_identical"] is True
    assert report["folds"][0]["trial_repeats_identical"] is True
