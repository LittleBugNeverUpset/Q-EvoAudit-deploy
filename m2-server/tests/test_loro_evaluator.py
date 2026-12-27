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
    assert report["asset_under_closed_ticket_count"] == 1
    assert report["asset_under_closed_ticket_ids"] == ["T-a"]
    assert report["gates"]["under_resolution_closure"] is False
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


def _stochastic_fixture(tmp_path: Path, *, reps: int = 3,
                         temperature: float = 0.3,
                         under_closed_reps: int | None = None) -> dict:
    ticket_a = _ticket("T-a", "AES", "Data_At_Rest_Encryption")
    ticket_b = _ticket("T-b", "HMAC", "Authentication_Signature")
    tickets = [ticket_a, ticket_b]
    labels = [
        _label("T-a", "AES", "GCM", "Data_At_Rest_Encryption"),
        _label("T-b", "HMAC", "HMAC-SHA256", "Authentication_Signature"),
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
    base_b = _result("T-b", resolved=True, primitive="HMAC", mode="HMAC-SHA256",
                     usage="Authentication_Signature")
    trial_a = _result(
        "T-a", resolved=True, primitive="AES", mode="GCM",
        usage="Data_At_Rest_Encryption", asset_id=asset["asset_id"],
    )
    fold_manifest = {
        "fold_id": fold_id,
        "heldout_repo": "repo_a",
        "files": {
            "eval_repo": {"path": str(eval_path)},
            "baseline_A0_rep1": {"path": str(fold_dir / "baseline_A0_rep1.jsonl")},
            "baseline_A0_rep2": {"path": str(fold_dir / "baseline_A0_rep2.jsonl")},
        },
    }
    (fold_dir / "fold_manifest.json").write_text(json.dumps(fold_manifest), encoding="utf-8")
    _write_jsonl(candidates_root / fold_id / "candidates.jsonl", [asset])
    _write_jsonl(fold_dir / "baseline_A0_rep1.jsonl", [base_a, base_b])
    _write_jsonl(fold_dir / "baseline_A0_rep2.jsonl", [base_a, base_b])

    seeds = [101 + idx for idx in range(reps)]
    if under_closed_reps is None:
        under_closed_reps = reps
    events = []
    proto_order = []
    event_index = 0
    for rep, seed in enumerate(seeds, start=1):
        rep_dir = results_root / fold_id / f"rep{rep}"
        control_dir = results_root / fold_id / "a0_control" / f"rep{rep}"
        for base_dir, arm in ((control_dir, "control"), (rep_dir, "trial")):
            base_dir.mkdir(parents=True, exist_ok=True)
            (base_dir / "meta.txt").write_text(
                f"temperature: {temperature}\nseed: {seed}\n", encoding="utf-8")
        _write_jsonl(control_dir / "results.jsonl", [base_a, base_b])
        trial_b = dict(base_b)
        if rep == reps:
            trial_b["sampling_note"] = "stochastic-variation"
        trial_rep_a = trial_a if rep <= under_closed_reps else base_a
        _write_jsonl(rep_dir / "results.jsonl", [trial_rep_a, trial_b])
        arms = ["control", "trial"] if rep % 2 == 1 else ["trial", "control"]
        proto_order.append({"rep": rep, "seed": seed, "arms": arms})
        for order_in_pair, arm in enumerate(arms):
            events.append({
                "fold_id": fold_id,
                "rep": rep,
                "seed": seed,
                "arm": arm,
                "order_in_pair": order_in_pair,
                "temperature": temperature,
            })
            event_index += 1
    (results_root / fold_id / "stat_protocol.json").write_text(json.dumps({
        "fold_id": fold_id,
        "design": "paired_interleaved",
        "temperature": temperature,
        "seeds": seeds,
        "reps": reps,
        "order": proto_order,
    }), encoding="utf-8")
    _write_jsonl(results_root / fold_id / "stat_schedule.jsonl", events)
    tickets_path = tmp_path / "tickets.jsonl"
    labels_path = tmp_path / "labels.jsonl"
    _write_jsonl(tickets_path, tickets)
    _write_jsonl(labels_path, labels)
    return {
        "folds_dir": folds_dir,
        "candidates_root": candidates_root,
        "results_root": results_root,
        "tickets": tickets_path,
        "labels": labels_path,
        "out_json": tmp_path / "eval.json",
    }


def test_loro_evaluator_v5_stochastic_paired_protocol(tmp_path):
    fixture = _stochastic_fixture(tmp_path)
    rc = main([
        "--folds-dir", str(fixture["folds_dir"]),
        "--candidates-root", str(fixture["candidates_root"]),
        "--results-root", str(fixture["results_root"]),
        "--tickets", str(fixture["tickets"]),
        "--labels", str(fixture["labels"]),
        "--min-positive-repos", "1",
        "--min-joint-gain", "1",
        "--min-under-closed", "1",
        "--out-json", str(fixture["out_json"]),
    ])
    assert rc == 0
    report = json.loads(fixture["out_json"].read_text(encoding="utf-8"))
    assert report["version"] == "w5-rsi-loro-eval-v5"
    assert report["protocol_mode"] == "stochastic"
    assert report["temperature"] == 0.3
    assert report["reps"] == 3
    assert report["seeds"] == [101, 102, 103]
    assert report["folds"][0]["seeds_identical"] is False
    assert "all_repeats_identical" not in report["gates"]
    assert report["gates"]["statistical_protocol_valid"] is True
    assert report["gates"]["stochastic_temperature_positive"] is True
    assert report["gates"]["independent_seeds"] is True
    assert report["gates"]["paired_seed_controls"] is True
    assert report["gates"]["interleaved_control_trial"] is True
    assert report["gates"]["under_resolution_closure"] is True
    assert report["asset_under_closed_ticket_count"] == 1
    assert report["asset_under_closed_ticket_ids"] == ["T-a"]
    assert report["asset_under_closed_by_rep"] == [1, 1, 1]
    assert report["asset_under_closed_positive_seed_count"] == 3
    assert report["paired_statistics"]["asset_under_closed_by_rep"]["mean"] == 1.0
    assert report["paired_statistics"]["pooled_bs_delta"]["n"] == 3
    assert report["paired_statistics"]["reps"] == 3


def test_loro_evaluator_v5_under_closure_requires_threshold_and_seed_support(tmp_path):
    fixture = _stochastic_fixture(tmp_path, under_closed_reps=1)
    rc = main([
        "--folds-dir", str(fixture["folds_dir"]),
        "--candidates-root", str(fixture["candidates_root"]),
        "--results-root", str(fixture["results_root"]),
        "--tickets", str(fixture["tickets"]),
        "--labels", str(fixture["labels"]),
        "--min-positive-repos", "1",
        "--min-joint-gain", "1",
        "--min-under-closed", "1",
        "--out-json", str(fixture["out_json"]),
    ])
    assert rc == 0
    report = json.loads(fixture["out_json"].read_text(encoding="utf-8"))
    assert report["asset_under_closed_ticket_count"] == 0.3333
    assert report["asset_under_closed_by_rep"] == [1, 0, 0]
    assert report["asset_under_closed_positive_seed_count"] == 1
    assert report["gates"]["under_resolution_closure"] is False


def test_loro_evaluator_v5_rejects_missing_interleaved_schedule(tmp_path):
    fixture = _stochastic_fixture(tmp_path)
    schedule = fixture["results_root"] / "fold_01_repo_a" / "stat_schedule.jsonl"
    events = [json.loads(line) for line in schedule.read_text(encoding="utf-8").splitlines()]
    _write_jsonl(schedule, events[:-1])
    rc = main([
        "--folds-dir", str(fixture["folds_dir"]),
        "--candidates-root", str(fixture["candidates_root"]),
        "--results-root", str(fixture["results_root"]),
        "--tickets", str(fixture["tickets"]),
        "--labels", str(fixture["labels"]),
        "--min-positive-repos", "1",
        "--min-joint-gain", "1",
        "--out-json", str(fixture["out_json"]),
    ])
    assert rc == 0
    report = json.loads(fixture["out_json"].read_text(encoding="utf-8"))
    assert report["gates"]["interleaved_control_trial"] is False
    assert report["gates"]["statistical_protocol_valid"] is False
