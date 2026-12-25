import json
from pathlib import Path

from scripts.validate_run_artifacts import main, validate_run


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )


def _row(tid: str, *, primitive: str = "AES", rules: str = "w5-pqc-name-fix-v1") -> dict:
    return {
        "ticket_id": tid,
        "repo_id": "repo_a",
        "status": "accepted",
        "resolution_status": "resolved",
        "fact": {"primitive": primitive, "mode": "GCM", "curve": None, "key_size": 256, "usage": "Test_Vector"},
        "crypto_fix_audit": {"rules_version": rules},
    }


def _make_run(tmp_path: Path, *, reps: int = 2, rules: str = "w5-pqc-name-fix-v1") -> dict:
    tickets_path = tmp_path / "tickets.jsonl"
    rows = [_row("T-1", rules=rules), _row("T-2", rules=rules)]
    _write_jsonl(tickets_path, [{"ticket_id": "T-1"}, {"ticket_id": "T-2"}])

    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps({
            "candidate_id": "test",
            "config": {
                "S3": {
                    "schema_profile": "expansion-v1",
                    "crypto_fix": True,
                    "crypto_fix_rules_version": rules,
                }
            },
        }),
        encoding="utf-8",
    )

    run_dir = tmp_path / "run"
    for idx in range(1, reps + 1):
        rep_dir = run_dir / f"rep{idx}"
        rep_dir.mkdir(parents=True, exist_ok=True)
        seed = 10 + idx
        (rep_dir / "meta.txt").write_text(
            "\n".join([
                "model: test-27B",
                f"tickets: {tickets_path}",
                "limit: 0",
                f"scaffold_config: {config_path}",
                "think: false",
                f"seed: {seed}",
                "",
            ]),
            encoding="utf-8",
        )
        _write_jsonl(rep_dir / "results.jsonl", rows)
        (rep_dir / "summary.json").write_text(
            json.dumps({
                "tickets": 2,
                "outcomes": {"accepted": 2},
                "resolution_status": {"resolved": 2},
                "seed": seed,
                "scaffold_config": str(config_path),
                "errors": [],
            }),
            encoding="utf-8",
        )
    return {"run_dir": run_dir, "tickets": tickets_path, "config": config_path}


def test_validate_run_artifacts_complete(tmp_path):
    fixture = _make_run(tmp_path)
    report = validate_run(
        fixture["run_dir"],
        tickets_path=fixture["tickets"],
        config_path=fixture["config"],
        expected_reps=2,
        expected_seeds=["11", "12"],
    )
    assert report["status"] == "COMPLETE"
    assert report["reps_identical"] is True
    assert all(rep["complete"] for rep in report["reps"])
    assert report["reps"][0]["rules_versions"] == {"w5-pqc-name-fix-v1": 2}
    assert main([str(fixture["run_dir"]), "--tickets", str(fixture["tickets"]),
                 "--config", str(fixture["config"]), "--seeds", "11,12", "--json"]) == 0


def test_validate_run_artifacts_detects_truncated_line_and_missing_rep(tmp_path):
    fixture = _make_run(tmp_path)
    rep2_results = fixture["run_dir"] / "rep2" / "results.jsonl"
    text = rep2_results.read_text(encoding="utf-8")
    # Simulate power loss in the middle of writing the second row.
    rep2_results.write_text(text[: text.rfind('{"ticket_id": "T-2"')] + '{"ticket_id": "T-2"', encoding="utf-8")
    (fixture["run_dir"] / "rep1" / "summary.json").unlink()

    report = validate_run(
        fixture["run_dir"],
        tickets_path=fixture["tickets"],
        config_path=fixture["config"],
        expected_reps=2,
        expected_seeds=["11", "12"],
    )
    assert report["status"] == "INCOMPLETE"
    assert report["reps"][0]["summary_present"] is False
    assert report["reps"][0]["errors"]
    assert report["reps"][1]["rows"] == 1
    assert report["reps"][1]["invalid_json"]
    assert report["reps"][1]["ends_with_newline"] is False
    assert report["reps"][1]["missing_ticket_ids"] == ["T-2"]

    missing = validate_run(
        tmp_path / "does_not_exist",
        tickets_path=fixture["tickets"],
        expected_reps=2,
    )
    assert missing["status"] == "INCOMPLETE"


def test_validate_run_artifacts_detects_rules_version_and_rep_mismatch(tmp_path):
    fixture = _make_run(tmp_path, rules="w5-crypto-fix-v3")
    # Config expects the new rules, while rows still carry the old version.
    cfg = json.loads(fixture["config"].read_text(encoding="utf-8"))
    cfg["config"]["S3"]["crypto_fix_rules_version"] = "w5-pqc-name-fix-v1"
    fixture["config"].write_text(json.dumps(cfg), encoding="utf-8")
    report = validate_run(
        fixture["run_dir"],
        tickets_path=fixture["tickets"],
        config_path=fixture["config"],
        expected_reps=2,
        expected_seeds=["11", "12"],
    )
    assert report["status"] == "INCOMPLETE"
    assert any("rules_version expected" in e for e in report["reps"][0]["errors"])

    # Fix rules metadata, then make the two deterministic repeats differ.
    fixture2 = _make_run(tmp_path / "second")
    rep2_rows = [
        _row("T-1", primitive="HMAC"),
        _row("T-2"),
    ]
    _write_jsonl(fixture2["run_dir"] / "rep2" / "results.jsonl", rep2_rows)
    report2 = validate_run(
        fixture2["run_dir"],
        tickets_path=fixture2["tickets"],
        config_path=fixture2["config"],
        expected_reps=2,
        expected_seeds=["11", "12"],
    )
    assert report2["status"] == "INCOMPLETE"
    assert report2["reps_identical"] is False
    assert report2["rep_diff_ticket_ids"] == ["T-1"]


def test_validate_run_artifacts_stochastic_mode_allows_differing_rows(tmp_path):
    fixture = _make_run(tmp_path, reps=3)
    # Change one row in each repeat and record stochastic metadata.
    for idx in range(1, 4):
        rep_dir = fixture["run_dir"] / f"rep{idx}"
        meta = (rep_dir / "meta.txt").read_text(encoding="utf-8")
        (rep_dir / "meta.txt").write_text(
            meta.replace("think: false", "think: false\ntemperature: 0.3"),
            encoding="utf-8")
        _write_jsonl(rep_dir / "results.jsonl", [
            _row("T-1", primitive="HMAC" if idx == 2 else "AES"),
            _row("T-2"),
        ])
        summary = json.loads((rep_dir / "summary.json").read_text(encoding="utf-8"))
        summary["temperature"] = 0.3
        (rep_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    deterministic = validate_run(
        fixture["run_dir"], tickets_path=fixture["tickets"],
        config_path=fixture["config"], expected_reps=3,
        expected_seeds=["11", "12", "13"],
    )
    assert deterministic["status"] == "INCOMPLETE"
    assert deterministic["reps_identical"] is False

    stochastic = validate_run(
        fixture["run_dir"], tickets_path=fixture["tickets"],
        config_path=fixture["config"], expected_reps=3,
        expected_seeds=["11", "12", "13"], stochastic=True,
    )
    assert stochastic["status"] == "COMPLETE"
    assert stochastic["protocol_mode"] == "stochastic"
    assert stochastic["reps_identical"] is False
