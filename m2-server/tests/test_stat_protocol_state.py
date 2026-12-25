import json
from pathlib import Path

from scripts.stat_protocol_state import main as state_main


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def _fixture(tmp_path: Path, *, reps: int = 3):
    results_root = tmp_path / "results"
    run_base = "run"
    fold_id = "fold_01"
    fold = results_root / run_base / fold_id
    seeds = [101, 102, 103][:reps]
    protocol = {
        "fold_id": fold_id,
        "design": "paired_interleaved",
        "temperature": 0.3,
        "seeds": seeds,
        "reps": reps,
        "order": [
            {"rep": i, "seed": seed,
             "arms": ["control", "trial"] if i % 2 else ["trial", "control"]}
            for i, seed in enumerate(seeds, start=1)
        ],
    }
    fold.mkdir(parents=True, exist_ok=True)
    (fold / "stat_protocol.json").write_text(json.dumps(protocol), encoding="utf-8")
    events = []
    for item in protocol["order"]:
        for order_in_pair, arm in enumerate(item["arms"]):
            events.append({
                "fold_id": fold_id,
                "rep": item["rep"],
                "seed": item["seed"],
                "arm": arm,
                "order_in_pair": order_in_pair,
                "temperature": 0.3,
            })
    _write_jsonl(fold / "stat_schedule.jsonl", events)
    for rep in range(1, reps + 1):
        for arm_dir in (fold / "a0_control" / f"rep{rep}", fold / f"rep{rep}"):
            _write_jsonl(arm_dir / "results.jsonl", [{"ticket_id": "T-1"}])
            (arm_dir / "summary.json").write_text(json.dumps({"tickets": 1}),
                                                  encoding="utf-8")
    cands = tmp_path / "candidates.jsonl"
    _write_jsonl(cands, [{"asset_id": "a1"}, {"asset_id": "a2"}])
    return {
        "results_root": results_root, "run_base": run_base, "fold_id": fold_id,
        "seeds": ",".join(str(s) for s in seeds), "temperature": "0.3",
        "candidates": cands, "fold": fold,
    }


def _args(fx, command: str) -> list[str]:
    return [
        command,
        "--results-root", str(fx["results_root"]),
        "--run-base", fx["run_base"],
        "--fold-id", fx["fold_id"],
        "--seeds", fx["seeds"],
        "--temperature", fx["temperature"],
        "--candidates", str(fx["candidates"]),
    ]


def test_stat_protocol_state_mark_check_and_resume_guard(tmp_path):
    fx = _fixture(tmp_path)
    assert state_main(_args(fx, "check")) == 1
    assert state_main(_args(fx, "mark")) == 0
    marker = json.loads((fx["fold"] / "fold_complete.json").read_text(encoding="utf-8"))
    assert marker["candidate_count"] == 2
    assert marker["seeds"] == [101, 102, 103]
    assert state_main(_args(fx, "check")) == 0

    # A missing trial artifact invalidates the completed marker.
    (fx["fold"] / "rep2" / "results.jsonl").write_text("", encoding="utf-8")
    assert state_main(_args(fx, "check")) == 1


def test_stat_protocol_state_rejects_changed_candidate_store(tmp_path):
    fx = _fixture(tmp_path)
    assert state_main(_args(fx, "mark")) == 0
    with fx["candidates"].open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"asset_id": "a3"}) + "\n")
    assert state_main(_args(fx, "check")) == 1
    # Re-marking is allowed after the caller reruns the fold with new assets.
    assert state_main(_args(fx, "mark")) == 0
    assert state_main(_args(fx, "check")) == 0


def test_stat_protocol_state_requires_matching_protocol_metadata(tmp_path):
    fx = _fixture(tmp_path)
    protocol = json.loads((fx["fold"] / "stat_protocol.json").read_text(encoding="utf-8"))
    protocol["seeds"] = [101, 102, 999]
    (fx["fold"] / "stat_protocol.json").write_text(json.dumps(protocol), encoding="utf-8")
    assert state_main(_args(fx, "mark")) == 1
