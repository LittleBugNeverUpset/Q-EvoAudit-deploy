import json
from pathlib import Path

from m2agent.models import DummyModel
from m2agent.policies import first_matching_policy, load_library, policy_applies
from m2agent.runner import PROMPT_VERSION, run_ticket


def _policy(trigger="zero_step_unknown_unknown", status="passed"):
    return {
        "artifact_id": f"policy_test_{trigger}",
        "type": "policy",
        "version": 1,
        "source_traces": ["m4_w3_r0_dev"],
        "source_labels": ["T-2026-999999"],
        "content": {
            "name": "test",
            "trigger": trigger,
            "action": "abstain",
            "rationale": "test",
            "source_errors": ["T-2026-999999"],
            "card_artifact_id": None,
        },
        "status": status,
        "created_by": "test",
        "created_at": "2026-12-10T00:00:00Z",
    }


def _sample(*, primitive="UNKNOWN", usage="Unknown", steps=0, difficulty="L1_Direct"):
    return {
        "ticket": {"ticket_id": "T-2026-999999", "difficulty": difficulty,
                   "candidate": {"primitive": primitive}},
        "trace": {"output": {"primitive": primitive, "usage": usage,
                             "resolution": "Resolved", "tool_steps": steps}},
    }


def _ticket():
    return {
        "ticket_id": "T-2026-999999",
        "repo_id": "demo",
        "file": "x.py",
        "line": 1,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "notes": "",
        "candidate": {"primitive": "UNKNOWN", "call": "jwt.encode"},
    }


def _final():
    return json.dumps({
        "action": "final", "primitive": "UNKNOWN", "mode": None, "curve": None,
        "key_size": None, "usage": "Unknown", "confidence": 0.5,
        "evidence_file_line": "x.py:1",
        "evidence_quote": 'token = jwt.encode("utf-8")',
    })


def test_policy_applies_and_skips_pending():
    policy = _policy()
    assert policy_applies(policy, _sample())[0] is True
    assert policy_applies(policy, _sample(steps=1))[0] is False
    assert policy_applies(policy, _sample(difficulty="L4_Hard_Negative"))[0] is False
    assert first_matching_policy([_policy(status="pending")], _sample()) is None


def test_run_ticket_enforces_policy(tmp_path):
    (tmp_path / "x.py").write_text('token = jwt.encode("utf-8")\n', encoding="utf-8")
    trace = run_ticket(_ticket(), tmp_path, DummyModel([_final()]),
                       policies=[_policy()], prompt_version="m2.v6", run_id="policy-1")
    assert trace.outcome.value == "abstain"
    assert trace.output.resolution.value == "Abstain"
    assert trace.output.abstain_reason.startswith("policy_guard:")
    assert trace.verifier.status.value == "not_checked"


def test_run_ticket_without_policy_keeps_resolved(tmp_path):
    (tmp_path / "x.py").write_text('token = jwt.encode("utf-8")\n', encoding="utf-8")
    trace = run_ticket(_ticket(), tmp_path, DummyModel([_final()]), run_id="policy-2")
    assert trace.outcome.value == "success"
    assert trace.output.resolution.value == "Resolved"
    assert PROMPT_VERSION == "m2.v6"


def test_policy_library_loader(tmp_path):
    path = tmp_path / "policies.jsonl"
    path.write_text(json.dumps(_policy()) + "\n", encoding="utf-8")
    assert len(load_library(path)) == 1
    assert load_library(tmp_path / "missing.jsonl") == []


def test_p2_uses_card_applicability():
    from m2agent.cards import card_applies, load_library

    data = Path(__file__).resolve().parents[1] / "data"
    cards = {c["artifact_id"]: c for c in load_library(data / "experience_cards.jsonl")}
    card = cards["card_insufficient_evidence_investigate"]
    sample = {
        "ticket": {"file": "x.py", "difficulty": "L1_Direct", "notes": "",
                   "candidate": {"primitive": "RSA", "call": "rsa.newkeys"}},
        "trace": {"output": {"primitive": "RSA", "usage": "Unknown", "key_size": None,
                             "resolution": "Resolved", "tool_steps": 0,
                             "evidence_quote": "rsa.newkeys(bitsize)"}},
    }
    assert card_applies(card, sample)[0] is True

    policy = _policy(trigger="zero_step_card_applicable")
    policy["content"]["card_artifact_id"] = card["artifact_id"]
    assert policy_applies(policy, sample, cards)[0] is True


def test_run_ticket_enforces_evidence_condition(tmp_path):
    (tmp_path / "x.py").write_text('return new SecretKeySpec(key, "AES")\n', encoding="utf-8")
    policy = _policy(trigger="zero_step_conditions")
    policy["content"]["conditions"] = [{
        "primitive": "AES",
        "key_size": "null",
        "evidence_clues_any": ["new secretkeyspec"],
    }]
    final = json.dumps({
        "action": "final", "primitive": "AES", "mode": None, "curve": None,
        "key_size": None, "usage": "Data_At_Rest_Encryption", "confidence": 0.5,
        "evidence_file_line": "x.py:1",
        "evidence_quote": 'return new SecretKeySpec(key, "AES")',
    })
    trace = run_ticket(_ticket(), tmp_path, DummyModel([final]),
                       policies=[policy], run_id="policy-evidence")
    assert trace.outcome.value == "abstain"
    assert trace.output.abstain_reason.startswith("policy_guard:")
