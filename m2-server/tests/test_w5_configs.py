import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "data" / "w5_candidate_configs"


def _config(name: str) -> dict:
    return json.loads((ROOT / name).read_text(encoding="utf-8"))["config"]


def test_a1_a2_configs_are_a_clean_ablation():
    a1 = _config("a1_forced_evidence.json")
    a2 = _config("a2_multi_hypothesis.json")

    assert a1["S0"] == a2["S0"]
    assert a1["S2"]["multi_hypothesis"] is False
    assert a1["S2"]["hypothesis_k"] == 1
    assert a2["S2"]["multi_hypothesis"] is True
    assert a2["S2"]["hypothesis_k"] == 3

    a1_s2 = dict(a1["S2"])
    a2_s2 = dict(a2["S2"])
    a1_s2.pop("multi_hypothesis")
    a1_s2.pop("hypothesis_k")
    a2_s2.pop("multi_hypothesis")
    a2_s2.pop("hypothesis_k")
    assert a1_s2 == a2_s2
    assert a1["S2"]["trace_modulus"] is False
    assert a1["S2"]["trace_recursive_constants"] is False


def test_a0_config_matches_runtime_defaults():
    a0 = _config("a0_corrected_baseline.json")
    assert a0["S0"] == {
        "max_rounds": 3,
        "max_tool_calls": 8,
        "max_tasks_per_round": 2,
        "resynthesis": "from_scratch",
    }
    assert a0["S2"]["multi_hypothesis"] is False
    assert a0["S2"]["hypothesis_k"] == 1


def test_u2_usage_evidence_config_is_a0_plus_two_gate_resolver():
    a0 = _config("a0_corrected_baseline.json")
    u2 = _config("u2_usage_evidence.json")

    assert u2["S0"] == a0["S0"]
    assert u2["S1"] == a0["S1"]
    assert u2["S2"] == a0["S2"]
    assert u2["S3"]["usage_resolver"] == "evidence_v2"
    assert u2["S3"]["usage_recall_threshold"] == 0.10
    assert u2["S3"]["max_usage_gaps"] == 2


def test_u2_1_direct_evidence_config_reuses_the_two_gate_with_new_id():
    u2 = _config("u2_usage_evidence.json")
    u21 = _config("u2_1_direct_evidence.json")

    assert u21["S0"] == u2["S0"]
    assert u21["S1"] == u2["S1"]
    assert u21["S2"] == u2["S2"]
    assert u21["S3"] == u2["S3"]


def test_u2_2_protocol_context_config_reuses_the_two_gate_with_new_id():
    u2 = _config("u2_usage_evidence.json")
    u22 = _config("u2_2_protocol_context.json")

    assert u22["S0"] == u2["S0"]
    assert u22["S1"] == u2["S1"]
    assert u22["S2"] == u2["S2"]
    assert u22["S3"] == u2["S3"]
