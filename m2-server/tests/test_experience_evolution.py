import json
import importlib.util
from pathlib import Path

import pytest

from m2agent.experience import (
    external_teacher_cards,
    make_asset,
    privacy_scan_failure_cards,
    validate_asset,
    write_assets,
)
from m2agent.experience_evolution import (
    analyze_learning_curve,
    build_failure_cards,
    build_proposer_messages,
    compact_failure_card_clusters,
    compile_trials,
    coverage_ordered_failure_groups,
    evaluate_trial,
    failure_card_shape,
    privacy_scan_assets,
    propose_deterministic,
    propose_from_model_payload,
    select_coverage_assets,
    select_route_coverage_assets,
    _route_coverage_profile,
    shape_gate_violations,
    select_seen_tickets,
    target_family_coverage,
    write_jsonl,
)


def _ticket(ticket_id, repo, *, call="jwt.encode", primitive="HMAC",
            language="python", difficulty="L1_Direct", l4_subtype=None,
            source_rule="py_jwt_encode", file="src/a.py"):
    return {
        "ticket_id": ticket_id,
        "repo_id": repo,
        "file": file,
        "line": 5,
        "language": language,
        "difficulty": difficulty,
        "l4_subtype": l4_subtype,
        "source_rule_id": source_rule,
        "candidate": {
            "primitive": primitive,
            "call": call,
            "unresolved_slots": ["key_size"],
            "literal_params": {"algorithm": "HS256", "digestmod": "hash_func"},
        },
    }


def _label(ticket_id, *, primitive="HMAC", mode="HMAC-SHA256", key_size=40,
           usage="Token_Signing", fact_status="Complete"):
    return {
        "ticket_id": ticket_id,
        "primitive": primitive,
        "mode_or_curve": mode,
        "key_size": key_size,
        "usage_context": usage,
        "fact_status": fact_status,
    }


def _row(ticket_id, *, resolved=True, primitive="HMAC", mode="HMAC-SHA256",
         key_size=None, usage="Token_Signing", retrieved=None, gaps=None):
    row = {
        "ticket_id": ticket_id,
        "status": "accepted",
        "resolution_status": "resolved" if resolved else "manual_review",
        "fact": {
            "primitive": primitive, "mode": mode, "curve": None,
            "key_size": key_size, "usage": usage,
        },
        "crypto_fact": {
            "primitive": primitive, "mode": mode, "curve": None,
            "key_size": key_size,
        },
        "field_evidence": {"primitive": ["ev_0"]},
        "evidence": [
            {"evidence_id": "ev_0", "source_tool": "grep_repo"},
            {"evidence_id": "ev_1", "source_tool": "preview"},
        ],
        "gaps": gaps or [],
        "rounds": 1,
        "tool_calls": 1,
        "usage_resolution": {
            "value": usage if resolved else None,
            "method": "evidence_v2_direct" if resolved else "evidence_v2_insufficient",
            "manual_review": not resolved,
        },
        "crypto_fix_audit": {"corrections": []},
    }
    if retrieved is not None:
        row["experience_audit"] = {
            "retrieved_count": len(retrieved),
            "retrieved_asset_ids": list(retrieved),
            "routes_applied": [],
        }
    return row


def _manifest():
    return {
        "version": "test-rsi-split",
        "status": "frozen",
        "scan_batches": {
            "batch1": {"repos": ["seed_alpha"], "tickets": 2},
            "batch2": {"repos": ["seed_beta"], "tickets": 1},
        },
        "unseen_eval": {
            "repos": ["unseen_eval_a", "unseen_eval_b"], "tickets": 4,
        },
    }


def test_failure_cards_use_seen_batches_only_and_remove_private_identifiers():
    tickets = [
        _ticket("T-2026-000001", "seed_alpha"),
        _ticket("T-2026-000002", "seed_alpha", difficulty="L4_Hard_Negative",
                l4_subtype="TEST_CODE"),
        _ticket("T-2026-000003", "seed_beta"),
        _ticket("T-2026-000004", "unseen_eval_a"),
    ]
    labels = [
        _label("T-2026-000001"),
        _label("T-2026-000002", key_size=48),
        _label("T-2026-000003"),
        _label("T-2026-000004"),
    ]
    rows = [
        _row("T-2026-000001", key_size=None),
        _row("T-2026-000002", key_size=None, usage="Test_Vector"),
        _row("T-2026-000003", resolved=False, usage="Unknown",
             gaps=[{"field": "usage", "gap_type": "no_direct_evidence"}]),
        _row("T-2026-000004", key_size=None),
    ]
    cards, summary = build_failure_cards(
        rows, tickets, labels, _manifest(),
        through_batch="batch1", source_model="same_policy_14b")
    assert summary["seen_tickets"] == 2
    assert summary["cards"] == 2
    assert summary["unseen_eval_touched"] is False
    payload = json.dumps(cards, ensure_ascii=False)
    for forbidden in ("seed_alpha", "src/a.py", "T-2026-000001", "unseen_eval_a"):
        assert forbidden not in payload
    assert {card["structural"]["call_family"] for card in cards} == {"jwt.encode"}
    assert any("crypto_error:key_size" in card["feedback"]["failure_keys"]
               for card in cards)


def test_seen_selection_rejects_wrong_count_and_overlap():
    tickets = [_ticket("T-2026-000001", "seed_alpha")]
    with pytest.raises(ValueError):
        select_seen_tickets(tickets, _manifest(), "batch1")
    bad = _manifest()
    bad["unseen_eval"]["repos"].append("seed_alpha")
    tickets.extend([_ticket("T-2026-000002", "seed_alpha")])
    with pytest.raises(ValueError):
        select_seen_tickets(tickets, bad, "batch1")


def test_deterministic_proposer_emits_valid_grounded_assets():
    tickets = [
        _ticket("T-2026-010001", "seed_alpha"),
        _ticket("T-2026-010002", "seed_alpha"),
    ]
    labels = [_label("T-2026-010001"), _label("T-2026-010002")]
    rows = [_row("T-2026-010001"), _row("T-2026-010002")]
    for row in rows:
        row["tool_calls"] = 0
    cards, _ = build_failure_cards(
        rows, tickets, labels, _manifest(), through_batch="batch1",
        source_model="same_policy")
    assets = propose_deterministic(cards, max_assets=8, min_support=1)
    assert assets
    assert any(asset["asset_type"] == "evidence_hint" for asset in assets)
    assert any(asset["asset_type"] == "tool_route" for asset in assets)
    for asset in assets:
        assert validate_asset(asset) == []
        assert asset["status"] == "candidate"
        assert set(asset["when"]).issubset({
            "language", "call_family", "source_rule_id", "primitive_hint",
            "difficulty", "l4", "l4_subtype", "api_tokens", "evidence_signals",
        })
        assert "seed_alpha" not in json.dumps(asset)


def test_model_proposal_must_ground_triggers_in_source_cards():
    ticket = _ticket("T-2026-020001", "seed_alpha")
    manifest = _manifest()
    manifest["scan_batches"]["batch1"]["tickets"] = 1
    cards, _ = build_failure_cards(
        [_row("T-2026-020001")], [ticket], [_label("T-2026-020001")],
        manifest, through_batch="batch1", source_model="same_policy")
    good = {
        "assets": [{
            "asset_type": "evidence_hint",
            "title": "Check HMAC key-size evidence",
            "when": {"language": "python", "call_family": "jwt.encode"},
            "action": {"guidance": "Resolve literal key lengths from source evidence."},
            "tags": ["hmac"],
            "rationale": "Repeated from a seen failure cluster.",
        }, {
            "asset_type": "evidence_hint",
            "title": "Ungrounded Java asset",
            "when": {"language": "java"},
            "action": {"guidance": "Inspect source evidence."},
            "rationale": "No Java card supports this trigger.",
        }, {
            "asset_type": "evidence_hint",
            "title": "Forbidden repo trigger",
            "when": {"repo_id": "seed_alpha"},
            "action": {"guidance": "Inspect source evidence."},
            "rationale": "Should be rejected.",
        }],
    }
    accepted, rejected = propose_from_model_payload(
        good, cards, model_role="local_27b")
    assert len(accepted) == 1
    assert accepted[0]["when"] == {"language": "python", "call_family": "jwt.encode"}
    assert accepted[0]["provenance"]["support"] == 1
    assert len(rejected) == 2


def test_model_proposal_rejects_unsupported_default_inference():
    ticket = _ticket("T-2026-020002", "seed_alpha")
    manifest = _manifest()
    manifest["scan_batches"]["batch1"]["tickets"] = 1
    cards, _ = build_failure_cards(
        [_row("T-2026-020002")], [ticket], [_label("T-2026-020002")],
        manifest, through_batch="batch1", source_model="same_policy")
    payload = {"assets": [{
        "asset_type": "evidence_hint",
        "title": "Assume default JWT algorithm",
        "when": {"language": "python", "call_family": "jwt.encode"},
        "action": {
            "guidance": "If missing, assume the library default HS256.",
        },
        "tags": ["jwt"],
        "rationale": "Seen failure cluster.",
    }]}
    accepted, rejected = propose_from_model_payload(
        payload, cards, model_role="main_policy_27b")
    assert accepted == []
    assert "evidence policy violation" in rejected[0]["reason"]


def _trial_asset(title, *, status="candidate", parent_id=None):
    return make_asset(
        asset_type="evidence_hint",
        title=title,
        when={"language": "python", "call_family": "jwt.encode"},
        action={"guidance": "Resolve required values from cited source evidence."},
        tags=["jwt", "evidence"],
        rationale="Synthetic trial asset for unit testing.",
        status=status,
        parent_id=parent_id,
    )


def test_trial_compile_applies_hard_gates_pareto_and_memory(tmp_path):
    tickets = [
        _ticket("T-2026-030001", "seed_alpha"),
        _ticket("T-2026-030002", "seed_alpha"),
    ]
    labels = [
        _label("T-2026-030001", key_size=40),
        _label("T-2026-030002", key_size=48),
    ]
    baseline = [
        _row("T-2026-030001", resolved=False, key_size=40, usage="Unknown"),
        _row("T-2026-030002", resolved=False, key_size=48, usage="Unknown"),
    ]
    pass_asset = _trial_asset("Passing evidence asset")
    fail_asset = _trial_asset("Failing evidence asset")
    pass_rows = [
        _row("T-2026-030001", resolved=True, key_size=40,
             retrieved=[pass_asset["asset_id"]]),
        _row("T-2026-030002", resolved=True, key_size=48,
             retrieved=[pass_asset["asset_id"]]),
    ]
    fail_rows = [
        _row("T-2026-030001", resolved=False, key_size=40, usage="Unknown",
             retrieved=[fail_asset["asset_id"]]),
        _row("T-2026-030002", resolved=False, key_size=48, usage="Unknown",
             retrieved=[fail_asset["asset_id"]]),
    ]
    pass_path = tmp_path / "pass.jsonl"
    fail_path = tmp_path / "fail.jsonl"
    write_jsonl(pass_path, pass_rows)
    write_jsonl(fail_path, fail_rows)
    trials = [
        {"trial_id": "single_pass", "asset_ids": [pass_asset["asset_id"]],
         "results": str(pass_path), "mode": "single"},
        {"trial_id": "single_fail", "asset_ids": [fail_asset["asset_id"]],
         "results": str(fail_path), "mode": "single"},
    ]
    compiled = compile_trials(
        [pass_asset, fail_asset], trials,
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1",
        min_triggered=2, max_keep=8, round_number=1,
    )
    by_id = {asset["asset_id"]: asset for asset in compiled["assets"]}
    assert by_id[pass_asset["asset_id"]]["status"] == "passed"
    assert by_id[fail_asset["asset_id"]]["status"] == "rejected"
    assert compiled["pareto_front"] == [pass_asset["asset_id"]]
    assert compiled["selected_single_assets"] == [pass_asset["asset_id"]]
    statuses = {entry["asset_id"]: entry["status"]
                for entry in compiled["memory_entries"]}
    assert statuses[pass_asset["asset_id"]] == "kept"
    assert statuses[fail_asset["asset_id"]] == "rejected"

    # A combined trial promotes previously passed assets to kept.
    passed_candidate = by_id[pass_asset["asset_id"]]
    combined = compile_trials(
        [passed_candidate],
        [{"trial_id": "combined_pass",
          "asset_ids": [passed_candidate["asset_id"]],
          "results": str(pass_path), "mode": "combined"}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
        round_number=2,
    )
    assert combined["assets"][0]["status"] == "kept"
    assert combined["memory_entries"][0]["change"] == "promote_combined"


def test_evaluate_trial_rejects_unrelated_results_and_requires_triggers(tmp_path):
    tickets = [
        _ticket("T-2026-040001", "seed_alpha"),
        _ticket("T-2026-040002", "seed_alpha"),
    ]
    labels = [_label("T-2026-040001"), _label("T-2026-040002")]
    baseline = [_row("T-2026-040001"), _row("T-2026-040002")]
    trial = [_row("T-2026-040001"), _row("T-2026-040002")]
    result = evaluate_trial(
        baseline, trial, tickets, labels, _manifest(), through_batch="batch1",
        asset_ids=["exp_aaaaaaaaaaaa"], min_triggered=2, trial_id="no_trigger",
    )
    assert result["triggered_tickets"] == 0
    assert result["passed"] is False
    assert "triggered_minimum" in result["failed_gates"]
    with pytest.raises(ValueError):
        evaluate_trial(
            baseline, trial[:1], tickets, labels, _manifest(), through_batch="batch1",
            asset_ids=["exp_aaaaaaaaaaaa"], trial_id="partial",
        )


def test_learning_curve_gate_requires_positive_trend_teacher_margin_and_safety():
    tickets = [
        _ticket("T-2026-050001", "unseen_eval_a", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-050002", "unseen_eval_a", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-050003", "unseen_eval_b", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-050004", "unseen_eval_b", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-050005", "unseen_eval_a", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-050006", "unseen_eval_b", primitive="RSA", call="rsa.newkeys"),
    ]
    labels = [
        _label("T-2026-050001", primitive="RSA", mode=None, key_size=2048,
               usage="Key_Exchange"),
        _label("T-2026-050002", primitive="RSA", mode=None, key_size=2048,
               usage="Key_Exchange"),
        _label("T-2026-050003", primitive="RSA", mode=None, key_size=2048,
               usage="Key_Exchange"),
        _label("T-2026-050004", primitive="RSA", mode=None, key_size=2048,
               usage="Key_Exchange"),
        _label("T-2026-050005", primitive=None, mode=None, key_size=None,
               usage=None, fact_status="Insufficient"),
        _label("T-2026-050006", primitive=None, mode=None, key_size=None,
               usage=None, fact_status="Insufficient"),
    ]
    manifest = {
        "unseen_eval": {"repos": ["unseen_eval_a", "unseen_eval_b"], "tickets": 6},
        "scan_batches": {},
    }

    def rows(resolved_count):
        out = []
        for index, ticket in enumerate(tickets):
            resolved = index < resolved_count
            out.append({
                "ticket_id": ticket["ticket_id"],
                "resolution_status": "resolved" if resolved else "manual_review",
                "fact": {
                    "primitive": "RSA", "mode": None, "curve": None,
                    "key_size": 2048 if resolved else None,
                    "usage": "Key_Exchange" if resolved else "Unknown",
                },
                "gaps": [], "rounds": 1, "tool_calls": 0,
            })
        return out

    stages = {
        "A0": [rows(0)],
        "A5_batch1": [rows(2)],
        "A5_batch2": [rows(3)],
        "A5_batch3": [rows(4)],
        "A5": [rows(4)],
        "B3": [rows(3)],
    }
    report = analyze_learning_curve(stages, tickets, labels, manifest)
    assert report["stages"]["A0"]["metrics"]["balanced_sufficiency"] == 0.5
    assert report["stages"]["A5"]["metrics"]["balanced_sufficiency"] == 1.0
    assert report["stages"]["A5"]["metrics"]["joint_correct_resolved"] == 4
    assert report["curve_bs_deltas"] == [0.125, 0.125]
    assert report["gates"]["final_beats_teacher_bs"] is True
    assert report["gates"]["positive_repo_directions"] is True
    assert report["passed_all_criteria"] is True

    no_teacher_stages = {name: value for name, value in stages.items() if name != "B3"}
    no_teacher = analyze_learning_curve(no_teacher_stages, tickets, labels, manifest)
    assert no_teacher["teacher_evaluated"] is False
    assert "final_beats_teacher_bs" not in no_teacher["gates"]
    assert "all_repeats_final_beats_teacher_bs" not in no_teacher["gates"]
    assert no_teacher["passed_all_criteria"] is True


def test_privacy_scan_reports_invalid_assets_without_modifying_them():
    good = _trial_asset("Valid evidence asset")
    bad = dict(good)
    bad["action"] = {"guidance": "Inspect src/private.py"}
    bad.pop("sha256", None)
    report = privacy_scan_assets([good, bad])
    assert report["valid"] is False
    assert len(report["errors"]) == 1


def test_failure_card_privacy_scan_rejects_private_fields_and_paths():
    clean = _synthetic_failure_cards(1)
    assert privacy_scan_failure_cards(clean)["valid"] is True

    private = [dict(clean[0], repo_id="seed_alpha")]
    report = privacy_scan_failure_cards(private)
    assert report["valid"] is False
    assert any("repo_id" in item for item in report["violations"][0]["errors"])

    nested = [dict(clean[0])]
    nested[0]["structural"] = dict(clean[0]["structural"],
                                   file_path="src/private.py")
    report = privacy_scan_failure_cards(nested)
    assert report["valid"] is False

    unsafe_text = [dict(clean[0])]
    unsafe_text[0]["target"] = dict(clean[0]["target"],
                                    usage_context="https://example.com/secret")
    report = privacy_scan_failure_cards(unsafe_text)
    assert report["valid"] is False


def test_external_teacher_cards_are_minimized_and_require_privacy_scan():
    clean = _synthetic_failure_cards(1)
    projected = external_teacher_cards(clean)
    assert projected[0]["card_id"] == clean[0]["card_id"]
    assert set(projected[0]["structural"]).issubset({
        "language", "difficulty", "l4", "l4_subtype", "source_rule_id",
        "primitive_hint", "call_family", "api_tokens", "literal_params",
        "literal_param_keys", "unresolved_slots", "evidence_signals",
    })
    dirty = [dict(clean[0], raw_code="secret source")]
    with pytest.raises(ValueError, match="privacy scan"):
        external_teacher_cards(dirty)


def test_learning_curve_requires_each_fixed_seed_to_improve():
    tickets = [
        _ticket("T-2026-060001", "unseen_eval_a", primitive="RSA", call="rsa.newkeys"),
        _ticket("T-2026-060002", "unseen_eval_a", primitive="RSA", call="rsa.newkeys"),
    ]
    labels = [
        _label("T-2026-060001", primitive="RSA", mode=None, key_size=2048,
               usage="Key_Exchange"),
        _label("T-2026-060002", primitive=None, mode=None, key_size=None,
               usage=None, fact_status="Insufficient"),
    ]
    manifest = {
        "unseen_eval": {"repos": ["unseen_eval_a"], "tickets": 2},
        "scan_batches": {},
    }

    def rows(resolve_complete):
        return [{
            "ticket_id": "T-2026-060001",
            "resolution_status": "resolved" if resolve_complete else "manual_review",
            "fact": {"primitive": "RSA", "mode": None, "curve": None,
                     "key_size": 2048 if resolve_complete else None,
                     "usage": "Key_Exchange" if resolve_complete else "Unknown"},
        }, {
            "ticket_id": "T-2026-060002",
            "resolution_status": "manual_review",
            "fact": {"primitive": "RSA", "mode": None, "curve": None,
                     "key_size": None, "usage": "Unknown"},
        }]

    stages = {
        "A0": [rows(False), rows(False)],
        "A5": [rows(True), rows(False)],
    }
    report = analyze_learning_curve(
        stages, tickets, labels, manifest,
        final_stage="A5", teacher_stage="B3", curve_stages=("A0", "A5"),
    )
    assert report["stages"]["A5"]["metrics"]["balanced_sufficiency"] > 0.5
    assert report["gates"]["all_repeats_final_beats_baseline_bs"] is False
    assert report["passed_all_criteria"] is False


def _synthetic_failure_cards(count=18):
    cards = []
    for index in range(count):
        cards.append({
            "card_id": f"fc_{index:012d}",
            "batch": "batch1",
            "source_model_role": "main_policy_27b",
            "structural": {
                "language": "python",
                "difficulty": "L4_Hard_Negative",
                "l4": True,
                "l4_subtype": "test_code",
                "source_rule_id": "py_jwt_encode",
                "primitive_hint": "unknown",
                "call_family": "jwt.encode",
                "api_tokens": ["encode", "jwt", "unknown"],
                "literal_params": {"algorithm": "HS256"},
                "literal_param_keys": ["algorithm"],
                "unresolved_slots": ["algorithm"],
            },
            "predicted": {
                "primitive": None, "mode": None, "curve": None,
                "key_size": None, "usage": "Test_Vector",
            },
            "target": {
                "fact_status": "Complete", "primitive": "HMAC",
                "mode_or_curve": "HMAC-SHA256", "key_size": None,
                "usage_context": "Test_Vector",
            },
            "feedback": {
                "failure_keys": ["under_resolution:unspecified"],
                "gap_fields": [], "gap_types": {},
                "resolution_status": "abstain",
            },
        })
    return cards


def test_proposer_messages_compact_repeated_failure_cards():
    cards = _synthetic_failure_cards()
    full = build_proposer_messages(cards, compact=False)
    compact = build_proposer_messages(cards, compact=True)
    full_chars = len(json.dumps(full, ensure_ascii=False))
    compact_chars = len(json.dumps(compact, ensure_ascii=False))
    user = json.loads(compact[1]["content"])
    assert len(compact_failure_card_clusters(cards)) == 1
    assert user["failure_card_clusters"][0]["support"] == 18
    assert "failure_cards" not in user
    assert compact_chars < full_chars
    assert compact_chars < 18000


def _coverage_card(card_id: str, *, language: str, call_family: str,
                   primitive: str, usage: str, under: bool,
                   batch: str = "exp_pilot_01") -> dict:
    return {
        "card_id": card_id,
        "batch": batch,
        "structural": {
            "language": language,
            "call_family": call_family,
            "primitive_hint": primitive.lower(),
            "l4": False,
            "api_tokens": [primitive.lower()],
            "unresolved_slots": [],
            "literal_param_keys": [],
            "literal_params": {},
        },
        "target": {
            "primitive": primitive,
            "usage_context": usage,
            "mode_or_curve": None,
            "key_size": None,
            "fact_status": "Complete",
        },
        "predicted": {},
        "feedback": {
            "failure_keys": ["under_resolution:usage"] if under else ["crypto_error:mode_or_curve"],
            "failure_kinds": ["under_resolution"] if under else ["crypto_error"],
            "resolution_status": "manual_review",
            "tools_used": [],
            "tool_calls": 0,
            "rounds": 1,
        },
    }


def test_coverage_ordering_keeps_rare_under_resolution_family_visible():
    cards = [
        _coverage_card(f"c-hmac-{index}", language="python",
                       call_family="jwt.encode", primitive="HMAC",
                       usage="Token_Signing", under=False)
        for index in range(20)
    ]
    cards.extend([
        _coverage_card("c-md5-a", language="java", call_family="md5",
                       primitive="MD5", usage="Password_Hashing", under=True),
        _coverage_card("c-md5-b", language="java", call_family="md5",
                       primitive="MD5", usage="Password_Hashing", under=True,
                       batch="exp_core_01"),
    ])
    ordered = coverage_ordered_failure_groups(cards)
    first_members = ordered[0][1]
    assert {card["target"]["primitive"] for card in first_members} == {"MD5"}
    coverage = target_family_coverage(cards, limit=2)
    assert coverage[0]["primitive"] == "MD5"
    assert coverage[0]["under_resolution_support"] == 2


def test_coverage_selection_keeps_distinct_under_families():
    cards = [
        _coverage_card(f"c-hmac-{index}", language="python",
                       call_family="jwt.encode", primitive="HMAC",
                       usage="Token_Signing", under=False)
        for index in range(8)
    ]
    cards.extend([
        _coverage_card("c-md5", language="python", call_family="hashlib.md5",
                       primitive="MD5", usage="Password_Hashing", under=True),
        _coverage_card("c-hkdf", language="java", call_family="kdf",
                       primitive="HKDF", usage="Data_At_Rest_Encryption", under=True),
    ])
    high_a = make_asset(
        asset_type="evidence_hint", title="Check HMAC algorithm evidence",
        when={"call_family": "jwt.encode"},
        action={"guidance": "Inspect explicit algorithm evidence."},
        provenance={"source_card_ids": [f"c-hmac-{i}" for i in range(8)]},
    )
    high_b = make_asset(
        asset_type="evidence_hint", title="Trace HMAC definitions",
        when={"call_family": "jwt.encode"},
        action={"guidance": "Trace the referenced definition before resolving."},
        provenance={"source_card_ids": [f"c-hmac-{i}" for i in range(8)]},
    )
    md5 = make_asset(
        asset_type="evidence_hint", title="Check password hash usage",
        when={"call_family": "hashlib.md5"},
        action={"guidance": "Inspect the password-storage consumer."},
        provenance={"source_card_ids": ["c-md5"]},
    )
    hkdf = make_asset(
        asset_type="evidence_hint", title="Inspect KDF consumer",
        when={"call_family": "kdf"},
        action={"guidance": "Inspect the encryption consumer of the derived key."},
        provenance={"source_card_ids": ["c-hkdf"]},
    )
    selected = select_coverage_assets([high_a, high_b, md5, hkdf], cards, max_assets=2)
    assert {asset["asset_id"] for asset in selected} == {
        md5["asset_id"], hkdf["asset_id"]}


def test_route_shape_selection_prioritizes_over_resolution_context():
    over_card = {
        "card_id": "fc_over",
        "batch": "exp_core_01",
        "structural": {
            "language": "python", "call_family": "jwt.encode",
            "primitive_hint": "unknown", "l4": True,
            "source_rule_id": "py_jwt_encode",
        },
        "target": {
            "fact_status": "Insufficient", "primitive": "UNKNOWN",
            "mode_or_curve": None, "key_size": None,
            "usage_context": "Test_Vector",
        },
        "predicted": {"primitive": "HMAC", "mode": "HMAC-SHA256"},
        "feedback": {
            "failure_keys": ["over_resolution"],
            "failure_kinds": ["over_resolution"],
            "resolution_status": "resolved", "tool_calls": 0,
            "gap_fields": [], "gap_types": {},
        },
    }
    under_cards = [
        {
            "card_id": f"fc_under_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "python", "call_family": "jwt.encode",
                "primitive_hint": "hmac", "l4": True,
                "source_rule_id": "py_jwt_encode",
            },
            "target": {
                "fact_status": "Complete", "primitive": "HMAC",
                "mode_or_curve": None, "key_size": None,
                "usage_context": f"Family_{index}",
            },
            "predicted": {
                "primitive": "HMAC", "mode": None, "key_size": None,
            },
            "feedback": {
                "failure_keys": ["under_resolution:mode_or_curve"],
                "failure_kinds": ["under_resolution"],
                "resolution_status": "resolved", "tool_calls": 0,
                "gap_fields": [], "gap_types": {},
            },
        }
        for index in range(3)
    ]
    over_route = make_asset(
        asset_type="tool_route", title="Abstain on JWT over-resolution",
        when={
            "language": "python", "call_family": "jwt.encode", "l4": True,
        },
        action={
            "tool": "trace_symbol_def", "when_gap": "primitive",
            "expected_support": ["primitive"],
            "allow_pre_abstain": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        provenance={"source_card_ids": ["fc_over"]},
    )
    under_route = make_asset(
        asset_type="tool_route", title="Trace generic JWT calls",
        when={"language": "python", "source_rule_id": "py_jwt_decode"},
        action={
            "tool": "trace_symbol_def", "when_gap": "primitive",
            "expected_support": ["primitive"],
            "allow_pre_resolution": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        provenance={
            "source_card_ids": [card["card_id"] for card in under_cards],
        },
    )
    profile = _route_coverage_profile(over_route, [over_card] + under_cards)
    assert profile["over_ctx"]
    assert profile["under_support"] == 3
    assert profile["support"] == 4
    selected = select_route_coverage_assets(
        [under_route, over_route], [over_card] + under_cards, max_assets=1)
    assert [asset["asset_id"] for asset in selected] == [
        over_route["asset_id"]]


def test_deterministic_split_quotas_keep_hints_and_select_routes():
    cards = []
    for index in range(2):
        cards.append({
            "card_id": f"fc_split_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "java", "call_family": "getinstance",
                "primitive_hint": "ml-kem", "l4": False,
                "source_rule_id": "java_get_instance",
            },
            "target": {
                "fact_status": "Complete", "primitive": "ML-KEM",
                "mode_or_curve": "ML-KEM-768",
                "usage_context": "Key_Exchange",
            },
            "predicted": {
                "primitive": "ML-KEM", "mode": "ML-KEM-768",
                "usage": "Unknown",
            },
            "feedback": {
                "failure_keys": ["under_resolution:usage"],
                "failure_kinds": ["under_resolution"],
                "gap_fields": [], "resolution_status": "resolved",
                "tool_calls": 0,
            },
        })
    legacy = propose_deterministic(
        cards, max_assets=1, min_support=2, coverage_aware=True,
        route_shape_coverage=False)
    assert [asset["asset_type"] for asset in legacy] == ["evidence_hint"]
    split = propose_deterministic(
        cards, max_assets=1, max_hint_assets=1, max_route_assets=1,
        min_support=2, coverage_aware=True,
        allow_usage_pre_resolution=True, route_shape_coverage=True,
        proposer_version="deterministic_v4")
    assert sorted(asset["asset_type"] for asset in split) == [
        "evidence_hint", "tool_route"]
    assert all(shape_gate_violations(asset, cards) == [] for asset in split)


def test_coverage_aware_proposer_messages_include_family_portfolio():
    cards = [
        _coverage_card("c-md5", language="java", call_family="md5",
                       primitive="MD5", usage="Password_Hashing", under=True),
        _coverage_card("c-hkdf", language="java", call_family="kdf",
                       primitive="HKDF", usage="Data_At_Rest_Encryption", under=True),
    ]
    messages = build_proposer_messages(
        cards, coverage_aware=True, max_assets=2)
    user = json.loads(messages[1]["content"])
    assert len(user["target_family_coverage"]) == 2
    assert "Coverage portfolio mode is enabled" in messages[0]["content"]


def test_proposer_messages_include_distinct_action_shapes():
    cards = _synthetic_failure_cards()
    messages = build_proposer_messages(cards, compact=True)
    user = json.loads(messages[1]["content"])
    schemas = user["output_shape"]["action_schemas"]
    assert set(schemas) == {"evidence_hint", "tool_route"}
    assert set(schemas["tool_route"]) == {
        "tool", "when_gap", "expected_support", "args_template",
        "allow_pre_abstain", "allow_pre_resolution"}
    assert "guidance" not in schemas["tool_route"]
    assert "guidance/checklist/avoid" in messages[0]["content"]
    tool_args = user["output_shape"]["tool_arg_schemas"]
    assert set(tool_args) == {
        "inspect_code_window", "grep_repo", "trace_symbol_def",
        "find_calls", "lookup_config",
    }
    assert tool_args["trace_symbol_def"] == {
        "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}"}
    assert "Never pass file or line to trace_symbol_def" in messages[0]["content"]
    assert "literal identifiers, never regex" in messages[0]["content"]
    assert "never pass a module or import name" in messages[0]["content"]
    assert "Never put gap or any other unknown key inside when" in messages[0]["content"]
    assert "match at least one provided failure-card cluster" in messages[0]["content"]
    assert "expected_support must be a non-empty subset" in messages[0]["content"]
    assert "set allow_pre_abstain=true" in messages[0]["content"]
    assert "tool_route only fills a missing or non-whitelisted tool" in messages[0]["content"]
    assert "semantic anchors" in messages[0]["content"]
    assert "Cover Java and non-L4 patterns" in messages[0]["content"]


def _shape_card(card_id, *, resolution_status, gap_fields, tool_calls,
                call_family="jwt.encode", primitive="HMAC"):
    card = _coverage_card(
        card_id, language="python", call_family=call_family,
        primitive=primitive, usage="Token_Signing", under=True)
    card["feedback"].update({
        "resolution_status": resolution_status,
        "gap_fields": list(gap_fields),
        "tool_calls": tool_calls,
        "tools_used": ["inspect_code_window"] * tool_calls,
    })
    return card


def test_failure_card_shape_classifies_tool_gap_shapes():
    assert failure_card_shape(_shape_card(
        "c1", resolution_status="abstain", gap_fields=[], tool_calls=0)
    ) == "abstain_without_gap"
    assert failure_card_shape(_shape_card(
        "c2", resolution_status="manual_review", gap_fields=["mode"],
        tool_calls=0)) == "gap_without_tool"
    assert failure_card_shape(_shape_card(
        "c3", resolution_status="manual_review", gap_fields=["mode"],
        tool_calls=2)) == "gaps_already_have_tools"
    assert failure_card_shape(_shape_card(
        "c4", resolution_status="resolved", gap_fields=[], tool_calls=0)
    ) == "resolved_without_gap"
    assert failure_card_shape(_shape_card(
        "c5", resolution_status="resolved", gap_fields=[], tool_calls=1)
    ) == "resolved_with_tools"
    assert failure_card_shape(_shape_card(
        "c6", resolution_status="failed_evidence", gap_fields=[],
        tool_calls=0)) == "other"


def test_shape_gate_requires_actionability_and_semantic_anchor():
    abstain_card = _shape_card(
        "c1", resolution_status="abstain", gap_fields=[], tool_calls=0)
    fallback_card = _shape_card(
        "c2", resolution_status="manual_review", gap_fields=["mode"],
        tool_calls=2)
    resolved_card = _shape_card(
        "c3", resolution_status="resolved", gap_fields=[], tool_calls=0)
    resolved_tools_card = _shape_card(
        "c4", resolution_status="resolved", gap_fields=[], tool_calls=1)
    route_no_flag = make_asset(
        asset_type="tool_route", title="Trace JWT encode definitions",
        when={"call_family": "jwt.encode", "primitive_hint": "hmac"},
        action={"tool": "trace_symbol_def", "when_gap": "primitive",
                "expected_support": ["primitive"],
                "args_template": {"symbol": "{ticket.call_symbol}",
                                  "from_file": "{ticket.file}"}},
        provenance={"source_card_ids": ["c1"]},
    )
    violations = shape_gate_violations(route_no_flag, [abstain_card])
    assert any(v.startswith("shape_abstain_without_gap_requires_pre_abstain")
               for v in violations)
    assert shape_gate_violations(
        {**route_no_flag, "action": {**route_no_flag["action"],
                                     "allow_pre_abstain": True}},
        [abstain_card]) == []
    # A valid model-selected gap tool can still run the route as a
    # supplemental S0 fallback when a per-round slot remains.
    assert shape_gate_violations(route_no_flag, [fallback_card]) == []
    resolved = shape_gate_violations(route_no_flag, [resolved_card])
    assert any(v.startswith("shape_resolved_without_gap_requires_pre_resolution")
               for v in resolved)
    assert shape_gate_violations(
        {**route_no_flag, "action": {**route_no_flag["action"],
                                     "allow_pre_resolution": True}},
        [resolved_card]) == []
    inert = shape_gate_violations(route_no_flag, [resolved_tools_card])
    assert any(v.startswith("shape_resolved_with_tools_route_inert")
               for v in inert)
    usage_pre = make_asset(
        asset_type="tool_route", title="Check usage caller",
        when={"call_family": "jwt.encode", "primitive_hint": "hmac"},
        action={"tool": "find_calls", "when_gap": "usage",
                "expected_support": ["usage"],
                "allow_pre_resolution": True,
                "args_template": {"symbol": "{ticket.call}", "max_hits": 10}},
        provenance={"source_card_ids": ["c3"]},
    )
    assert shape_gate_violations(usage_pre, [resolved_card]) == []
    unsupported_pre = {
        **usage_pre,
        "action": {
            **usage_pre["action"],
            "when_gap": "algorithm",
            "expected_support": ["algorithm"],
        },
    }
    assert any(
        v.startswith("shape_pre_resolution_field_unsupported")
        for v in shape_gate_violations(unsupported_pre, [resolved_card]))
    language_only = {**route_no_flag, "when": {"language": "python"}}
    anchor = shape_gate_violations(
        {**language_only, "action": {**language_only["action"],
                                     "allow_pre_abstain": True}},
        [abstain_card])
    assert any(v.startswith("trigger_missing_semantic_anchor") for v in anchor)
    hint = make_asset(
        asset_type="evidence_hint", title="Check source evidence",
        when={"language": "python"},
        action={"guidance": "Inspect explicit source evidence before resolving."},
        provenance={"source_card_ids": ["c1"]},
    )
    assert any(v.startswith("trigger_missing_semantic_anchor")
               for v in shape_gate_violations(hint, [abstain_card]))
    hint_semantic = make_asset(
        asset_type="evidence_hint", title="Check source evidence",
        when={"call_family": "jwt.encode"},
        action={"guidance": "Inspect explicit source evidence before resolving."},
        provenance={"source_card_ids": ["c2"]},
    )
    assert shape_gate_violations(hint_semantic, [fallback_card]) == []


def test_model_proposal_enforces_shape_gate():
    cards = [
        _shape_card("c1", resolution_status="abstain", gap_fields=[],
                    tool_calls=0),
        _shape_card("c2", resolution_status="resolved", gap_fields=[],
                    tool_calls=1),
    ]
    base = {
        "assets": [{
            "asset_type": "tool_route",
            "title": "Trace JWT encode symbols",
            "when": {"call_family": "jwt.encode", "primitive_hint": "hmac"},
            "action": {"tool": "trace_symbol_def", "when_gap": "primitive",
                       "expected_support": ["primitive"],
                       "args_template": {"symbol": "{ticket.call_symbol}",
                                         "from_file": "{ticket.file}"}},
            "rationale": "Seen JWT gap cluster.",
        }],
    }
    accepted, rejected = propose_from_model_payload(
        base, cards[:1], model_role="local_27b")
    assert accepted == []
    assert "shape gate violation" in rejected[0]["reason"]
    assert "shape_abstain_without_gap_requires_pre_abstain" in rejected[0]["reason"]
    fixed = {"assets": [{**base["assets"][0],
                         "action": {**base["assets"][0]["action"],
                                    "allow_pre_abstain": True}}]}
    accepted, rejected = propose_from_model_payload(
        fixed, cards[:1], model_role="local_27b")
    assert len(accepted) == 1 and rejected == []
    accepted, rejected = propose_from_model_payload(
        fixed, cards[1:2], model_role="local_27b")
    assert accepted == []
    assert "shape_resolved_with_tools_route_inert" in rejected[0]["reason"]


def test_proposer_clusters_expose_failure_shapes_and_route_requirements():
    cards = [
        _shape_card("c1", resolution_status="abstain", gap_fields=[],
                    tool_calls=0),
        _shape_card("c2", resolution_status="manual_review", gap_fields=["mode"],
                    tool_calls=2),
    ]
    messages = build_proposer_messages(cards, compact=True)
    user = json.loads(messages[1]["content"])
    cluster = user["failure_card_clusters"][0]
    assert cluster["failure_shapes"] == {
        "abstain_without_gap": 1, "gaps_already_have_tools": 1}
    assert set(cluster["route_requirements"]) == {
        "tool_route requires allow_pre_abstain=true (gap is never emitted)",
        "tool_route can execute only as a supplemental S0 fallback when a "
        "per-round slot remains; align when_gap with an emitted gap field",
    }
    assert "obey them deterministically" in messages[0]["content"]
    assert "allow_pre_abstain=true" in messages[0]["content"]
    assert "supplemental S0 fallback" in messages[0]["content"]


def test_deterministic_proposer_emits_pre_abstain_tool_route():
    cards = _synthetic_failure_cards()
    assets = propose_deterministic(cards, min_support=2)
    routes = [
        asset for asset in assets
        if asset["asset_type"] == "tool_route"
        and asset["action"].get("allow_pre_abstain")
    ]
    assert len(routes) == 1
    route = routes[0]
    assert route["when"]["call_family"] == "jwt.encode"
    assert route["when"]["primitive_hint"] == "unknown"
    assert route["action"]["tool"] == "trace_symbol_def"
    assert route["action"]["expected_support"] == ["primitive", "mode"]
    assert route["action"]["args_template"] == {
        "symbol": "{ticket.call_symbol}",
        "from_file": "{ticket.file}",
    }


def test_deterministic_proposer_uses_source_rule_anchor_when_call_family_missing():
    cards = []
    for index in range(2):
        cards.append({
            "card_id": f"fc_kdf_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "python", "call_family": None,
                "primitive_hint": "unknown", "l4": False,
                "source_rule_id": "py_kdf_derive",
            },
            "target": {
                "fact_status": "Complete", "primitive": "HKDF",
                "usage_context": "Data_At_Rest_Encryption",
            },
            "predicted": {"primitive": "HKDF", "mode": None},
            "feedback": {
                "failure_keys": ["under_resolution:mode"],
                "failure_kinds": ["under_resolution"],
                "gap_fields": ["mode"], "gap_types": {"mode": "missing_value"},
                "resolution_status": "abstain", "tool_calls": 1,
            },
        })
    assets = propose_deterministic(cards, min_support=2)
    hints = [asset for asset in assets if asset["asset_type"] == "evidence_hint"]
    assert len(hints) == 1
    assert hints[0]["when"] == {
        "language": "python", "source_rule_id": "py_kdf_derive"}
    assert not any(set(asset["when"]) == {"language"} for asset in assets)


def test_deterministic_proposer_sets_pre_resolution_for_resolved_cluster():
    cards = []
    for index in range(2):
        cards.append({
            "card_id": f"fc_pqc_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "java", "call_family": "getinstance",
                "primitive_hint": "ml-kem", "l4": False,
                "source_rule_id": "java_get_instance",
            },
            "target": {
                "fact_status": "Complete", "primitive": "ML-KEM",
                "usage_context": "Key_Exchange",
            },
            "predicted": {"primitive": None, "mode": None},
            "feedback": {
                "failure_keys": ["under_resolution:unspecified"],
                "failure_kinds": ["under_resolution"],
                "gap_fields": [], "resolution_status": "resolved",
                "tool_calls": 0,
            },
        })
    assets = propose_deterministic(cards, min_support=2)
    routes = [asset for asset in assets if asset["asset_type"] == "tool_route"]
    assert len(routes) == 1
    assert routes[0]["action"].get("allow_pre_resolution") is True
    assert "allow_pre_abstain" not in routes[0]["action"]
    assert shape_gate_violations(routes[0], cards) == []


def test_deterministic_proposer_emits_usage_route_for_mlkem_usage_cluster():
    cards = []
    for index in range(2):
        cards.append({
            "card_id": f"fc_mlkem_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "java", "call_family": "getinstance",
                "primitive_hint": "ml-kem", "l4": False,
                "source_rule_id": "java_get_instance",
            },
            "target": {
                "fact_status": "Complete", "primitive": "ML-KEM",
                "mode_or_curve": "ML-KEM-768",
                "usage_context": "Key_Exchange",
            },
            "predicted": {
                "primitive": "ML-KEM", "mode": "ML-KEM-768",
                "usage": "Unknown",
            },
            "feedback": {
                "failure_keys": ["under_resolution:unspecified"],
                "failure_kinds": ["under_resolution"],
                "gap_fields": [], "resolution_status": "resolved",
                "tool_calls": 0,
            },
        })
    assets = propose_deterministic(cards, min_support=2)
    routes = [asset for asset in assets if asset["asset_type"] == "tool_route"]
    assert len(routes) == 1
    action = routes[0]["action"]
    assert action["tool"] == "find_calls"
    assert action["when_gap"] == "usage"
    assert action["expected_support"] == ["usage"]
    assert not action.get("allow_pre_resolution")
    assert not action.get("allow_pre_abstain")
    assert shape_gate_violations(routes[0], cards) == []

    assets_pre = propose_deterministic(
        cards, min_support=2, allow_usage_pre_resolution=True,
        proposer_version="deterministic_v4")
    routes_pre = [
        asset for asset in assets_pre
        if asset["asset_type"] == "tool_route"
    ]
    assert len(routes_pre) == 1
    assert routes_pre[0]["action"].get("allow_pre_resolution") is True
    assert routes_pre[0]["provenance"]["proposer"] == "deterministic_v4"
    assert shape_gate_violations(routes_pre[0], cards) == []

    old_primitive_route = make_asset(
        asset_type="tool_route",
        title="Trace ML-KEM getInstance definitions",
        when=routes[0]["when"],
        action={
            "tool": "trace_symbol_def", "when_gap": "primitive",
            "expected_support": ["primitive"],
            "allow_pre_resolution": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        provenance={"source_card_ids": [card["card_id"] for card in cards]},
    )
    violations = shape_gate_violations(old_primitive_route, cards)
    assert any(v.startswith("route_field_mismatch") for v in violations)
    assert any(v.startswith("route_expected_support_mismatch") for v in violations)


def test_failure_card_unresolved_fields_use_crypto_error_keys():
    from m2agent.experience_evolution import failure_card_unresolved_fields

    jwt_card = {
        "card_id": "fc_jwt_over",
        "structural": {
            "language": "python", "call_family": "jwt.encode",
            "primitive_hint": "unknown", "l4": True,
            "source_rule_id": "py_jwt_encode",
        },
        "target": {
            "fact_status": "Insufficient", "primitive": "UNKNOWN",
            "mode_or_curve": None, "usage_context": "Test_Vector",
        },
        "predicted": {
            "primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
            "usage": "Test_Vector",
        },
        "feedback": {
            "failure_keys": [
                "crypto_error:mode_or_curve", "crypto_error:primitive",
                "over_resolution",
            ],
            "failure_kinds": ["crypto_error", "over_resolution"],
            "resolution_status": "resolved", "tool_calls": 0,
            "gap_fields": [],
        },
    }
    assert failure_card_unresolved_fields(jwt_card) == {"primitive", "mode"}

    pbkdf2_card = {
        **jwt_card,
        "structural": {
            "language": "python", "call_family": "pbkdf2",
            "primitive_hint": "pbkdf2", "l4": False,
        },
        "target": {
            "fact_status": "Insufficient", "primitive": "PBKDF2",
            "mode_or_curve": None, "usage_context": "Password_Hashing",
        },
        "predicted": {
            "primitive": "PBKDF2", "mode": "PBKDF2-HMAC-SHA256",
            "curve": None, "usage": "Password_Hashing",
        },
        "feedback": {
            "failure_keys": ["crypto_error:mode_or_curve", "over_resolution"],
            "failure_kinds": ["crypto_error", "over_resolution"],
            "resolution_status": "resolved", "tool_calls": 0,
            "gap_fields": [],
        },
    }
    assert failure_card_unresolved_fields(pbkdf2_card) == {"mode"}


def test_deterministic_singleton_over_resolution_route_aligns_hooks():
    card = {
        "card_id": "fc_jwt_over_single",
        "batch": "w5_dev_seen146",
        "structural": {
            "language": "python", "call_family": "jwt.encode",
            "primitive_hint": "unknown", "l4": True,
            "source_rule_id": "py_jwt_encode",
        },
        "target": {
            "fact_status": "Insufficient", "primitive": "UNKNOWN",
            "mode_or_curve": None, "key_size": None,
            "usage_context": "Test_Vector",
        },
        "predicted": {
            "primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
            "key_size": None, "usage": "Test_Vector",
        },
        "feedback": {
            "failure_keys": [
                "crypto_error:mode_or_curve", "crypto_error:primitive",
                "over_resolution",
            ],
            "failure_kinds": ["crypto_error", "over_resolution"],
            "resolution_status": "resolved", "tool_calls": 0,
            "tools_used": [], "gap_fields": [], "gap_types": {},
        },
    }
    assets = propose_deterministic(
        [card], min_support=2, min_route_support=1,
        coverage_aware=True, prefer_routes=True,
        allow_usage_pre_resolution=True,
        proposer_version="deterministic_v4")
    routes = [a for a in assets if a["asset_type"] == "tool_route"]
    assert len(routes) == 1
    route = routes[0]
    assert route["when"] == {
        "language": "python", "call_family": "jwt.encode", "l4": True,
    }
    action = route["action"]
    assert action["tool"] == "trace_symbol_def"
    assert action["when_gap"] == "primitive"
    # Over-resolution clusters resolve without a gap; they guard null-field
    # pre-resolution but must not enable pre-abstain by themselves.
    assert not action.get("allow_pre_abstain")
    assert action["allow_pre_resolution"] is True
    assert shape_gate_violations(route, [card]) == []


def test_over_resolution_route_rejected_when_matched_abstain_card_conflicts():
    over_card = {
        "card_id": "fc_over_conflict",
        "batch": "w5_dev_seen146",
        "structural": {
            "language": "python", "call_family": "jwt.encode",
            "primitive_hint": "unknown", "l4": True,
            "source_rule_id": "py_jwt_encode",
        },
        "target": {
            "fact_status": "Insufficient", "primitive": "UNKNOWN",
            "mode_or_curve": None, "key_size": None,
            "usage_context": "Test_Vector",
        },
        "predicted": {
            "primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
            "key_size": None, "usage": "Test_Vector",
        },
        "feedback": {
            "failure_keys": [
                "crypto_error:mode_or_curve", "crypto_error:primitive",
                "over_resolution",
            ],
            "failure_kinds": ["crypto_error", "over_resolution"],
            "resolution_status": "resolved", "tool_calls": 0,
            "tools_used": [], "gap_fields": [], "gap_types": {},
        },
    }
    abstain_card = {
        **over_card,
        "card_id": "fc_under_conflict",
        "batch": "exp_targeted_02",
        "target": {
            "fact_status": "Complete", "primitive": "HMAC",
            "mode_or_curve": "HMAC-SHA256", "key_size": 48,
            "usage_context": "Test_Vector",
        },
        "predicted": {
            "primitive": "UNKNOWN", "mode": None, "curve": None,
            "key_size": None, "usage": "Test_Vector",
        },
        "feedback": {
            "failure_keys": ["under_resolution:unspecified"],
            "failure_kinds": ["under_resolution"],
            "resolution_status": "abstain", "tool_calls": 0,
            "tools_used": [], "gap_fields": [], "gap_types": {},
        },
    }
    assets = propose_deterministic(
        [over_card, abstain_card], min_support=2, min_route_support=1,
        coverage_aware=True, prefer_routes=True,
        allow_usage_pre_resolution=True,
        proposer_version="deterministic_v4")
    routes = [a for a in assets if a["asset_type"] == "tool_route"]
    assert all(not (a.get("action") or {}).get("allow_pre_abstain")
               for a in routes if a["provenance"]["source_card_ids"] == [
                   "fc_over_conflict"])
    # A pre-abstain route from the under-resolution card would also match the
    # over-resolution card; the full trigger-matched shape gate rejects it as
    # a mixed Complete/Insufficient label-policy conflict.
    assert routes == []
    abstain_route = make_asset(
        asset_type="tool_route",
        title="Trace jwt encode before abstaining",
        when={"language": "python", "call_family": "jwt.encode",
              "l4": True, "primitive_hint": "unknown"},
        action={
            "tool": "trace_symbol_def", "when_gap": "primitive",
            "expected_support": ["primitive", "mode"],
            "allow_pre_abstain": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        provenance={"source_card_ids": ["fc_under_conflict"]},
    )
    conflicts = shape_gate_violations(
        abstain_route, [over_card, abstain_card])
    assert any(v.startswith("label_conflict_pre_abstain")
               for v in conflicts)


def test_coverage_selection_prefers_route_at_equal_coverage():
    cards = []
    for index in range(2):
        cards.append({
            "card_id": f"fc_route_pref_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "python", "call_family": "jwt.encode",
                "primitive_hint": "unknown", "l4": True,
                "source_rule_id": "py_jwt_encode",
            },
            "target": {
                "fact_status": "Complete", "primitive": "HMAC",
                "mode_or_curve": "HMAC-SHA256", "key_size": 48,
                "usage_context": "Test_Vector",
            },
            "predicted": {
                "primitive": None, "mode": None, "curve": None,
                "key_size": None, "usage": None,
            },
            "feedback": {
                "failure_keys": ["under_resolution:unspecified"],
                "failure_kinds": ["under_resolution"],
                "resolution_status": "abstain", "tool_calls": 0,
                "gap_fields": [], "gap_types": {},
            },
        })
    hint_only = propose_deterministic(
        cards, max_assets=1, min_support=2, coverage_aware=True,
        prefer_routes=False)
    route_pref = propose_deterministic(
        cards, max_assets=1, min_support=2, coverage_aware=True,
        prefer_routes=True)
    assert [a["asset_type"] for a in hint_only] == ["evidence_hint"]
    assert [a["asset_type"] for a in route_pref] == ["tool_route"]


def test_coarse_route_cluster_merges_call_families_with_support():
    cards = []
    for index, call_family in enumerate(("getinstance", "createcipher")):
        cards.append({
            "card_id": f"fc_coarse_{index}",
            "batch": "exp_core_01",
            "structural": {
                "language": "java", "call_family": call_family,
                "primitive_hint": "aes", "l4": False,
                "source_rule_id": f"java_{call_family}",
            },
            "target": {
                "fact_status": "Complete", "primitive": "AES",
                "mode_or_curve": "GCM", "key_size": 256,
                "usage_context": "Data_At_Rest_Encryption",
            },
            "predicted": {
                "primitive": "AES", "mode": "GCM", "curve": None,
                "key_size": 256, "usage": "Unknown",
            },
            "feedback": {
                "failure_keys": ["under_resolution:usage"],
                "failure_kinds": ["under_resolution"],
                "resolution_status": "manual_review",
                "tool_calls": 2, "gap_fields": ["usage"],
                "gap_types": {"usage": "usage_protocol_config"},
            },
        })
    assets = propose_deterministic(
        cards, min_support=2, min_route_support=2,
        coverage_aware=True, prefer_routes=True, coarse_routes=True,
        proposer_version="deterministic_v4")
    routes = [a for a in assets if a["asset_type"] == "tool_route"]
    assert len(routes) == 1
    assert routes[0]["when"] == {
        "language": "java", "primitive_hint": "aes",
    }
    assert routes[0]["provenance"].get("coarse_cluster") is True
    assert shape_gate_violations(routes[0], cards) == []


def test_preflight_pre_resolution_respects_optional_field_unresolved_slot():
    script_path = (
        Path(__file__).resolve().parents[1]
        / "scripts" / "preflight_seen_expansion_v2_folds.py"
    )
    spec = importlib.util.spec_from_file_location(
        "preflight_test_optional", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    route = make_asset(
        asset_type="tool_route",
        title="Optional HMAC mode route",
        when={"language": "python", "call_family": "hmac.new"},
        action={
            "tool": "grep_repo", "when_gap": "mode",
            "expected_support": ["mode"],
            "allow_pre_resolution": True,
            "args_template": {"pattern": "digestmod", "max_hits": 5},
        },
        status="candidate",
    )
    row = {
        "status": "accepted", "tool_calls": 0, "rounds": 1, "gaps": [],
        "fact": {"primitive": "HMAC", "mode": None, "usage": "Test_Vector"},
    }
    ticket = {
        "candidate": {
            "primitive": "HMAC", "call": "hmac.new",
            "unresolved_slots": [], "literal_params": {},
        },
    }
    events = module._phase_events([route], ticket, row)
    assert not any(event["phase"] == "pre_resolution" for event in events)
    ticket["candidate"]["unresolved_slots"] = ["mode"]
    events = module._phase_events([route], ticket, row)
    assert [event["phase"] for event in events] == ["pre_resolution"]


def test_preflight_replays_supplemental_s0_fallback_when_slot_remains():
    script_path = (
        Path(__file__).resolve().parents[1]
        / "scripts" / "preflight_seen_expansion_v2_folds.py"
    )
    spec = importlib.util.spec_from_file_location("preflight_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    route = make_asset(
        asset_type="tool_route",
        title="Find ML-KEM getInstance callers",
        when={"language": "java", "call_family": "getinstance",
              "primitive_hint": "ml-kem", "l4": False},
        action={
            "tool": "find_calls", "when_gap": "usage",
            "expected_support": ["usage"],
            "args_template": {"symbol": "{ticket.call}", "max_hits": 10},
        },
        tags=["ml-kem", "usage", "tool_route", "fallback"],
        status="kept",
    )
    ticket = {
        "ticket_id": "T-2027-200053",
        "file": "src/Main.java",
        "line": 42,
        "language": "java",
        "candidate": {"primitive": "ML-KEM", "call": "Cipher.getInstance"},
    }
    row = {
        "status": "manual_review",
        "tool_calls": 1,
        "rounds": 1,
        "gaps": [{
            "field": "usage", "gap_type": "missing_usage",
            "why": "usage is unknown", "tool": "inspect_code_window",
            "args": {"file": "src/Main.java", "line": 42, "radius": 20},
        }],
    }
    events = module._phase_events([route], ticket, row)
    assert events == [{
        "phase": "fallback",
        "asset_id": route["asset_id"],
        "field": "usage",
        "tool": "find_calls",
    }]
    # Two gaps share the two per-round slots: the first model tool plus one
    # fallback consume the round, so the second gap does not run.
    two_gaps = {**row, "tool_calls": 2, "gaps": [
        {**row["gaps"][0], "field": "usage"},
        {"field": "usage", "gap_type": "missing_usage", "why": "usage",
         "tool": "inspect_code_window",
         "args": {"file": "src/Main.java", "line": 42, "radius": 20}},
    ]}
    events = module._phase_events([route], ticket, two_gaps)
    assert events == [{
        "phase": "fallback",
        "asset_id": route["asset_id"],
        "field": "usage",
        "tool": "find_calls",
    }]


def test_deterministic_proposer_omits_inert_route_but_keeps_hint():
    cards = _synthetic_failure_cards()
    for card in cards:
        card["feedback"]["tool_calls"] = 1
    assets = propose_deterministic(cards, min_support=2)
    assert any(asset["asset_type"] == "evidence_hint" for asset in assets)
    assert not any(asset["asset_type"] == "tool_route" for asset in assets)


def test_proposer_cli_uses_compact_prompt_and_accepts_model_output(tmp_path, monkeypatch):
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "propose_experience_assets.py"
    spec = importlib.util.spec_from_file_location("propose_experience_assets_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    cards_path = tmp_path / "cards.jsonl"
    write_jsonl(cards_path, _synthetic_failure_cards())
    captured = {}

    class FakeOllama:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs

        def generate(self, messages):
            captured["messages"] = messages
            return json.dumps({
                "assets": [{
                    "asset_type": "evidence_hint",
                    "title": "Resolve explicit JWT test algorithm",
                    "when": {"language": "python", "call_family": "jwt.encode"},
                    "action": {
                        "guidance": "Check the explicit algorithm literal before resolving.",
                        "checklist": ["Inspect the callsite argument"],
                        "avoid": ["Do not infer from the function name"],
                    },
                    "tags": ["jwt", "test_code"],
                    "rationale": "Repeated failure cluster in seen test-code calls.",
                }]
            })

    monkeypatch.setattr(module, "OllamaModel", FakeOllama)
    out = tmp_path / "assets.jsonl"
    out_memory = tmp_path / "memory.jsonl"
    summary = tmp_path / "summary.json"
    rc = module.main([
        "--cards", str(cards_path), "--mode", "ollama",
        "--out", str(out), "--out-memory", str(out_memory),
        "--summary", str(summary), "--max-assets", "2",
        "--num-ctx", "8192", "--max-tokens", "2048",
        "--coverage-aware",
    ])
    assert rc == 0
    user = json.loads(captured["messages"][1]["content"])
    assert user["failure_card_clusters"][0]["support"] == 18
    assert "target_family_coverage" in user
    assert captured["kwargs"]["num_ctx"] == 8192
    assert captured["kwargs"]["max_tokens"] == 2048
    result = json.loads(summary.read_text(encoding="utf-8"))
    assert result["outputs"]["new_assets"] == 1
    assert result["coverage_aware"] is True
    assert result["context"]["chunks"] == 1
    assert result["context"]["prompt_chars"][0] < result["context"]["max_prompt_chars"]


def test_proposer_cli_splits_chunk_after_invalid_json(tmp_path, monkeypatch):
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "propose_experience_assets.py"
    spec = importlib.util.spec_from_file_location(
        "propose_experience_assets_fallback_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    cards_path = tmp_path / "cards.jsonl"
    write_jsonl(cards_path, _synthetic_failure_cards(2))
    calls = []

    class FakeOllama:
        def __init__(self, **kwargs):
            self.last_meta = {}

        def generate(self, messages):
            calls.append(messages)
            if len(calls) == 1:
                self.last_meta = {
                    "done_reason": "length",
                    "eval_count": 2048,
                    "content_chars": 17,
                }
                return "{\"assets\": [truncated"
            self.last_meta = {"done_reason": "stop", "eval_count": 20}
            return json.dumps({"assets": []})

    monkeypatch.setattr(module, "OllamaModel", FakeOllama)
    out = tmp_path / "assets.jsonl"
    summary = tmp_path / "summary.json"
    rc = module.main([
        "--cards", str(cards_path), "--mode", "ollama",
        "--out", str(out), "--summary", str(summary),
        "--max-assets", "2", "--num-ctx", "8192", "--max-tokens", "2048",
    ])
    assert rc == 0
    result = json.loads(summary.read_text(encoding="utf-8"))
    assert len(calls) == 3
    assert result["context"]["model_calls"] == 3
    assert result["context"]["fallback_splits"] == [{
        "chunk": 1, "cards": 2, "fallback": "split_single_card"}]
    assert result["context"]["parse_failures"][0]["meta"]["done_reason"] == "length"
    assert "truncated" in result["context"]["parse_failures"][0]["raw_preview"]


def test_deepseek_proposer_refuses_private_cards_before_client_init(tmp_path, monkeypatch):
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "propose_experience_assets.py"
    spec = importlib.util.spec_from_file_location(
        "propose_experience_assets_deepseek_privacy_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    cards = _synthetic_failure_cards(2)
    cards[0]["repo_id"] = "seed_alpha"
    cards_path = tmp_path / "cards.jsonl"
    write_jsonl(cards_path, cards)
    initialized = []

    class FakeDeepSeek:
        def __init__(self, **kwargs):
            initialized.append(kwargs)

    monkeypatch.setattr(module, "DeepSeekModel", FakeDeepSeek)
    with pytest.raises(SystemExit, match="privacy scan failed"):
        module.main([
            "--cards", str(cards_path), "--mode", "deepseek",
            "--out", str(tmp_path / "assets.jsonl"),
            "--summary", str(tmp_path / "summary.json"),
            "--num-ctx", "8192", "--max-tokens", "2048",
        ])
    assert initialized == []


def test_deepseek_proposer_fake_client_checks_privacy_and_evidence_policy(tmp_path, monkeypatch):
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "propose_experience_assets.py"
    spec = importlib.util.spec_from_file_location(
        "propose_experience_assets_deepseek_fake_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    cards_path = tmp_path / "cards.jsonl"
    write_jsonl(cards_path, _synthetic_failure_cards(2))
    memory_path = tmp_path / "memory.jsonl"
    write_jsonl(memory_path, [{
        "memory_id": "mem_private_marker",
        "round": 0,
        "batch": "all_seen",
        "split": "seen:all_seen",
        "asset_id": "exp_private_marker",
        "status": "rejected",
        "change": "reject",
        "reason": "memory must not be sent externally",
        "observed": {},
    }])
    captured = {}

    class FakeDeepSeek:
        def __init__(self, **kwargs):
            captured["init"] = kwargs
            self.last_meta = {}

        def generate(self, messages):
            captured["messages"] = messages
            return json.dumps({"assets": [
                {
                    "asset_type": "evidence_hint",
                    "title": "Inspect explicit JWT test algorithm",
                    "when": {"language": "python", "call_family": "jwt.encode"},
                    "action": {
                        "guidance": "Inspect the explicit algorithm or fixture definition before resolving.",
                    },
                    "tags": ["hmac", "test_code"],
                    "rationale": "Repeated under-resolution in seen test calls.",
                },
                {
                    "asset_type": "evidence_hint",
                    "title": "Use a guessed default",
                    "when": {"language": "python", "call_family": "jwt.encode"},
                    "action": {
                        "guidance": "Assume the library default is HS256 and resolve it.",
                    },
                    "tags": ["hmac"],
                    "rationale": "Policy-violating proposal for a negative test.",
                },
            ]})

    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-secret-do-not-log")
    monkeypatch.setattr(module, "DeepSeekModel", FakeDeepSeek)
    out = tmp_path / "assets.jsonl"
    rejected = tmp_path / "rejected.jsonl"
    summary = tmp_path / "summary.json"
    rc = module.main([
        "--cards", str(cards_path), "--mode", "deepseek",
        "--think", "true", "--max-assets", "2",
        "--memory", str(memory_path),
        "--rejected-out", str(rejected),
        "--out", str(out), "--summary", str(summary),
        "--num-ctx", "8192", "--max-tokens", "2048",
    ])
    assert rc == 0
    assert captured["init"]["base_url"] == "https://api.deepseek.com"
    assert captured["init"]["model"] == "deepseek-v4-pro"
    assert captured["init"]["thinking"] == "enabled"
    prompt_text = json.dumps(captured["messages"], ensure_ascii=False)
    assert "test-secret-do-not-log" not in prompt_text
    assert "memory must not be sent externally" not in prompt_text
    result = json.loads(summary.read_text(encoding="utf-8"))
    assert result["mode"] == "deepseek"
    assert result["outputs"]["new_assets"] == 1
    assert result["outputs"]["rejected"] == 1
    assert result["context"]["external_privacy"]["valid"] is True
    assert result["context"]["external_memory_omitted"] is True
    rejected_rows = [json.loads(line) for line in rejected.read_text(encoding="utf-8").splitlines()
                     if line.strip()]
    assert any("evidence policy violation" in str(row.get("reason") or "")
               for row in rejected_rows)
    assert "test-secret-do-not-log" not in summary.read_text(encoding="utf-8")


def test_trial_rejects_a_repo_material_regression_even_when_pooled_bs_rises():
    manifest = {
        "scan_batches": {
            "batch1": {"repos": ["seed_alpha", "seed_beta"], "tickets": 6},
        },
        "unseen_eval": {"repos": ["unseen_eval_a"], "tickets": 0},
    }
    tickets = [_ticket(f"T-2026-07{i:04d}", "seed_alpha") for i in range(3)]
    tickets += [_ticket(f"T-2026-08{i:04d}", "seed_beta") for i in range(3)]
    labels = [_label(f"T-2026-07{i:04d}") for i in range(3)]
    labels += [_label(f"T-2026-08{i:04d}") for i in range(3)]
    baseline = [_row(f"T-2026-07{i:04d}", resolved=False, usage="Unknown")
                for i in range(3)]
    baseline += [_row(f"T-2026-08{i:04d}", resolved=True) for i in range(3)]
    asset_id = "exp_aaaaaaaaaaaa"
    trial = [_row(f"T-2026-07{i:04d}", resolved=True, retrieved=[asset_id])
             for i in range(3)]
    trial += [_row(f"T-2026-08{i:04d}", resolved=(i < 2), usage="Token_Signing",
                   retrieved=[asset_id]) for i in range(3)]
    result = evaluate_trial(
        baseline, trial, tickets, labels, manifest, through_batch="batch1",
        asset_ids=[asset_id], min_triggered=2, trial_id="repo_regression",
    )
    assert result["trial_metrics"]["balanced_sufficiency"] > result["base_metrics"]["balanced_sufficiency"]
    assert result["repos"]["seed_beta"]["material_regression"] is True
    assert result["gates"]["no_repo_material_regression"] is False
    assert result["passed"] is False


def test_compile_requires_every_fixed_seed_repeat_to_pass(tmp_path):
    tickets = [
        _ticket("T-2026-090001", "seed_alpha"),
        _ticket("T-2026-090002", "seed_alpha"),
    ]
    labels = [_label("T-2026-090001"), _label("T-2026-090002")]
    baseline = [
        _row("T-2026-090001", resolved=False, usage="Unknown"),
        _row("T-2026-090002", resolved=False, usage="Unknown"),
    ]
    asset = _trial_asset("Passes one seed only")
    asset_id = asset["asset_id"]
    pass_rows = [
        _row("T-2026-090001", resolved=True, retrieved=[asset_id]),
        _row("T-2026-090002", resolved=True, retrieved=[asset_id]),
    ]
    fail_rows = [
        _row("T-2026-090001", resolved=False, usage="Unknown", retrieved=[asset_id]),
        _row("T-2026-090002", resolved=False, usage="Unknown", retrieved=[asset_id]),
    ]
    pass_path = tmp_path / "seed11.jsonl"
    fail_path = tmp_path / "seed22.jsonl"
    write_jsonl(pass_path, pass_rows)
    write_jsonl(fail_path, fail_rows)
    compiled = compile_trials(
        [asset], [{"trial_id": "two_seeds", "mode": "single",
                   "asset_ids": [asset_id],
                   "results": [str(pass_path), str(fail_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
    )
    assert compiled["trials"][0]["repeats"] == 2
    assert compiled["trials"][0]["passed"] is False
    assert compiled["assets"][0]["status"] == "rejected"


def test_compile_pairs_each_seed_with_its_own_baseline(tmp_path):
    tickets = [
        _ticket("T-2026-100001", "seed_alpha"),
        _ticket("T-2026-100002", "seed_alpha"),
    ]
    labels = [_label("T-2026-100001", key_size=40),
              _label("T-2026-100002", key_size=48)]
    baseline_poor = [
        _row("T-2026-100001", resolved=False, usage="Unknown"),
        _row("T-2026-100002", resolved=False, usage="Unknown"),
    ]
    baseline_good = [
        _row("T-2026-100001", resolved=True, key_size=40),
        _row("T-2026-100002", resolved=True, key_size=48),
    ]
    asset = _trial_asset("Paired-baseline asset")
    asset_id = asset["asset_id"]
    trial_rows = [
        _row("T-2026-100001", resolved=True, key_size=40, retrieved=[asset_id]),
        _row("T-2026-100002", resolved=True, key_size=48, retrieved=[asset_id]),
    ]
    trial_path = tmp_path / "trial.jsonl"
    write_jsonl(trial_path, trial_rows)
    compiled = compile_trials(
        [asset], [{"trial_id": "paired", "mode": "single",
                   "asset_ids": [asset_id],
                   "results": [str(trial_path), str(trial_path)]}],
        baseline_rows=baseline_poor,
        baseline_repeats=[baseline_poor, baseline_good],
        tickets=tickets, labels=labels, manifest=_manifest(),
        through_batch="batch1", min_triggered=2,
    )
    trial = compiled["trials"][0]
    assert trial["repeat_results"][0]["passed"] is True
    assert trial["repeat_results"][1]["passed"] is False
    assert trial["passed"] is False


def test_compile_rejects_policy_violating_asset_even_when_numeric_gates_pass(tmp_path):
    tickets = [
        _ticket("T-2026-110001", "seed_alpha"),
        _ticket("T-2026-110002", "seed_alpha"),
    ]
    labels = [_label("T-2026-110001"), _label("T-2026-110002")]
    baseline = [
        _row("T-2026-110001", resolved=False, usage="Unknown"),
        _row("T-2026-110002", resolved=False, usage="Unknown"),
    ]
    unsafe = make_asset(
        asset_type="evidence_hint",
        title="Unsafe default inference",
        when={"language": "python", "call_family": "jwt.encode"},
        action={"guidance": "If missing, assume the library default HS256."},
        tags=["jwt"],
        rationale="Unsafe proposal for regression testing.",
    )
    trial_rows = [
        _row("T-2026-110001", resolved=True, retrieved=[unsafe["asset_id"]]),
        _row("T-2026-110002", resolved=True, retrieved=[unsafe["asset_id"]]),
    ]
    trial_path = tmp_path / "unsafe_trial.jsonl"
    write_jsonl(trial_path, trial_rows)
    compiled = compile_trials(
        [unsafe], [{"trial_id": "unsafe", "mode": "single",
                    "asset_ids": [unsafe["asset_id"]],
                    "results": [str(trial_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
    )
    result = compiled["trials"][0]
    assert result["gates"]["bs_non_decrease"] is True
    assert result["gates"]["mechanism_improves"] is True
    assert result["gates"]["evidence_policy_clean"] is False
    assert "evidence_policy_clean" in result["failed_gates"]
    assert compiled["assets"][0]["status"] == "rejected"
    assert compiled["assets"][0]["validation"]["evidence_policy_clean"] is False


def test_compile_bundle_trial_promotes_candidate_pair_on_pass(tmp_path):
    tickets = [
        _ticket("T-2026-120001", "seed_alpha"),
        _ticket("T-2026-120002", "seed_alpha"),
    ]
    labels = [_label("T-2026-120001"), _label("T-2026-120002")]
    baseline = [
        _row("T-2026-120001", resolved=False, usage="Unknown"),
        _row("T-2026-120002", resolved=False, usage="Unknown"),
    ]
    hint = _trial_asset("Route-companion key-size hint")
    route = _trial_asset("Key-size tool route")
    asset_ids = [hint["asset_id"], route["asset_id"]]
    trial_rows = [
        _row("T-2026-120001", resolved=True, key_size=40, retrieved=asset_ids),
        _row("T-2026-120002", resolved=True, key_size=40, retrieved=asset_ids),
    ]
    trial_path = tmp_path / "bundle.jsonl"
    write_jsonl(trial_path, trial_rows)
    compiled = compile_trials(
        [hint, route],
        [{"trial_id": "bundle", "mode": "bundle", "asset_ids": asset_ids,
          "results": [str(trial_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
    )
    assert compiled["summary"]["bundle_trials"] == 1
    assert {asset["status"] for asset in compiled["assets"]} == {"kept"}
    assert all(asset["validation"]["bundle_trial_passed"] is True
               for asset in compiled["assets"])
    assert {entry["change"] for entry in compiled["memory_entries"]} == {
        "promote_bundle"}


def test_compile_bundle_trial_rejects_pair_when_crypto_accuracy_falls(tmp_path):
    tickets = [
        _ticket("T-2026-130001", "seed_alpha"),
        _ticket("T-2026-130002", "seed_alpha"),
        _ticket("T-2026-130003", "seed_alpha"),
    ]
    labels = [
        _label("T-2026-130001", key_size=48),
        _label("T-2026-130002", key_size=48),
        _label("T-2026-130003", key_size=48),
    ]
    baseline = [
        _row("T-2026-130001", resolved=True, key_size=48),
        _row("T-2026-130002", resolved=False, usage="Unknown"),
        _row("T-2026-130003", resolved=False, usage="Unknown"),
    ]
    hint = _trial_asset("Route-companion key-size hint")
    route = _trial_asset("Key-size tool route")
    asset_ids = [hint["asset_id"], route["asset_id"]]
    trial_rows = [
        _row("T-2026-130001", resolved=True, key_size=48, retrieved=asset_ids),
        _row("T-2026-130002", resolved=True, key_size=48, retrieved=asset_ids),
        _row("T-2026-130003", resolved=True, key_size=None, retrieved=asset_ids),
    ]
    trial_path = tmp_path / "bundle_regression.jsonl"
    write_jsonl(trial_path, trial_rows)
    manifest = _manifest()
    manifest["scan_batches"]["batch1"]["tickets"] = 3
    compiled = compile_trials(
        [hint, route],
        [{"trial_id": "bundle_regression", "mode": "bundle",
          "asset_ids": asset_ids, "results": [str(trial_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=manifest, through_batch="batch1", min_triggered=2,
    )
    result = compiled["trials"][0]
    assert result["passed"] is False
    assert result["failed_gates"] == ["crypto_non_decrease"]
    assert {asset["status"] for asset in compiled["assets"]} == {"rejected"}
    assert {entry["change"] for entry in compiled["memory_entries"]} == {
        "bundle_failed"}


def test_compile_incremental_trial_promotes_candidate_only(tmp_path):
    tickets = [
        _ticket("T-2026-140001", "seed_alpha"),
        _ticket("T-2026-140002", "seed_alpha"),
    ]
    labels = [
        _label("T-2026-140001", key_size=40),
        _label("T-2026-140002", key_size=40),
    ]
    base = _trial_asset("Existing kept route", status="kept")
    candidate = _trial_asset("Incremental candidate hint", status="candidate")
    baseline = [
        _row("T-2026-140001", resolved=True, key_size=None,
             retrieved=[base["asset_id"]]),
        _row("T-2026-140002", resolved=True, key_size=None,
             retrieved=[base["asset_id"]]),
    ]
    trial_rows = [
        _row("T-2026-140001", resolved=True, key_size=40,
             retrieved=[base["asset_id"], candidate["asset_id"]]),
        _row("T-2026-140002", resolved=True, key_size=40,
             retrieved=[base["asset_id"], candidate["asset_id"]]),
    ]
    trial_path = tmp_path / "incremental_pass.jsonl"
    write_jsonl(trial_path, trial_rows)
    compiled = compile_trials(
        [base, candidate],
        [{"trial_id": "incremental_pass", "mode": "incremental",
          "asset_ids": [base["asset_id"], candidate["asset_id"]],
          "results": [str(trial_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
    )
    result = compiled["trials"][0]
    assert result["passed"] is True
    assert result["focus_asset_ids"] == [candidate["asset_id"]]
    assert result["triggered_tickets"] == 2
    assets = {asset["asset_id"]: asset for asset in compiled["assets"]}
    assert assets[base["asset_id"]]["status"] == "kept"
    assert assets[base["asset_id"]]["validation"] == {}
    assert assets[candidate["asset_id"]]["status"] == "kept"
    assert assets[candidate["asset_id"]]["validation"]["incremental_trial_passed"] is True
    assert compiled["summary"]["incremental_trials"] == 1
    assert {entry["asset_id"] for entry in compiled["memory_entries"]} == {
        candidate["asset_id"]}
    assert {entry["change"] for entry in compiled["memory_entries"]} == {
        "promote_incremental"}


def test_compile_incremental_trial_rejects_candidate_and_keeps_base(tmp_path):
    tickets = [
        _ticket("T-2026-150001", "seed_alpha"),
        _ticket("T-2026-150002", "seed_alpha"),
    ]
    labels = [
        _label("T-2026-150001", key_size=40),
        _label("T-2026-150002", key_size=40),
    ]
    base = _trial_asset("Existing kept route", status="kept")
    candidate = _trial_asset("Incremental regressing candidate", status="candidate")
    baseline = [
        _row("T-2026-150001", resolved=True, key_size=40,
             retrieved=[base["asset_id"]]),
        _row("T-2026-150002", resolved=True, key_size=40,
             retrieved=[base["asset_id"]]),
    ]
    trial_rows = [
        _row("T-2026-150001", resolved=True, key_size=None,
             retrieved=[base["asset_id"], candidate["asset_id"]]),
        _row("T-2026-150002", resolved=True, key_size=None,
             retrieved=[base["asset_id"], candidate["asset_id"]]),
    ]
    trial_path = tmp_path / "incremental_fail.jsonl"
    write_jsonl(trial_path, trial_rows)
    compiled = compile_trials(
        [base, candidate],
        [{"trial_id": "incremental_fail", "mode": "incremental",
          "asset_ids": [base["asset_id"], candidate["asset_id"]],
          "results": [str(trial_path)]}],
        baseline_rows=baseline, tickets=tickets, labels=labels,
        manifest=_manifest(), through_batch="batch1", min_triggered=2,
    )
    result = compiled["trials"][0]
    assert result["passed"] is False
    assets = {asset["asset_id"]: asset for asset in compiled["assets"]}
    assert assets[base["asset_id"]]["status"] == "kept"
    assert assets[candidate["asset_id"]]["status"] == "rejected"
    assert {entry["asset_id"] for entry in compiled["memory_entries"]} == {
        candidate["asset_id"]}
    assert {entry["change"] for entry in compiled["memory_entries"]} == {
        "reject_incremental"}
