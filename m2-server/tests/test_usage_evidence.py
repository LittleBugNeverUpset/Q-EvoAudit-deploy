from m2agent.usage_evidence import (
    build_usage_followups,
    resolve_usage_evidence,
)
from m2agent.usage_policy import UsageCandidate


def _ticket(file="src/A.java", call="Signature.getInstance"):
    return {
        "ticket_id": "T-2026-999998",
        "repo_id": "demo",
        "file": file,
        "line": 10,
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "ECDSA",
            "call": call,
            "unresolved_slots": [],
            "literal_params": {},
        },
    }


def _unit(eid, raw, *, tool="preview", kind="local", summary="", file="src/A.java",
          start=1, end=30):
    return {
        "evidence_id": eid,
        "kind": kind,
        "summary": summary,
        "file_path": file,
        "start_line": start,
        "end_line": end,
        "raw_code": raw,
        "source_tool": tool,
        "supports": [],
        "confidence": 0.8,
    }


def test_unique_direct_evidence_resolves_usage():
    evidence = [_unit(
        "ev_0",
        'Signature sig = Signature.getInstance("SHA256withECDSA");\n'
        'sig.initSign(privateKey);\n'
        'byte[] out = sig.sign();',
    )]
    decision = resolve_usage_evidence(
        _ticket(),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.4)],
        evidence,
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"
    assert decision.resolution.method == "evidence_v2_direct"
    assert decision.resolution.manual_review is False
    assert decision.resolution.evidence_ids == ["ev_0"]
    assert decision.direct_support == {"Authentication_Signature": ["ev_0"]}


def test_preview_direct_evidence_is_focused_near_ticket_line():
    evidence = [_unit(
        "ev_0",
        " 1 | class A {\n"
        " 2 |   void other() { SSLSocket socket = factory.createSocket(host, port); }\n"
        " 3 |   void target() throws Exception {\n"
        '10 |     Cipher.getInstance("AES/GCM/NoPadding");\n'
        "11 |   }\n"
        "12 | }",
        file="src/A.java",
        start=1,
        end=35,
    )]
    decision = resolve_usage_evidence(
        _ticket(file="src/A.java", call="Cipher.getInstance"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.9)],
        evidence,
    )
    assert decision.status == "insufficient"
    assert decision.direct_support == {}
    assert decision.value is None


def test_context_only_evidence_is_not_resolved():
    evidence = [_unit(
        "ev_0",
        'MessageDigest md = MessageDigest.getInstance("SHA-256");\n',
        summary="password utility",
    )]
    decision = resolve_usage_evidence(
        _ticket(call="MessageDigest.getInstance"),
        {"primitive": "SHA-256"},
        [UsageCandidate("Password_Hashing", ["ev_0"], 0.95)],
        evidence,
    )
    assert decision.status == "insufficient"
    assert decision.value is None
    assert decision.resolution.manual_review is True
    assert decision.resolution.rule == "context_only_no_direct"


def test_conflicting_direct_evidence_is_ambiguous():
    evidence = [
        _unit(
            "ev_0",
            'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");\n'
            'cipher.encrypt(data);\n'
            'FileOutputStream out = new FileOutputStream(path);',
        ),
        _unit(
            "ev_1",
            'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");\n'
            'cipher.encrypt(data);\n'
            'SSLSocket socket = factory.createSocket(host, port);\n'
            'socket.send(encrypted);',
        ),
    ]
    decision = resolve_usage_evidence(
        _ticket(call="helper"),
        {"primitive": "AES"},
        [
            UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.9),
            UsageCandidate("Data_In_Transit_Encryption", ["ev_1"], 0.9),
        ],
        evidence,
    )
    assert decision.status == "ambiguous"
    assert decision.value is None
    assert decision.resolution.manual_review is True
    assert decision.resolution.rule == "conflicting_direct_evidence"
    assert any(c["type"] == "equal_strength_direct" for c in decision.conflicts)


def test_explicit_jwt_api_resolves_token_signing_over_model_candidate():
    evidence = [_unit(
        "ev_0",
        'token = jwt.encode(payload, key, algorithm="HS256")',
        file="src/token.py",
    )]
    decision = resolve_usage_evidence(
        _ticket(file="src/token.py", call="jwt.encode"),
        {"primitive": "HMAC"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.7)],
        evidence,
    )
    assert decision.status == "resolved"
    assert decision.value == "Token_Signing"
    assert decision.direct_support == {"Token_Signing": ["ev_0"]}


def test_model_confidence_alone_never_resolves():
    decision = resolve_usage_evidence(
        _ticket(),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", [], 1.0)],
        [],
    )
    assert decision.status == "insufficient"
    assert decision.value is None
    assert decision.resolution.manual_review is True


def test_low_recall_gate_admits_candidate_without_affecting_decision():
    candidate = UsageCandidate("Data_At_Rest_Encryption", [], 0.9)
    low = resolve_usage_evidence(
        _ticket(), {"primitive": "AES"}, [candidate], [],
        recall_threshold=0.10,
    )
    assert low.candidates
    assert low.status == "insufficient"
    assert low.value is None

    high = resolve_usage_evidence(
        _ticket(), {"primitive": "AES"}, [candidate], [],
        recall_threshold=0.50,
    )
    assert high.candidates == []
    assert high.skipped_candidates
    assert high.status == "insufficient"
    assert high.value is None


def test_evidence_can_recall_candidate_without_model_proposal():
    evidence = [_unit(
        "ev_0",
        'Signature sig = Signature.getInstance("SHA256withECDSA");\n'
        'sig.initVerify(publicKey);\n'
        'boolean ok = sig.verify(signature);',
    )]
    decision = resolve_usage_evidence(
        _ticket(), {"primitive": "ECDSA"}, [], evidence,
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"
    assert decision.resolution.evidence_ids == ["ev_0"]


def test_knowledge_hint_cannot_supply_direct_evidence():
    knowledge = [{
        "evidence_id": "kb_1",
        "kb_id": "k1",
        "supports": ["usage"],
        "assertions": {"usage_candidates": ["Key_Exchange"]},
        "confidence": 0.99,
    }]
    decision = resolve_usage_evidence(
        _ticket(call="helper"),
        {"primitive": "ML-KEM"},
        [],
        [],
        knowledge_evidence=knowledge,
    )
    assert decision.status == "insufficient"
    assert decision.value is None
    assert decision.direct_support == {}
    assert decision.invalid_evidence_ids == []
    assert decision.candidates[0]["knowledge_ids"] == ["kb_1"]
    assert decision.candidates[0]["model_confidence"] is None


def test_password_import_alone_is_not_direct_evidence():
    evidence = [_unit(
        "ev_0",
        "import bcrypt\n",
        file="src/password.py",
    )]
    decision = resolve_usage_evidence(
        _ticket(file="src/password.py", call="hash_password"),
        {"primitive": "SHA-256"},
        [UsageCandidate("Password_Hashing", ["ev_0"], 0.9)],
        evidence,
    )
    assert decision.status == "insufficient"
    assert decision.direct_support == {}


def test_inspect_window_direct_evidence_uses_focus_line():
    evidence = [_unit(
        "ev_0",
        " 1 | class A {\n"
        " 2 |   void other() { SSLSocket socket = factory.createSocket(host, port); }\n"
        " 9 |   void target() throws Exception {\n"
        '10 |     Cipher.getInstance("AES/GCM/NoPadding");\n'
        "11 |   }\n",
        tool="inspect_code_window",
        file="src/A.java",
        start=1,
        end=20,
    )]
    evidence[0]["focus_line"] = 10
    decision = resolve_usage_evidence(
        _ticket(file="src/A.java", call="Cipher.getInstance"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.9)],
        evidence,
    )
    assert decision.status == "insufficient"
    assert decision.direct_support == {}


def test_config_lookup_is_contextual_not_direct_evidence():
    evidence = [_unit(
        "ev_0",
        "tls.enabled: true\n",
        tool="lookup_config",
        file="config/app.yaml",
        start=1,
        end=1,
    )]
    decision = resolve_usage_evidence(
        _ticket(file="config/app.yaml", call="Cipher.getInstance"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.9)],
        evidence,
    )
    assert decision.status == "insufficient"
    assert decision.direct_support == {}


def test_invalid_citation_is_recorded_but_cannot_resolve():
    decision = resolve_usage_evidence(
        _ticket(),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", ["ev_missing"], 0.9)],
        [],
    )
    assert decision.status == "insufficient"
    assert decision.invalid_evidence_ids == ["ev_missing"]
    assert decision.value is None


def test_build_usage_followups_prefers_callers_and_inspects_them():
    ticket = _ticket(file="src/A.java", call="helper")
    candidate = UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.5)
    preview = _unit("ev_0", 'Cipher.getInstance("AES/GCM/NoPadding");',
                    file="src/A.java", start=1, end=5)
    decision = resolve_usage_evidence(
        ticket, {"primitive": "AES"}, [candidate], [preview],
    )
    followups = build_usage_followups(
        ticket, [preview], decision,
        map_context={"enclosing_scope": "helper"}, max_gaps=2,
    )
    assert followups[0]["tool"] == "find_calls"
    assert followups[0]["args"]["symbol"] == "helper"

    caller = _unit(
        "ev_1",
        "src/B.java:12: helper();",
        tool="find_calls",
        kind="call",
        file="src/B.java",
        start=12,
        end=12,
    )
    followups = build_usage_followups(
        ticket, [preview, caller], decision,
        map_context={"enclosing_scope": "helper"}, max_gaps=2,
    )
    assert any(
        item["tool"] == "inspect_code_window"
        and item["args"]["file"] == "src/B.java"
        and item["args"]["line"] == 12
        for item in followups
    )


def test_followup_count_is_bounded():
    ticket = _ticket(file="src/A.java", call="helper")
    preview = _unit("ev_0", 'Cipher.getInstance("AES/GCM/NoPadding");',
                    file="src/A.java", start=1, end=5)
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "AES"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.5)],
        [preview],
    )
    followups = build_usage_followups(
        ticket, [preview], decision,
        map_context={"enclosing_scope": "helper"}, max_gaps=1,
    )
    assert len(followups) == 1


def test_followups_ignore_unrelated_find_calls_and_config_lookups():
    ticket = _ticket(file="src/A.java", call="helper")
    preview = _unit("ev_0", 'Cipher.getInstance("AES/GCM/NoPadding");',
                    file="src/A.java", start=1, end=5)
    unrelated_calls = _unit(
        "ev_1", "src/C.java:7: otherHelper();", tool="find_calls", kind="call",
        file="src/C.java", start=7, end=7,
    )
    unrelated_config = _unit(
        "ev_2", "key_size: 256", tool="lookup_config",
        summary="config key_size", file="config/app.yaml", start=1, end=1,
    )
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.8)],
        [preview, unrelated_calls, unrelated_config],
    )
    followups = build_usage_followups(
        ticket,
        [preview, unrelated_calls, unrelated_config],
        decision,
        map_context={"enclosing_scope": "helper"},
        max_gaps=3,
    )
    assert any(
        item["tool"] == "find_calls" and item["args"]["symbol"] == "helper"
        for item in followups
    )
    assert any(item["tool"] == "lookup_config" for item in followups)


def test_preview_does_not_cover_distant_caller_for_usage_followup():
    ticket = _ticket(file="src/A.java", call="helper")
    ticket["line"] = 2
    preview = _unit("ev_0", 'Cipher.getInstance("AES/GCM/NoPadding");',
                    file="src/A.java", start=1, end=27)
    caller = _unit(
        "ev_1", "src/A.java:20: helper();", tool="find_calls", kind="call",
        file="src/A.java", start=20, end=20,
    )
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "AES"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.8)],
        [preview, caller],
    )
    followups = build_usage_followups(
        ticket, [preview, caller], decision,
        map_context={"enclosing_scope": "helper"}, max_gaps=2,
    )
    assert any(
        item["tool"] == "inspect_code_window"
        and item["args"]["file"] == "src/A.java"
        and item["args"]["line"] == 20
        for item in followups
    )


def test_inspect_window_coverage_uses_focus_line():
    ticket = _ticket(file="src/A.java", call="helper")
    ticket["line"] = 2
    caller = _unit(
        "ev_1", "src/A.java:20: helper();", tool="find_calls", kind="call",
        file="src/A.java", start=20, end=20,
    )
    distant_inspect = _unit(
        "ev_2", " 30 | Cipher.getInstance(\"AES/GCM/NoPadding\");",
        tool="inspect_code_window", file="src/A.java", start=1, end=40,
    )
    distant_inspect["focus_line"] = 30
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "AES"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_2"], 0.8)],
        [caller, distant_inspect],
    )
    followups = build_usage_followups(
        ticket, [caller, distant_inspect], decision,
        map_context={"enclosing_scope": "helper"}, max_gaps=2,
    )
    assert any(
        item["tool"] == "inspect_code_window"
        and item["args"]["line"] == 20
        for item in followups
    )


def test_language_keywords_are_not_used_as_usage_helper_symbols():
    ticket = _ticket(file="src/A.java", call="return")
    preview = _unit("ev_0", 'Cipher.getInstance("AES/GCM/NoPadding");',
                    file="src/A.java", start=1, end=5)
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "AES"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.8)],
        [preview],
    )
    followups = build_usage_followups(
        ticket, [preview], decision,
        map_context={"enclosing_scope": "return"}, max_gaps=2,
    )
    assert all(
        not (item["tool"] == "find_calls" and item["args"].get("symbol") == "return")
        for item in followups
    )
