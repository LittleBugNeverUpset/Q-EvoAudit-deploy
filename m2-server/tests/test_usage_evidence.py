from m2agent.usage_evidence import (
    USAGE_EVIDENCE_RULES_VERSION,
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
          start=1, end=30, focus_line=None):
    unit = {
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
    if focus_line is not None:
        unit["focus_line"] = focus_line
    return unit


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
    assert decision.to_audit()["rules_version"] == USAGE_EVIDENCE_RULES_VERSION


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


def test_chained_mldsa_sign_and_verify_are_direct_signature_evidence():
    evidence = [_unit(
        "ev_0",
        "return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign(message)",
        file="src/pq.py",
    )]
    decision = resolve_usage_evidence(
        _ticket(file="src/pq.py", call="mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign"),
        {"primitive": "ML-DSA"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.8)],
        evidence,
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"
    assert decision.direct_support == {"Authentication_Signature": ["ev_0"]}


def test_x25519_chain_and_keygen_are_direct_key_exchange_evidence():
    for raw, call in (
        ("_x25519.X25519PrivateKey.from_private_bytes(sk).exchange(pk)",
         "_x25519.X25519PrivateKey.from_private_bytes(sk).exchange"),
        ("private_key = x25519.X25519PrivateKey.generate()",
         "x25519.X25519PrivateKey.generate"),
    ):
        decision = resolve_usage_evidence(
            _ticket(file="src/x.py", call=call),
            {"primitive": "X25519"},
            [UsageCandidate("Key_Exchange", ["ev_0"], 0.8)],
            [_unit("ev_0", raw, file="src/x.py")],
        )
        assert decision.status == "resolved"
        assert decision.value == "Key_Exchange"


def test_single_purpose_signature_algorithms_supply_direct_evidence():
    cases = (
        ("Ed25519", "ed25519.Ed25519PrivateKey.generate()"),
        ("DSA", 'KeyFactory.getInstance("DSA")'),
    )
    for primitive, raw in cases:
        decision = resolve_usage_evidence(
            _ticket(file="src/A.java", call="getInstance"),
            {"primitive": primitive},
            [UsageCandidate("Authentication_Signature", ["ev_0"], 0.6)],
            [_unit("ev_0", raw, file="src/A.java", tool="preview",
                   start=1, end=30)],
        )
        assert decision.status == "resolved"
        assert decision.value == "Authentication_Signature"


def test_ml_kem_function_name_is_direct_key_exchange_evidence():
    decision = resolve_usage_evidence(
        _ticket(file="src/backend.py", call="_BACKEND.ml_kem_encaps"),
        {"primitive": "ML-KEM"},
        [UsageCandidate("Key_Exchange", ["ev_0"], 0.8)],
        [_unit("ev_0", "return _BACKEND.ml_kem_encaps(pk)", file="src/backend.py")],
    )
    assert decision.status == "resolved"
    assert decision.value == "Key_Exchange"


def test_jwt_library_api_and_import_context_are_direct_token_evidence():
    ticket = _ticket(file="src/Keys.java", call="SecretKeySpec")
    evidence = [_unit(
        "ev_0",
        'return new SecretKeySpec(bytes, "HmacSHA256");',
        file="src/Keys.java",
    )]
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "HMAC"},
        [UsageCandidate("Token_Signing", ["ev_0"], 0.7)],
        evidence,
        map_context={
            "imports": ["import io.jsonwebtoken.Jwts;"],
            "classes": ["Keys"],
        },
    )
    assert decision.status == "resolved"
    assert decision.value == "Token_Signing"


def test_explicit_resolve_signing_key_is_direct_token_evidence():
    decision = resolve_usage_evidence(
        _ticket(file="src/SigningKeyResolverAdapter.java", call="SecretKeySpec"),
        {"primitive": "HMAC"},
        [UsageCandidate("Token_Signing", ["ev_0"], 0.7)],
        [_unit(
            "ev_0",
            "Key resolveSigningKey(JwsHeader header, Claims claims) {",
            file="src/SigningKeyResolverAdapter.java",
        )],
    )
    assert decision.status == "resolved"
    assert decision.value == "Token_Signing"


def test_rfc7518_hmac_sign_is_direct_token_evidence():
    decision = resolve_usage_evidence(
        _ticket(file="jwt/algorithms.py", call="hmac.new"),
        {"primitive": "HMAC"},
        [UsageCandidate("Token_Signing", ["ev_0"], 0.6)],
        [_unit(
            "ev_0",
            "See RFC 7518 Section 3.2.\n"
            "def sign(self, msg, key):\n"
            "    return hmac.new(key, msg, self.hash_alg).digest()",
            file="jwt/algorithms.py",
        )],
    )
    assert decision.status == "resolved"
    assert decision.value == "Token_Signing"


def test_python_jose_jwk_hmac_is_direct_token_evidence():
    ticket = _ticket(file="jose/backends/native.py", call="hmac.new")
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "HMAC"},
        [UsageCandidate("Token_Signing", ["ev_0"], 0.7)],
        [_unit(
            "ev_0",
            "def sign(self, msg):\n"
            "    return hmac.new(self.prepared_key, msg, self._hash_alg).digest()",
            file="jose/backends/native.py",
        )],
        map_context={
            "imports": ["from jose.exceptions import JWKError"],
            "classes": ["HMACKey"],
        },
    )
    assert decision.status == "resolved"
    assert decision.value == "Token_Signing"


def test_rfc6979_hmac_is_direct_authentication_evidence():
    decision = resolve_usage_evidence(
        _ticket(file="src/ecdsa/rfc6979.py", call="hmac.new"),
        {"primitive": "HMAC"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.6)],
        [_unit(
            "ev_0",
            "v = hmac.new(k, v, hash_func).digest()",
            file="src/ecdsa/rfc6979.py",
        )],
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"


def test_generic_secret_key_builder_does_not_use_unrelated_jwt_caller():
    ticket = _ticket(file="src/RandomSecretKeyBuilder.java", call="SecretKeySpec")
    preview = _unit(
        "ev_0",
        'return new SecretKeySpec(bytes, this.JCA_NAME);',
        file="src/RandomSecretKeyBuilder.java",
    )
    foreign_inspect = _unit(
        "ev_1",
        "Key resolveSigningKey(JwsHeader header, Claims claims) {",
        tool="inspect_code_window",
        file="src/SigningKeyResolverAdapter.java",
    )
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "HMAC"},
        [UsageCandidate("Token_Signing", ["ev_0"], 0.9)],
        [preview, foreign_inspect],
        map_context={"enclosing_scope": "build", "imports": [], "classes": []},
    )
    assert decision.status != "resolved"
    assert decision.value is None


def test_multipurpose_ecdsa_keygen_is_not_direct_signature_evidence():
    decision = resolve_usage_evidence(
        _ticket(file="src/ecdsa.py", call="ec.generate_private_key"),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.9)],
        [_unit("ev_0", "return ec.generate_private_key(ec.SECP256R1())",
               file="src/ecdsa.py")],
    )
    assert decision.status != "resolved"
    assert decision.value is None


def test_applet_hash_with_sign_method_context_is_direct_authentication():
    ticket = _ticket(file="src/Applet.java", call="MessageDigest.getInstance")
    preview = _unit(
        "ev_0",
        'md = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);',
        file="src/Applet.java",
    )
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "SHA-256"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.8)],
        [preview],
        map_context={
            "protocol_usage": {
                "hash_auth_methods": ["Sign"],
                "protocols": ["javacard"],
                "crypto_context": True,
            },
        },
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"


def test_generic_hash_helper_without_auth_method_stays_unresolved():
    ticket = _ticket(file="src/Helper.java", call="MessageDigest.getInstance")
    preview = _unit(
        "ev_0",
        'hashEngine = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);',
        file="src/Helper.java",
    )
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "SHA-256"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.9)],
        [preview],
        map_context={
            "protocol_usage": {
                "hash_auth_methods": [],
                "protocols": ["javacard"],
                "crypto_context": True,
            },
        },
    )
    assert decision.status != "resolved"
    assert decision.value is None


def test_explicit_dh_algorithm_api_is_key_exchange_but_generic_factory_is_not():
    explicit = resolve_usage_evidence(
        _ticket(file="src/Otr.java", call="KeyFactory.getInstance"),
        {"primitive": "DH"},
        [UsageCandidate("Key_Exchange", ["ev_0"], 0.8)],
        [_unit("ev_0", 'KeyFactory.getInstance("DH")', file="src/Otr.java")],
    )
    assert explicit.status == "resolved"
    assert explicit.value == "Key_Exchange"

    generic = resolve_usage_evidence(
        _ticket(file="src/Otr.java", call="KeyFactory.getInstance"),
        {"primitive": "DH"},
        [UsageCandidate("Key_Exchange", ["ev_0"], 0.8)],
        [_unit("ev_0", "KeyFactory.getInstance(jcaName)", file="src/Otr.java")],
    )
    assert generic.status != "resolved"


def test_fido2_credential_keypair_context_is_authentication_but_agreement_keypair_is_not():
    credential = resolve_usage_evidence(
        _ticket(file="src/Applet.java", call="KeyPair"),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.8)],
        [_unit("ev_0", "ecKeyPair = new KeyPair(publicKey, privateKey);",
               file="src/Applet.java")],
        map_context={
            "protocol_usage": {
                "protocols": ["fido2", "javacard"],
                "signature_api": True,
                "credential_context": True,
                "target_line": "eckeypair = new keypair(publickey, privatekey)",
                "target_method": "initcredkey",
            },
        },
    )
    assert credential.status == "resolved"
    assert credential.value == "Authentication_Signature"

    agreement = resolve_usage_evidence(
        _ticket(file="src/Applet.java", call="KeyPair"),
        {"primitive": "ECDSA"},
        [UsageCandidate("Authentication_Signature", ["ev_0"], 0.8)],
        [_unit("ev_0", "authenticatorKeyAgreementKey = new KeyPair(pub, priv);",
               file="src/Applet.java")],
        map_context={
            "protocol_usage": {
                "protocols": ["fido2", "javacard"],
                "signature_api": True,
                "credential_context": True,
                "key_agreement_api": True,
                "target_line": "authenticatorkeyagreementkey = new keypair(pub, priv)",
                "target_method": "initauthenticatorkey",
            },
        },
    )
    assert agreement.status != "resolved"
    assert agreement.value is None


def test_otr_and_jwe_aes_have_direct_transit_evidence():
    otr = resolve_usage_evidence(
        _ticket(file="src/OtrCryptoEngineImpl.java", call="Cipher.getInstance"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.8)],
        [_unit("ev_0", 'Cipher.getInstance("AES/CTR/NoPadding")',
               file="src/OtrCryptoEngineImpl.java")],
        map_context={"protocol_usage": {"protocols": ["otr"]}},
    )
    assert otr.status == "resolved"
    assert otr.value == "Data_In_Transit_Encryption"

    jwe = resolve_usage_evidence(
        _ticket(file="src/jwe.py", call="aesgcm.encrypt"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.8)],
        [_unit("ev_0", "ciphertext_tag = aesgcm.encrypt(nonce, plaintext, aad)",
               file="src/jwe.py")],
        map_context={"protocol_usage": {"protocols": ["jwe"]}},
    )
    assert jwe.status == "resolved"
    assert jwe.value == "Data_In_Transit_Encryption"

    generic = resolve_usage_evidence(
        _ticket(file="src/crypto.py", call="Cipher.getInstance"),
        {"primitive": "AES"},
        [UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.9)],
        [_unit("ev_0", 'Cipher.getInstance("AES/CTR/NoPadding")',
               file="src/crypto.py")],
    )
    assert generic.status != "resolved"


def test_same_file_signature_class_evidence_is_direct_for_rsa_keygen():
    raw = """
class BaseRSASigAlg(BaseSignatureAlg):
    \"\"\"Base class for RSA based signature algorithms.\"\"\"
    min_key_size: int = 2048

    @classmethod
    def with_random_key(cls):
        return cls(rsa.generate_private_key(65537, key_size=cls.min_key_size))

    def sign(self, data: bytes) -> bytes:
        return b""
"""
    ticket = _ticket(file="src/rsa.py", call="rsa.generate_private_key")
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "RSA"},
        [
            UsageCandidate("Token_Signing", ["ev_0"], 0.95),
            UsageCandidate("Authentication_Signature", ["ev_0"], 0.6),
        ],
        [_unit("ev_0", raw, tool="inspect_code_window", file="src/rsa.py",
               start=1, end=20, focus_line=7)],
    )
    assert decision.status == "resolved"
    assert decision.value == "Authentication_Signature"
    assert decision.direct_support == {"Authentication_Signature": ["ev_0"]}


def test_same_file_rsa_key_wrapping_class_is_direct_key_exchange():
    raw = """
class BaseRsaKeyWrap(BaseKeyManagementAlg):
    \"\"\"Base class for RSA Key Wrapping algorithms.\"\"\"
    def wrap_key(self, plainkey: bytes) -> bytes:
        return plainkey
"""
    ticket = _ticket(file="src/rsa_keymgmt.py", call="rsa.generate_private_key")
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "RSA"},
        [
            UsageCandidate("Data_In_Transit_Encryption", ["ev_0"], 0.85),
            UsageCandidate("Key_Exchange", ["ev_0"], 0.6),
        ],
        [_unit("ev_0", raw, tool="inspect_code_window",
               file="src/rsa_keymgmt.py", start=1, end=20, focus_line=4)],
    )
    assert decision.status == "resolved"
    assert decision.value == "Key_Exchange"
    assert decision.direct_support == {"Key_Exchange": ["ev_0"]}


def test_generic_rsa_jwk_generation_stays_unresolved():
    raw = """
class RSAJwk:
    @classmethod
    def generate(cls, key_size: int = 4096):
        private_key = rsa.generate_private_key(65537, key_size=key_size)
        return cls.private(n=private_key)
"""
    ticket = _ticket(file="src/jwk_rsa.py", call="rsa.generate_private_key")
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "RSA"},
        [UsageCandidate("Key_Exchange", ["ev_0"], 0.8)],
        [_unit("ev_0", raw, tool="inspect_code_window", file="src/jwk_rsa.py",
               start=1, end=20, focus_line=4)],
    )
    assert decision.status != "resolved"
    assert decision.value is None
