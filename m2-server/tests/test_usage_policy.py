import json

from m2agent.usage_policy import (
    UsageCandidate,
    normalize_usage,
    resolve_usage,
)


def _ticket(file="src/crypto.py", call="Cipher.getInstance", difficulty="L1_Direct",
            subtype=None):
    return {
        "ticket_id": "T-2026-999999",
        "repo_id": "demo",
        "file": file,
        "line": 10,
        "difficulty": difficulty,
        "l4_subtype": subtype,
        "candidate": {"primitive": "UNKNOWN", "call": call,
                      "unresolved_slots": [], "literal_params": {}},
    }


def _ev(eid="ev_2", tool="find_calls", summary="caller", file="src/crypto.py", raw=""):
    return {"evidence_id": eid, "source_tool": tool, "summary": summary,
            "file_path": file, "raw_code": raw}


def test_normalize_usage():
    assert normalize_usage("token_signing") == "Token_Signing"
    assert normalize_usage("not_a_usage") is None
    assert normalize_usage(None) is None


def test_jwt_beats_signature_candidate():
    ticket = _ticket(file="jwt/algorithms.py", call="jwt.encode")
    out = resolve_usage(ticket, {"primitive": "HMAC"}, [
        UsageCandidate("Authentication_Signature", ["ev_2"]),
    ], [_ev(raw="def encode(self, payload):")])
    assert out.value == "Token_Signing"
    assert out.method == "policy"
    assert out.rule == "jwt_token_signing"


def test_kem_is_key_exchange():
    ticket = _ticket(file="src/kem.py", call="ml_kem_encaps")
    out = resolve_usage(ticket, {"primitive": "ML-KEM"}, [], [])
    assert out.value == "Key_Exchange"
    assert out.rule == "kem_or_dh"


def test_tls_ssh_transport():
    ticket = _ticket(file="paramiko/transport.py", call="ssh_transport")
    out = resolve_usage(ticket, {"primitive": "AES"}, [], [])
    assert out.value == "Data_In_Transit_Encryption"
    assert out.rule == "tls_ssh_transport"


def test_signature_auth_context():
    ticket = _ticket(file="fido2/ctap.py", call="sign")
    out = resolve_usage(ticket, {"primitive": "ECDSA"}, [], [])
    assert out.value == "Authentication_Signature"
    assert out.rule == "signature_auth"


def test_tls_cue_does_not_override_signature():
    ticket = _ticket(file="tls/handshake.py", call="verify_signature")
    out = resolve_usage(ticket, {"primitive": "ECDSA"}, [], [])
    assert out.value == "Authentication_Signature"


def test_test_rule_beats_all():
    ticket = _ticket(file="tests/test_jwt.py", call="jwt.encode",
                     difficulty="L4_Hard_Negative", subtype="TEST_CODE")
    out = resolve_usage(ticket, {"primitive": "HMAC"}, [], [])
    assert out.value == "Test_Vector"
    assert out.method == "test_rule"


def test_test_path_without_l4():
    ticket = _ticket(file="src/test_algorithms.py", call="jwt.encode")
    out = resolve_usage(ticket, {"primitive": "HMAC"}, [], [])
    assert out.value == "Test_Vector"


def test_at_rest_and_checksum_and_password():
    rest = resolve_usage(_ticket(file="src/keystore.py", call="encrypt"),
                         {"primitive": "AES"}, [], [])
    assert rest.value == "Data_At_Rest_Encryption"

    checksum = resolve_usage(_ticket(file="src/integrity.py", call="sha256"),
                             {"primitive": "SHA-256"}, [], [])
    assert checksum.value == "Non_Security_Checksum"

    password = resolve_usage(_ticket(file="src/password.py", call="pbkdf2"),
                             {"primitive": "SHA-256"}, [], [])
    assert password.value == "Password_Hashing"


def test_unknown_without_cue():
    out = resolve_usage(_ticket(file="src/foo.py", call="do_it"),
                        {"primitive": "AES"}, [], [])
    assert out.value is None
    assert out.method == "unknown"


def test_candidate_vote_requires_cue_or_margin():
    ticket = _ticket(file="src/foo.py", call="encrypt_blob")
    cand = UsageCandidate("Data_At_Rest_Encryption", ["ev_2"], 0.9, "encrypt")
    out = resolve_usage(ticket, {"primitive": "AES"}, [cand], [_ev()])
    assert out.value == "Data_At_Rest_Encryption"
    assert out.method == "candidate_vote"

    tie = [
        UsageCandidate("Data_At_Rest_Encryption", ["ev_2"], 0.9, "encrypt"),
        UsageCandidate("Data_In_Transit_Encryption", ["ev_2"], 0.9, "encrypt"),
    ]
    out = resolve_usage(ticket, {"primitive": "AES"}, tie, [_ev()])
    assert out.value is None
    assert out.method == "unknown"


def test_legacy_usage_without_tool_evidence_is_unknown():
    ticket = _ticket(file="src/foo.py", call="do_it")
    legacy = UsageCandidate("Authentication_Signature", ["ev_0"], 0.3,
                            "legacy_fact_usage", legacy=True)
    out = resolve_usage(ticket, {"primitive": "HMAC"}, [legacy],
                        [_ev("ev_0", "preview")])
    assert out.value is None
    assert out.method == "unknown"


def test_protocol_specific_cues():
    fido = resolve_usage(_ticket(file="src/fido2/ctap.py", call="buildKey"),
                         {"primitive": "ECDSA"}, [], [])
    assert fido.value == "Authentication_Signature"

    jose = resolve_usage(_ticket(file="jose/backends/native.py", call="hmac.new"),
                         {"primitive": "HMAC"}, [], [])
    assert jose.value == "Token_Signing"

    jwe = resolve_usage(_ticket(file="src/pqblocks_jose/reference/jwe.py", call="aesgcm.decrypt"),
                        {"primitive": "AES"}, [], [])
    assert jwe.value == "Data_In_Transit_Encryption"

    rfc = resolve_usage(_ticket(file="src/ecdsa/rfc6979.py", call="hmac.new"),
                        {"primitive": "HMAC"}, [], [])
    assert rfc.value == "Authentication_Signature"

    otr = resolve_usage(_ticket(file="src/main/java/net/java/otr4j/crypto/OtrCryptoEngineImpl.java",
                                call="getInstance"),
                        {"primitive": "AES"}, [], [])
    assert otr.value == "Data_In_Transit_Encryption"

    rest = resolve_usage(_ticket(file="AesGcmCryptoService.java", call="SecretKeySpec"),
                         {"primitive": "AES"}, [], [])
    assert rest.value == "Data_At_Rest_Encryption"


def test_jose_path_does_not_override_pq_signature():
    out = resolve_usage(
        _ticket(file="src/pqblocks_jose/pq.py",
                call="mldsa.MLDSA65PrivateKey.from_seed_bytes"),
        {"primitive": "ML-DSA"}, [], [])
    assert out.value != "Token_Signing"


def test_pq_signature_and_otr_applet_hash():
    kem = resolve_usage(
        _ticket(file="src/pqblocks_jose/optimized/liboqs_backend.py",
                call="_mlkem.MLKEM768PublicKey.from_public_bytes(pk).encapsulate"),
        {"primitive": "ML-KEM"}, [], [])
    assert kem.value == "Key_Exchange"

    md = resolve_usage(
        _ticket(file="src/pqblocks_jose/pq.py",
                call="mldsa.MLDSA65PrivateKey.from_seed_bytes"),
        {"primitive": "ML-DSA"}, [], [])
    assert md.value == "Authentication_Signature"

    otr = resolve_usage(
        _ticket(file="src/main/java/net/java/otr4j/session/OtrSm.java",
                call="getInstance"),
        {"primitive": "SHA-256"}, [], [])
    assert otr.value == "Authentication_Signature"

    applet = resolve_usage(
        _ticket(file="MPCApplet/src/mpc/MPCCryptoOps.java", call="getInstance"),
        {"primitive": "SHA-256"}, [], [])
    assert applet.value == "Authentication_Signature"
