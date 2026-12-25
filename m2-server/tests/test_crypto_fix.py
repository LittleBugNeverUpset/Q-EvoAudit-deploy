import json
from pathlib import Path

from m2agent.crypto_fix import (
    apply_crypto_fix,
    finalize_result_with_crypto_fix,
)
from m2agent.usage_evidence import resolve_usage_evidence


def _preview(file_rel, raw, start=1, end=500):
    return {
        "evidence_id": "ev_0",
        "kind": "local",
        "summary": "initial candidate window",
        "file_path": file_rel,
        "start_line": start,
        "end_line": end,
        "raw_code": raw,
        "source_tool": "preview",
        "supports": ["primitive", "mode", "curve", "key_size"],
        "confidence": 0.4,
    }


def _ticket(file_rel, line, primitive, call, *, difficulty="L1_Direct", l4_subtype=None):
    return {
        "ticket_id": "T-test",
        "repo_id": "demo",
        "file": file_rel,
        "line": line,
        "language": "java" if file_rel.endswith(".java") else "python",
        "difficulty": difficulty,
        "l4_subtype": l4_subtype,
        "candidate": {
            "primitive": primitive,
            "call": call,
            "unresolved_slots": [],
            "literal_params": {},
        },
    }


def _row(file_rel, fact, *, raw="", field_evidence=None, usage_candidates=None,
         status="accepted", resolution_status="resolved", usage_resolution=None):
    if field_evidence is None:
        field_evidence = {
            field: ["ev_0"] for field, value in fact.items()
            if field in {"primitive", "mode", "curve", "key_size"} and value is not None
        }
    return {
        "ticket_id": "T-test",
        "repo_id": "demo",
        "status": status,
        "resolution_status": resolution_status,
        "fact": dict(fact),
        "crypto_fact": {
            field: fact.get(field) for field in ("primitive", "mode", "curve", "key_size")
        },
        "field_evidence": field_evidence,
        "evidence": [_preview(file_rel, raw)],
        "usage_candidates": list(usage_candidates or []),
        "usage_resolution": usage_resolution,
        "usage_audit": {},
    }


def _write(repo, rel, text):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_placeholder_rejected_required_curve_downgrades_resolution(tmp_path):
    _write(tmp_path, "src/a.py", "def f(curve):\n    return SigningKey.generate(curve=curve)\n")
    ticket = _ticket("src/a.py", 2, "ECDSA", "SigningKey.generate")
    row = _row(
        "src/a.py",
        {"primitive": "ECDSA", "mode": None, "curve": "curve", "key_size": None},
        raw="sk = SigningKey.generate(curve=curve)",
        usage_candidates=[{"usage": "Test_Vector", "evidence_ids": ["ev_0"]}],
        usage_resolution={
            "value": "Test_Vector", "method": "test_rule", "rule": "test",
            "manual_review": False,
        },
    )
    out = finalize_result_with_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["curve"] is None
    assert out["resolution_status"] == "abstain"
    assert out["crypto_fix_audit"]["corrections"][0]["rule"] == "placeholder_rejected"


def test_pqc_mode_from_ticket_local_evidence_but_not_external_evidence(tmp_path):
    _write(tmp_path, "src/a.py", "def encaps(pk):\n    return MLKEM768PublicKey.from_public_bytes(pk).encapsulate()\n")
    ticket = _ticket("src/a.py", 2, "ML-KEM", "encapsulate")
    row = _row(
        "src/a.py",
        {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
        raw="ss, ct = MLKEM768PublicKey.from_public_bytes(pk).encapsulate()",
        usage_candidates=[{"usage": "Key_Exchange", "evidence_ids": ["ev_0"]}],
        status="abstain", resolution_status="abstain",
    )
    row["gaps"] = [{"field": "mode", "gap_type": "missing_value", "why": "missing"}]
    out = finalize_result_with_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["mode"] == "ML-KEM-768"
    assert out["resolution_status"] == "resolved"
    assert out["gaps"] == []

    external = _row(
        "src/a.py",
        {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
        raw="ss, ct = encaps(pk)",
        usage_candidates=[{"usage": "Key_Exchange", "evidence_ids": ["ev_0"]}],
        status="abstain", resolution_status="abstain",
    )
    external["evidence"].append({
        "evidence_id": "ev_x",
        "kind": "local",
        "summary": "other file",
        "file_path": "src/other.py",
        "start_line": 1,
        "end_line": 2,
        "raw_code": "ML-KEM-768",
        "source_tool": "inspect_code_window",
        "supports": ["mode"],
        "confidence": 0.8,
    })
    untouched = apply_crypto_fix(external, ticket, tmp_path)
    assert untouched["fact"]["mode"] is None
    assert not untouched["crypto_fix_audit"]["corrections"]


def test_ambiguous_pqc_modes_are_left_untouched(tmp_path):
    _write(tmp_path, "src/a.py", "def f():\n    pass\n")
    ticket = _ticket("src/a.py", 2, "ML-KEM", "f")
    row = _row(
        "src/a.py",
        {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
        raw="if mode == 'ML-KEM-512': ... elif mode == 'ML-KEM-768': ...",
    )
    out = apply_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["mode"] is None
    assert not out["crypto_fix_audit"]["corrections"]


def test_aes_keybuilder_constant_recovers_missing_key_size(tmp_path):
    source = (
        "class Applet {\n"
        "  Cipher getAES() {\n"
        "    return Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);\n"
        "  }\n"
        "  AESKey getKey() {\n"
        "    return (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);\n"
        "  }\n"
        "}\n"
    )
    _write(tmp_path, "src/Applet.java", source)
    ticket = _ticket("src/Applet.java", 3, "AES", "Cipher.getInstance")
    row = _row(
        "src/Applet.java",
        {"primitive": "AES", "mode": "CBC", "curve": None, "key_size": None},
        raw=source,
    )
    out = apply_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["key_size"] == 256
    correction = out["crypto_fix_audit"]["corrections"][0]
    assert correction["rule"] == "aes_explicit_key_size"
    eid = correction["evidence_ids"][0]
    unit = next(u for u in out["evidence"] if u["evidence_id"] == eid)
    assert unit["file_path"] == "src/Applet.java"
    assert "LENGTH_AES_256" in unit["raw_code"]


def test_aes_interface_byte_length_repairs_contradictory_model_value(tmp_path):
    _write(
        tmp_path,
        "src/Engine.java",
        "public interface Engine {\n    int AES_KEY_BYTE_LENGTH = 16;\n}\n",
    )
    impl = (
        "public class EngineImpl implements Engine {\n"
        "    Cipher init(byte[] key) {\n"
        "        return Cipher.getInstance(\"AES/CTR/NoPadding\");\n"
        "    }\n"
        "    void use(byte[] key) {\n"
        "        new SecretKeySpec(key, \"AES\");\n"
        "    }\n"
        "}\n"
    )
    _write(tmp_path, "src/EngineImpl.java", impl)
    ticket = _ticket("src/EngineImpl.java", 6, "AES", "SecretKeySpec")
    row = _row(
        "src/EngineImpl.java",
        {"primitive": "AES", "mode": "CTR", "curve": None, "key_size": 256},
        raw=impl,
    )
    out = apply_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["key_size"] == 128
    correction = out["crypto_fix_audit"]["corrections"][0]
    assert correction["old"] == 256 and correction["new"] == 128
    unit = next(u for u in out["evidence"]
                if u["evidence_id"] == correction["evidence_ids"][0])
    assert unit["file_path"] == "src/Engine.java"


def test_aes_conflicting_constants_do_not_guess(tmp_path):
    source = (
        "class A {\n"
        "  void f(byte[] key) {\n"
        "    new SecretKeySpec(key, \"AES\");\n"
        "  }\n"
        "  int A = KeyBuilder.LENGTH_AES_128;\n"
        "  int B = KeyBuilder.LENGTH_AES_256;\n"
        "}\n"
    )
    _write(tmp_path, "src/A.java", source)
    ticket = _ticket("src/A.java", 3, "AES", "SecretKeySpec")
    row = _row(
        "src/A.java",
        {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": None},
        raw=source,
    )
    out = apply_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["key_size"] is None
    assert not out["crypto_fix_audit"]["corrections"]


def test_dh_keygen_uses_modulus_but_keyfactory_does_not(tmp_path):
    modulus_hex = "F" * 384
    _write(
        tmp_path,
        "src/Engine.java",
        "public interface Engine {\n"
        f"    String MODULUS_TEXT = \"{modulus_hex}\";\n"
        "    BigInteger MODULUS = new BigInteger(MODULUS_TEXT, 16);\n"
        "}\n",
    )
    impl = (
        "public class EngineImpl implements Engine {\n"
        "    KeyPair generateDHKeyPair() {\n"
        "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"DH\");\n"
        "        gen.initialize(new DHParameterSpec(MODULUS, GENERATOR, 320));\n"
        "        return gen.generateKeyPair();\n"
        "    }\n"
        "    DHPublicKey getDHPublicKey(BigInteger mpi) {\n"
        "        KeyFactory keyFac = KeyFactory.getInstance(\"DH\");\n"
        "        return (DHPublicKey) keyFac.generatePublic(new DHPublicKeySpec(mpi, MODULUS, GENERATOR));\n"
        "    }\n"
        "}\n"
    )
    _write(tmp_path, "src/EngineImpl.java", impl)
    keygen_ticket = _ticket("src/EngineImpl.java", 3, "DH", "getInstance")
    keygen_row = _row(
        "src/EngineImpl.java",
        {"primitive": "DH", "mode": None, "curve": None, "key_size": None},
        raw=impl,
    )
    keygen = apply_crypto_fix(keygen_row, keygen_ticket, tmp_path)
    assert keygen["fact"]["key_size"] == 1536

    factory_ticket = _ticket("src/EngineImpl.java", 8, "DH", "getInstance")
    factory_row = _row(
        "src/EngineImpl.java",
        {"primitive": "DH", "mode": None, "curve": None, "key_size": None},
        raw=impl,
    )
    factory = apply_crypto_fix(factory_row, factory_ticket, tmp_path)
    assert factory["fact"]["key_size"] is None
    assert not factory["crypto_fix_audit"]["corrections"]


def test_dsa_signature_literal_and_constant_but_not_keygen(tmp_path):
    source = (
        "class C {\n"
        "  private static final String DSA_ALG = \"NONEwithDSA\";\n"
        "  void sign() throws Exception {\n"
        "    Signature.getInstance(DSA_ALG);\n"
        "  }\n"
        "  void p1363() throws Exception {\n"
        "    Signature.getInstance(\"NONEwithDSAinP1363Format\");\n"
        "  }\n"
        "  void keygen() throws Exception {\n"
        "    KeyPairGenerator.getInstance(\"DSA\");\n"
        "  }\n"
        "}\n"
    )
    _write(tmp_path, "src/C.java", source)
    base_fact = {"primitive": "DSA", "mode": None, "curve": None, "key_size": None}

    constant = apply_crypto_fix(
        _row("src/C.java", base_fact, raw=source),
        _ticket("src/C.java", 4, "DSA", "getInstance"),
        tmp_path,
    )
    assert constant["fact"]["mode"] == "NONEwithDSA"
    assert constant["crypto_fix_audit"]["corrections"][0]["rule"] == "dsa_constant_mode"

    literal = apply_crypto_fix(
        _row("src/C.java", base_fact, raw=source),
        _ticket("src/C.java", 7, "DSA", "getInstance"),
        tmp_path,
    )
    assert literal["fact"]["mode"] == "NONEwithDSAinP1363Format"

    keygen = apply_crypto_fix(
        _row("src/C.java", base_fact, raw=source),
        _ticket("src/C.java", 10, "DSA", "getInstance"),
        tmp_path,
    )
    assert keygen["fact"]["mode"] is None
    assert not keygen["crypto_fix_audit"]["corrections"]


def test_unknown_to_hmac_requires_same_method_hmac_guard_and_key_builder(tmp_path):
    source = (
        "class A {\n"
        "  Key signWith(Alg alg, byte[] b) {\n"
        "    Assert.isTrue(alg.isHmac());\n"
        "    return new SecretKeySpec(b, alg.getJcaName());\n"
        "  }\n"
        "  Key signWith(Alg alg, String s) {\n"
        "    Assert.isTrue(alg.isHmac());\n"
        "    return signWith(alg, decode(s));\n"
        "  }\n"
        "  Key unrelated(byte[] b) {\n"
        "    return new SecretKeySpec(b, \"AES\");\n"
        "  }\n"
        "}\n"
    )
    _write(tmp_path, "src/A.java", source)
    fact = {"primitive": "UNKNOWN", "mode": None, "curve": None, "key_size": None}

    direct = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 4, "UNKNOWN", "SecretKeySpec"),
        tmp_path,
    )
    assert direct["fact"]["primitive"] == "HMAC"

    forwarded = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 8, "UNKNOWN", "signWith"),
        tmp_path,
    )
    assert forwarded["fact"]["primitive"] == "HMAC"

    unrelated = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 11, "UNKNOWN", "SecretKeySpec"),
        tmp_path,
    )
    assert unrelated["fact"]["primitive"] == "UNKNOWN"
    assert not unrelated["crypto_fix_audit"]["corrections"]


def test_hmac_guard_rejects_bare_polymorphic_branch_but_accepts_negated_guard(tmp_path):
    source = (
        "class A {\n"
        "  Key mixed(Alg alg, byte[] b) {\n"
        "    if (alg.isHmac()) {\n"
        "      return new SecretKeySpec(b, alg.getJcaName());\n"
        "    }\n"
        "    return new SecretKeySpec(b, \"AES\");\n"
        "  }\n"
        "  Key guarded(Alg alg, byte[] b) {\n"
        "    if (!alg.isHmac()) throw new IllegalArgumentException();\n"
        "    return new SecretKeySpec(b, alg.getJcaName());\n"
        "  }\n"
        "}\n"
    )
    _write(tmp_path, "src/A.java", source)
    fact = {"primitive": "UNKNOWN", "mode": None, "curve": None, "key_size": None}
    mixed = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 4, "UNKNOWN", "SecretKeySpec"),
        tmp_path,
    )
    assert mixed["fact"]["primitive"] == "UNKNOWN"
    guarded = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 10, "UNKNOWN", "SecretKeySpec"),
        tmp_path,
    )
    assert guarded["fact"]["primitive"] == "HMAC"


def test_ecdh_is_restored_to_ecdsa_only_for_signing_key_generate(tmp_path):
    _write(tmp_path, "src/a.py", "sk = SigningKey.generate(curve=curve)\npk = ec.generate_private_key(curve)\n")
    fact = {"primitive": "ECDH", "mode": None, "curve": None, "key_size": None}
    signing = apply_crypto_fix(
        _row("src/a.py", fact, raw="sk = SigningKey.generate(curve=curve)"),
        _ticket("src/a.py", 1, "ECDSA", "SigningKey.generate"),
        tmp_path,
    )
    assert signing["fact"]["primitive"] == "ECDSA"

    generic = apply_crypto_fix(
        _row("src/a.py", fact, raw="pk = ec.generate_private_key(curve)"),
        _ticket("src/a.py", 2, "ECDSA", "generate_private_key"),
        tmp_path,
    )
    assert generic["fact"]["primitive"] == "ECDH"
    assert not generic["crypto_fix_audit"]["corrections"]


def test_direct_message_digest_corrects_hmac_and_clears_mode(tmp_path):
    source = "MessageDigest.getInstance(\"SHA-512\");\n"
    _write(tmp_path, "src/A.java", source)
    ticket = _ticket("src/A.java", 1, "SHA-512", "getInstance")
    row = _row(
        "src/A.java",
        {"primitive": "HMAC", "mode": "HMAC-SHA512", "curve": None, "key_size": None},
        raw=source,
    )
    out = apply_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["primitive"] == "SHA-512"
    assert out["fact"]["mode"] is None
    rules = [c["rule"] for c in out["crypto_fix_audit"]["corrections"]]
    assert rules == ["direct_message_digest_callsite", "hash_mode_not_applicable"]


def test_dynamic_hmac_getter_rejects_mode_but_explicit_literal_keeps_it(tmp_path):
    source = (
        "class A {\n"
        "  Key dynamic(byte[] b, Alg alg) {\n"
        "    return new SecretKeySpec(b, alg.getJcaName());\n"
        "  }\n"
        "  Key explicit(byte[] b) {\n"
        "    return new SecretKeySpec(b, \"HmacSHA256\");\n"
        "  }\n"
        "}\n"
    )
    _write(tmp_path, "src/A.java", source)
    fact = {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None, "key_size": None}
    dynamic = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 3, "HMAC", "SecretKeySpec"),
        tmp_path,
    )
    assert dynamic["fact"]["mode"] is None
    assert dynamic["crypto_fix_audit"]["corrections"][0]["rule"] == "dynamic_hmac_mode_rejected"

    explicit = apply_crypto_fix(
        _row("src/A.java", fact, raw=source),
        _ticket("src/A.java", 6, "HMAC", "SecretKeySpec"),
        tmp_path,
    )
    assert explicit["fact"]["mode"] == "HMAC-SHA256"
    assert not explicit["crypto_fix_audit"]["corrections"]


def test_crypto_fix_evidence_never_enters_usage_decision():
    ticket = _ticket("src/A.java", 4, "HMAC", "sign")
    decision = resolve_usage_evidence(
        ticket,
        {"primitive": "HMAC"},
        [{"usage": "Token_Signing", "evidence_ids": ["ev_crypto_fix_1"]}],
        [{
            "evidence_id": "ev_crypto_fix_1",
            "kind": "local",
            "summary": "repaired HMAC line",
            "file_path": "src/A.java",
            "start_line": 4,
            "end_line": 4,
            "raw_code": 'new SecretKeySpec(b, "HmacSHA256"); Jwts.builder().signWith(key)',
            "source_tool": "crypto_fix",
            "supports": ["primitive"],
            "confidence": 0.9,
        }],
    )
    assert decision.status != "resolved"
    assert decision.direct_support == {}


def test_post_verifier_is_strict_noop_without_corrections(tmp_path):
    _write(tmp_path, "src/A.java", 'class A { void f() { Cipher.getInstance("AES/GCM/NoPadding"); } }\n')
    ticket = _ticket("src/A.java", 1, "AES", "Cipher.getInstance")
    fact = {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256, "usage": "Unknown"}
    row = _row(
        "src/A.java", fact,
        raw='Cipher.getInstance("AES/GCM/NoPadding")',
        status="accepted", resolution_status="manual_review",
        usage_resolution={"value": None, "manual_review": True},
    )
    out = finalize_result_with_crypto_fix(row, ticket, tmp_path)
    assert out["status"] == row["status"]
    assert out["resolution_status"] == row["resolution_status"]
    assert out["fact"] == row["fact"]
    assert out["usage_resolution"] == row["usage_resolution"]
    assert out["crypto_fix_audit"]["changed"] is False


def test_post_verifier_does_not_bypass_usage_gate_after_hash_repair(tmp_path):
    source = 'MessageDigest.getInstance("SHA-512");\n'
    _write(tmp_path, "src/A.java", source)
    ticket = _ticket("src/A.java", 1, "SHA-512", "getInstance")
    row = _row(
        "src/A.java",
        {"primitive": "HMAC", "mode": "HMAC-SHA512", "curve": None,
         "key_size": None, "usage": "Token_Signing"},
        raw=source,
        usage_candidates=[{"usage": "Token_Signing", "evidence_ids": ["ev_0"]}],
    )
    out = finalize_result_with_crypto_fix(row, ticket, tmp_path)
    assert out["fact"]["primitive"] == "SHA-512"
    assert out["resolution_status"] == "manual_review"
    assert out["fact"]["usage"] == "Unknown"


def test_apply_crypto_fix_does_not_mutate_input():
    row = {
        "fact": {"primitive": "ECDSA", "mode": None, "curve": "curve", "key_size": None},
        "field_evidence": {"curve": ["ev_0"]},
        "evidence": [],
    }
    out = apply_crypto_fix(
        row,
        _ticket("src/A.java", 1, "ECDSA", "x"),
        None,
    )
    assert out["fact"]["curve"] is None
    assert row["fact"]["curve"] == "curve"


def test_v2_ignores_pqc_mode_from_exception_match_string(tmp_path):
    source = (
        "def test_keygen_raises():\n"
        '    with pytest.raises(NotImplementedError, match="OpenSSL ML-KEM-768 keygen not implemented"):\n'
        "        backend.ml_kem_keygen()\n"
    )
    _write(tmp_path, "tests/test_stub.py", source)
    ticket = _ticket("tests/test_stub.py", 3, "ML-KEM", "ml_kem_keygen")
    row = _row(
        "tests/test_stub.py",
        {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
        raw=source,
    )
    v2 = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v2")
    assert v2["fact"]["mode"] is None
    assert not v2["crypto_fix_audit"]["corrections"]
    # The frozen v1 rule remains unchanged for old config reproducibility.
    v1 = apply_crypto_fix(row, ticket, tmp_path)
    assert v1["fact"]["mode"] == "ML-KEM-768"


def test_v2_rejects_model_pqc_mode_supported_only_by_exception_message(tmp_path):
    source = (
        "def test_keygen_raises():\n"
        '    with pytest.raises(NotImplementedError, match="OpenSSL ML-KEM-768 keygen not implemented"):\n'
        "        backend.ml_kem_keygen()\n"
    )
    _write(tmp_path, "tests/test_stub.py", source)
    ticket = _ticket(
        "tests/test_stub.py", 3, "ML-KEM", "ml_kem_keygen",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_stub.py",
        {"primitive": "ML-KEM", "mode": "ML-KEM-768", "curve": None,
         "key_size": None, "usage": "Test_Vector"},
        raw=source,
    )
    out = finalize_result_with_crypto_fix(
        row, ticket, tmp_path, crypto_fix_rules_version="w5-crypto-fix-v2")
    assert out["fact"]["mode"] is None
    assert out["resolution_status"] == "abstain"
    correction = out["crypto_fix_audit"]["corrections"][0]
    assert correction["rule"] == "pqc_exception_string_mode_rejected"
    assert correction["old"] == "ML-KEM-768"
    assert correction["new"] is None


def test_v2_does_not_clear_pqc_mode_without_local_mode_token(tmp_path):
    source = (
        "def test_keygen_runtime_error():\n"
        '    """Raises RuntimeError when delegated backend is unavailable."""\n'
        "    backend.ml_kem_keygen()\n"
    )
    _write(tmp_path, "tests/test_stub.py", source)
    ticket = _ticket("tests/test_stub.py", 3, "ML-KEM", "ml_kem_keygen")
    row = _row(
        "tests/test_stub.py",
        {"primitive": "ML-KEM", "mode": "ML-KEM-768", "curve": None, "key_size": None},
        raw=source,
    )
    out = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v2")
    assert out["fact"]["mode"] == "ML-KEM-768"
    assert not out["crypto_fix_audit"]["corrections"]


def test_v2_keeps_code_identifier_docstring_and_comment_pqc_evidence(tmp_path):
    _write(
        tmp_path,
        "src/doc.py",
        'def keygen():\n    """Generate ML-DSA-65 key pair."""\n    return backend.ml_dsa_keygen()\n',
    )
    _write(
        tmp_path,
        "src/code.py",
        "def encaps(pk):\n    return MLKEM768PublicKey.from_public_bytes(pk).encapsulate()\n",
    )
    _write(
        tmp_path,
        "src/comment.py",
        "# === ML-KEM-768 error paths ===\ndef run():\n    backend.ml_kem_decaps(sk, ct)\n",
    )

    doc = apply_crypto_fix(
        _row("src/doc.py",
             {"primitive": "ML-DSA", "mode": None, "curve": None, "key_size": None},
             raw='def keygen():\n    """Generate ML-DSA-65 key pair."""\n    return backend.ml_dsa_keygen()'),
        _ticket("src/doc.py", 3, "ML-DSA", "ml_dsa_keygen"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert doc["fact"]["mode"] == "ML-DSA-65"

    code = apply_crypto_fix(
        _row("src/code.py",
             {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
             raw="return MLKEM768PublicKey.from_public_bytes(pk).encapsulate()"),
        _ticket("src/code.py", 2, "ML-KEM", "encapsulate"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert code["fact"]["mode"] == "ML-KEM-768"

    comment = apply_crypto_fix(
        _row("src/comment.py",
             {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
             raw="# === ML-KEM-768 error paths ===\ndef run():\n    backend.ml_kem_decaps(sk, ct)"),
        _ticket("src/comment.py", 3, "ML-KEM", "ml_kem_decaps"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert comment["fact"]["mode"] == "ML-KEM-768"


def test_v2_explicit_ec_callsite_normalizes_and_sets_curve(tmp_path):
    _write(tmp_path, "src/curve.py", "sk = SigningKey.generate(curve=NIST256p)\n")
    alias = apply_crypto_fix(
        _row("src/curve.py",
             {"primitive": "ECDSA", "mode": None, "curve": "NIST256p", "key_size": None},
             raw="sk = SigningKey.generate(curve=NIST256p)"),
        _ticket("src/curve.py", 1, "ECDSA", "SigningKey.generate"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert alias["fact"]["curve"] == "P-256"
    assert alias["crypto_fix_audit"]["corrections"][0]["rule"] == "ec_explicit_callsite_curve"

    _write(
        tmp_path,
        "src/keygen.py",
        "pk = ec.generate_private_key(ec.SECP521R1())\n",
    )
    explicit = apply_crypto_fix(
        _row("src/keygen.py",
             {"primitive": "ECDSA", "mode": None, "curve": "P-256", "key_size": None},
             raw="pk = ec.generate_private_key(ec.SECP521R1())"),
        _ticket("src/keygen.py", 1, "ECDSA", "generate_private_key"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert explicit["fact"]["curve"] == "P-521"


def test_v2_self_named_ec_generation_sets_primitive_and_curve(tmp_path):
    _write(tmp_path, "src/ed.py", "sk = SigningKey.generate(Ed448)\n")
    out = apply_crypto_fix(
        _row("src/ed.py",
             {"primitive": "ECDSA", "mode": None, "curve": "Ed448", "key_size": None},
             raw="sk = SigningKey.generate(Ed448)"),
        _ticket("src/ed.py", 1, "ECDSA", "SigningKey.generate"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert out["fact"]["primitive"] == "Ed448"
    assert out["fact"]["curve"] == "Ed448"


def test_v2_dynamic_ec_curve_is_rejected(tmp_path):
    _write(tmp_path, "src/dynamic.py", "cls.sk2 = SigningKey.generate(vk.curve)\n")
    row = _row(
        "src/dynamic.py",
        {"primitive": "ECDSA", "mode": None, "curve": "NIST256p",
         "key_size": None, "usage": "Test_Vector"},
        raw="cls.sk2 = SigningKey.generate(vk.curve)",
    )
    ticket = _ticket(
        "src/dynamic.py", 1, "ECDSA", "SigningKey.generate",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    out = finalize_result_with_crypto_fix(
        row, ticket, tmp_path, crypto_fix_rules_version="w5-crypto-fix-v2")
    assert out["fact"]["curve"] is None
    assert out["resolution_status"] == "abstain"
    assert out["crypto_fix_audit"]["corrections"][0]["rule"] == "dynamic_ec_curve_rejected"


def test_v2_no_arg_ec_generation_does_not_clear_default_curve(tmp_path):
    _write(tmp_path, "src/default.py", "sk = SigningKey.generate()\n")
    out = apply_crypto_fix(
        _row("src/default.py",
             {"primitive": "ECDSA", "mode": None, "curve": "NIST192p", "key_size": None},
             raw="sk = SigningKey.generate()"),
        _ticket("src/default.py", 1, "ECDSA", "SigningKey.generate"),
        tmp_path, rules_version="w5-crypto-fix-v2",
    )
    assert out["fact"]["curve"] == "NIST192p"
    assert not out["crypto_fix_audit"]["corrections"]


def test_v3_hmac_direct_literal_repairs_null_and_miscount(tmp_path):
    source = (
        "import jwt\n"
        "\n"
        "def test_case(payload):\n"
        '    token = jwt.encode(payload, "secret")\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    ticket = _ticket(
        "tests/test_jwt.py", 4, "HMAC", "jwt.encode",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")

    for old in (None, 64):
        row = _row(
            "tests/test_jwt.py",
            {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
             "key_size": old, "usage": "Test_Vector"},
            raw=source,
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
        assert out["fact"]["key_size"] == 48
        correction = out["crypto_fix_audit"]["corrections"][0]
        assert correction["old"] == old
        assert correction["new"] == 48
        assert correction["rule"] == "hmac_python_direct_literal_key_size"
        unit = next(
            item for item in out["evidence"]
            if item["evidence_id"] in correction["evidence_ids"])
        assert unit["file_path"] == "tests/test_jwt.py"
        assert unit["start_line"] <= 4 <= unit["end_line"]
        assert '"secret"' in unit["raw_code"]


def test_v3_hmac_resolves_local_fixture_and_multiplied_literals(tmp_path):
    source = (
        "import jwt\n"
        "\n"
        "def key():\n"
        '    return "secret"\n'
        "\n"
        "def test_case(payload, key):\n"
        '    adequate_key = "a" * 32\n'
        '    long_secret = "your-256-bit-secret"\n'
        "    jwt.encode(payload, key)\n"
        "    jwt.encode(payload, adequate_key)\n"
        "    jwt.encode(payload, long_secret)\n"
        '    jwt.encode(payload, "short")\n'
        '    jwt.encode(payload, b"short")\n'
        '    jwt.encode(payload, "a" * 32)\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    expected = {
        9: (48, "hmac_python_fixture_literal_key_size", 4),
        10: (256, "hmac_python_local_literal_key_size", 7),
        11: (152, "hmac_python_local_literal_key_size", 8),
        12: (40, "hmac_python_direct_literal_key_size", 12),
        13: (40, "hmac_python_direct_literal_key_size", 13),
        14: (256, "hmac_python_direct_literal_key_size", 14),
    }
    for line_no, (bits, rule, evidence_line) in expected.items():
        ticket = _ticket(
            "tests/test_jwt.py", line_no, "HMAC", "jwt.encode",
            difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
        row = _row(
            "tests/test_jwt.py",
            {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
             "key_size": None, "usage": "Test_Vector"},
            raw=source,
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
        assert out["fact"]["key_size"] == bits
        correction = out["crypto_fix_audit"]["corrections"][0]
        assert correction["rule"] == rule
        unit = next(
            item for item in out["evidence"]
            if item["evidence_id"] in correction["evidence_ids"])
        assert unit["start_line"] <= evidence_line <= unit["end_line"]


def test_v3_hmac_module_constant_and_multiline_call(tmp_path):
    source = (
        "import jwt\n"
        'PAYLOAD_SECRET = "your-256-bit-secret"\n'
        "\n"
        "def test_case(payload):\n"
        "    token = jwt.encode(\n"
        "        payload,\n"
        "        PAYLOAD_SECRET,\n"
        '        algorithm="HS256",\n'
        "    )\n"
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    ticket = _ticket(
        "tests/test_jwt.py", 5, "HMAC", "jwt.encode",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_jwt.py",
        {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
         "key_size": None, "usage": "Test_Vector"},
        raw=source,
    )
    out = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
    assert out["fact"]["key_size"] == 152
    correction = out["crypto_fix_audit"]["corrections"][0]
    assert correction["rule"] == "hmac_python_module_literal_key_size"
    unit = next(
        item for item in out["evidence"]
        if item["evidence_id"] in correction["evidence_ids"])
    assert unit["start_line"] <= 2 <= unit["end_line"]
    assert "PAYLOAD_SECRET" in unit["raw_code"]


def test_v3_hmac_leaves_dynamic_and_cross_file_bindings_null(tmp_path):
    _write(
        tmp_path,
        "tests/test_jwt.py",
        "import os\n"
        "import jwt\n"
        "\n"
        "def test_dynamic(payload):\n"
        '    jwt.encode(payload, os.getenv("SECRET"))\n'
        '    jwt.encode(payload, os.getenv("SECRET"), algorithm="HS256")\n'
        "\n"
        "def test_parameter(payload, secret):\n"
        "    jwt.encode(payload, secret)\n"
        "\n"
        "def test_dynamic_fixture(payload, key):\n"
        "    jwt.encode(payload, key)\n"
        "\n"
        "def key(runtime_value):\n"
        "    return runtime_value\n",
    )
    _write(
        tmp_path,
        "tests/other_fixtures.py",
        'def external_key():\n    return "secret"\n',
    )
    for line_no in (5, 6, 9, 12):
        ticket = _ticket(
            "tests/test_jwt.py", line_no, "HMAC", "jwt.encode",
            difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
        row = _row(
            "tests/test_jwt.py",
            {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
             "key_size": None, "usage": "Test_Vector"},
            raw="",
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
        assert out["fact"]["key_size"] is None
        assert not any(
            item["rule"].startswith("hmac_python_")
            for item in out["crypto_fix_audit"]["corrections"]
        )


def test_v3_hmac_rejects_ambiguous_bindings_and_no_arg_false_positive(tmp_path):
    source = (
        "import jwt\n"
        "\n"
        "def test_reassigned(payload):\n"
        '    secret = "secret"\n'
        '    secret = "other!"\n'
        "    jwt.encode(payload, secret)\n"
        "\n"
        "def test_empty(payload):\n"
        '    jwt.encode(payload, "")\n'
        "\n"
        "def test_no_args():\n"
        "    jwt.encode()\n"
        "\n"
        "def test_huge(payload):\n"
        '    jwt.encode(payload, "a" * 2000000)\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    for line_no in (7, 10, 13, 16):
        ticket = _ticket(
            "tests/test_jwt.py", line_no, "HMAC", "jwt.encode",
            difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
        row = _row(
            "tests/test_jwt.py",
            {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
             "key_size": None, "usage": "Test_Vector"},
            raw=source,
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
        assert out["fact"]["key_size"] is None


def test_v3_hmac_rule_is_frozen_behind_v3_and_v3_inherits_v2(tmp_path):
    source = (
        "import jwt\n"
        "def test_case(payload):\n"
        '    jwt.encode(payload, "short")\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    ticket = _ticket(
        "tests/test_jwt.py", 3, "HMAC", "jwt.encode",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_jwt.py",
        {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
         "key_size": None, "usage": "Test_Vector"},
        raw=source,
    )
    for version in ("w5-crypto-fix-v1", "w5-crypto-fix-v2"):
        old = apply_crypto_fix(row, ticket, tmp_path, rules_version=version)
        assert old["fact"]["key_size"] is None
        assert not old["crypto_fix_audit"]["corrections"]

    _write(tmp_path, "src/curve.py", "cls.sk = SigningKey.generate(vk.curve)\n")
    ec_row = _row(
        "src/curve.py",
        {"primitive": "ECDSA", "mode": None, "curve": "P-256",
         "key_size": None, "usage": "Test_Vector"},
        raw="cls.sk = SigningKey.generate(vk.curve)",
    )
    ec_ticket = _ticket("src/curve.py", 1, "ECDSA", "SigningKey.generate")
    ec_v3 = apply_crypto_fix(
        ec_row, ec_ticket, tmp_path, rules_version="w5-crypto-fix-v3")
    assert ec_v3["fact"]["curve"] is None
    assert ec_v3["crypto_fix_audit"]["corrections"][0]["rule"] == (
        "dynamic_ec_curve_rejected")


def test_v31_ec_local_binding_repairs_null_curve(tmp_path):
    source = (
        "from cryptography.hazmat.primitives import asymmetric_ec as ec\n"
        "\n"
        "def test_derive_private_key_success(backend):\n"
        "    curve = ec.SECP256K1()\n"
        "    _skip_curve_unsupported(backend, curve)\n"
        "\n"
        "    private_numbers = ec.generate_private_key(curve, backend).private_numbers()\n"
    )
    _write(tmp_path, "tests/test_ec.py", source)
    ticket = _ticket(
        "tests/test_ec.py", 7, "ECDSA", "ec.generate_private_key",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_ec.py",
        {"primitive": "ECDSA", "mode": None, "curve": None, "key_size": None,
         "usage": "Test_Vector"},
        raw=source,
    )
    frozen = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
    assert frozen["fact"]["curve"] is None
    assert not [c for c in frozen["crypto_fix_audit"]["corrections"]
                if c["field"] == "curve"]

    out = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert out["fact"]["curve"] == "secp256k1"
    correction = next(c for c in out["crypto_fix_audit"]["corrections"]
                      if c["field"] == "curve")
    assert correction["rule"] == "ec_python_local_curve_binding"
    assert correction["old"] is None and correction["new"] == "secp256k1"


def test_v31_ec_module_and_callsite_bindings(tmp_path):
    source = (
        "CURVE = ec.SECP256R1()\n"
        "\n"
        "def build(backend):\n"
        "    return ec.generate_private_key(CURVE, backend)\n"
        "\n"
        "def direct(backend):\n"
        "    return ec.generate_private_key(ec.SECP256K1(), backend)\n"
    )
    _write(tmp_path, "src/ec_mod.py", source)
    row = _row(
        "src/ec_mod.py",
        {"primitive": "ECDSA", "mode": None, "curve": None, "key_size": None,
         "usage": "Key_Exchange"},
        raw=source,
    )
    module_ticket = _ticket("src/ec_mod.py", 4, "ECDSA", "ec.generate_private_key")
    out = apply_crypto_fix(
        row, module_ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert out["fact"]["curve"] == "P-256"
    assert out["crypto_fix_audit"]["corrections"][0]["rule"] == (
        "ec_python_module_curve_binding")

    direct_ticket = _ticket("src/ec_mod.py", 7, "ECDSA", "ec.generate_private_key")
    out = apply_crypto_fix(
        row, direct_ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert out["fact"]["curve"] == "secp256k1"
    curve_rules = [c["rule"] for c in out["crypto_fix_audit"]["corrections"]
                   if c["field"] == "curve"]
    assert curve_rules == ["ec_python_callsite_curve_binding"]


def test_v31_ec_dynamic_bindings_stay_null(tmp_path):
    cases = {
        "param": "def f(backend, curve):\n    return ec.generate_private_key(curve, backend)\n",
        "rebound": "def f(backend):\n    curve = ec.SECP256K1()\n    curve = ec.SECP384R1()\n    return ec.generate_private_key(curve, backend)\n",
        "branch": "def f(backend, x):\n    if x:\n        curve = ec.SECP256K1()\n    else:\n        curve = ec.SECP384R1()\n    return ec.generate_private_key(curve, backend)\n",
        "tuple": "def f(backend):\n    x, curve = 1, ec.SECP256K1()\n    return ec.generate_private_key(curve, backend)\n",
        "attribute": "def f(backend, obj):\n    return ec.generate_private_key(obj.curve, backend)\n",
        "dynamic-value": "def f(backend):\n    curve = make_curve()\n    return ec.generate_private_key(curve, backend)\n",
        "import": "from x import curve\n\n\ndef f(backend):\n    return ec.generate_private_key(curve, backend)\n",
        "noarg": "def f():\n    return SigningKey.generate()\n",
    }
    for i, (name, source) in enumerate(cases.items()):
        rel = f"src/dyn_{i}.py"
        _write(tmp_path, rel, source)
        call = ("SigningKey.generate" if name == "noarg"
                else "ec.generate_private_key")
        lines = source.splitlines()
        ticket_line = max(
            idx for idx, text in enumerate(lines, start=1) if "generate" in text
        )
        ticket = _ticket(rel, ticket_line, "ECDSA", call)
        row = _row(
            rel,
            {"primitive": "ECDSA", "mode": None, "curve": None,
             "key_size": None, "usage": "Test_Vector"},
            raw=source,
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
        assert out["fact"]["curve"] is None, name
        assert not [c for c in out["crypto_fix_audit"]["corrections"]
                    if c["field"] == "curve" and c["new"] is not None], name


def test_v31_restores_curve_cleared_by_dynamic_rule(tmp_path):
    source = (
        "def f(backend):\n"
        "    curve = ec.SECP256R1()\n"
        "    return ec.generate_private_key(curve, backend)\n"
    )
    _write(tmp_path, "src/restore.py", source)
    ticket = _ticket("src/restore.py", 3, "ECDSA", "ec.generate_private_key")
    row = _row(
        "src/restore.py",
        {"primitive": "ECDSA", "mode": None, "curve": "P-256",
         "key_size": None, "usage": "Key_Exchange"},
        raw=source,
    )
    v3 = apply_crypto_fix(row, ticket, tmp_path, rules_version="w5-crypto-fix-v3")
    assert v3["fact"]["curve"] is None
    assert v3["crypto_fix_audit"]["corrections"][0]["rule"] == (
        "dynamic_ec_curve_rejected")
    v31 = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert v31["fact"]["curve"] == "P-256"
    assert v31["crypto_fix_audit"]["corrections"][-1]["rule"] == (
        "ec_python_local_curve_binding")


def test_v31_ec_binding_gated_to_ec_primitives_and_python(tmp_path):
    source = (
        "def f(backend):\n"
        "    curve = ec.SECP256K1()\n"
        "    return ec.generate_private_key(curve, backend)\n"
    )
    _write(tmp_path, "src/gate.py", source)
    _write(tmp_path, "src/Gate.java", source)
    for primitive in ("RSA", "Ed25519"):
        ticket = _ticket("src/gate.py", 3, primitive, "ec.generate_private_key")
        row = _row(
            "src/gate.py",
            {"primitive": primitive, "mode": None, "curve": None,
             "key_size": None, "usage": "Key_Exchange"},
            raw=source,
        )
        out = apply_crypto_fix(
            row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
        assert out["fact"]["curve"] is None, primitive
    java_ticket = _ticket("src/Gate.java", 3, "ECDSA", "ec.generate_private_key")
    java_row = _row(
        "src/Gate.java",
        {"primitive": "ECDSA", "mode": None, "curve": None, "key_size": None,
         "usage": "Key_Exchange"},
        raw=source,
    )
    out = apply_crypto_fix(
        java_row, java_ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert out["fact"]["curve"] is None


def test_v31_inherits_hmac_v3_rule_and_freezes_older_versions(tmp_path):
    source = (
        "import jwt\n"
        "def test_case(payload):\n"
        '    jwt.encode(payload, "secret")\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    ticket = _ticket(
        "tests/test_jwt.py", 3, "HMAC", "jwt.encode",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_jwt.py",
        {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
         "key_size": None, "usage": "Test_Vector"},
        raw=source,
    )
    out = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert out["fact"]["key_size"] == 48
    assert out["crypto_fix_audit"]["corrections"][0]["rule"] == (
        "hmac_python_direct_literal_key_size")
    for version in ("w5-crypto-fix-v1", "w5-crypto-fix-v2", "w5-crypto-fix-v3"):
        old = apply_crypto_fix(row, ticket, tmp_path, rules_version=version)
        if version == "w5-crypto-fix-v3":
            assert old["fact"]["key_size"] == 48
        else:
            assert old["fact"]["key_size"] is None


def test_v3_hmac_post_verifier_repairs_and_recomputes(tmp_path):
    source = (
        "import jwt\n"
        "def test_case(payload):\n"
        '    token = jwt.encode(payload, "secret")\n'
    )
    _write(tmp_path, "tests/test_jwt.py", source)
    ticket = _ticket(
        "tests/test_jwt.py", 3, "HMAC", "jwt.encode",
        difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    row = _row(
        "tests/test_jwt.py",
        {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
         "key_size": 64, "usage": "Test_Vector"},
        raw=source,
    )
    out = finalize_result_with_crypto_fix(
        row, ticket, tmp_path, usage_resolver="evidence_v2",
        crypto_fix_rules_version="w5-crypto-fix-v3")
    assert out["fact"]["key_size"] == 48
    assert out["resolution_status"] == "resolved"
    assert out["crypto_fix_audit"]["changed"] is True
    assert out["crypto_fix_audit"]["rules_version"] == "w5-crypto-fix-v3"
    assert out["crypto_fix_audit"]["corrections"][0]["new"] == 48


def test_pqc_name_fix_v1_hybrid_composite_constant_and_frozen_old_versions(tmp_path):
    _write(
        tmp_path, "src/A.java",
        "class A {\n"
        "  private static final String MLDSA44_ED25519_SHA512_ALGORITHM = "
        "\"MLDSA44-Ed25519-SHA512\";\n"
        "  boolean f(Object p) throws Exception {\n"
        "    return KeyFactory.getInstance(MLDSA44_ED25519_SHA512_ALGORITHM, p);\n"
        "  }\n"
        "}\n",
    )
    ticket = _ticket("src/A.java", 4, "ML-DSA", "getInstance")
    row = _row(
        "src/A.java",
        {"primitive": "ML-DSA", "mode": "ML-DSA-44", "curve": None,
         "key_size": None},
        raw="return KeyFactory.getInstance(MLDSA44_ED25519_SHA512_ALGORITHM, p);",
    )
    fixed = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert fixed["fact"]["primitive"] == "Hybrid"
    assert fixed["fact"]["mode"] == "MLDSA44-Ed25519-SHA512"
    rules = [c["rule"] for c in fixed["crypto_fix_audit"]["corrections"]]
    assert rules == ["hybrid_composite_algorithm_name",
                     "hybrid_composite_algorithm_name"]
    old = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert old["fact"]["primitive"] == "ML-DSA"
    assert old["fact"]["mode"] == "ML-DSA-44"
    assert old["crypto_fix_audit"]["corrections"] == []


def test_pqc_name_fix_v1_slh_dsa_strict_parameter_set_not_size_identifier(tmp_path):
    _write(
        tmp_path, "src/Slh.java",
        "class Slh {\n"
        "  private static final String SLH_DSA_SHA2_128S_ALGORITHM = "
        "\"SLH-DSA-SHA2-128S\";\n"
        "  boolean sizeOk(SlhDsaParameters p) {\n"
        "    return p.getPrivateKeySize() != "
        "SlhDsaParameters.SLH_DSA_128_PRIVATE_KEY_SIZE_BYTES;\n"
        "  }\n"
        "  KeyPairGenerator g(Object p) throws Exception {\n"
        "    return KeyPairGenerator.getInstance("
        "SLH_DSA_SHA2_128S_ALGORITHM, p);\n"
        "  }\n"
        "}\n",
    )
    ticket = _ticket("src/Slh.java", 7, "SLH-DSA", "getInstance")
    row = _row(
        "src/Slh.java",
        {"primitive": "SLH-DSA", "mode": None, "curve": None, "key_size": None},
        raw="return KeyPairGenerator.getInstance(SLH_DSA_SHA2_128S_ALGORITHM, p);",
    )
    fixed = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert fixed["fact"]["mode"] == "SLH-DSA-SHA2-128s"
    assert [c["rule"] for c in fixed["crypto_fix_audit"]["corrections"]] == [
        "slh_dsa_parameter_set_name"]
    old = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert old["fact"]["mode"] == "SLH-DSA-128"
    _write(
        tmp_path, "src/SizeOnly.java",
        "class SizeOnly {\n"
        "  boolean f(SlhDsaParameters p) {\n"
        "    return p.getPrivateKeySize() != "
        "SlhDsaParameters.SLH_DSA_128_PRIVATE_KEY_SIZE_BYTES;\n"
        "  }\n"
        "}\n",
    )
    size_ticket = _ticket("src/SizeOnly.java", 3, "SLH-DSA", "getPrivateKeySize")
    size_row = _row(
        "src/SizeOnly.java",
        {"primitive": "SLH-DSA", "mode": None, "curve": None, "key_size": None},
        raw="return p.getPrivateKeySize() != "
            "SlhDsaParameters.SLH_DSA_128_PRIVATE_KEY_SIZE_BYTES;",
    )
    untouched = apply_crypto_fix(
        size_row, size_ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert untouched["fact"]["mode"] is None
    assert untouched["crypto_fix_audit"]["corrections"] == []


def test_pqc_name_fix_v1_xwing_sibling_mlkem_and_ambiguity(tmp_path):
    _write(
        tmp_path, "src/xwing/XWingPublicKeyParameters.java",
        "class XWingPublicKeyParameters {\n"
        "  void f() {\n"
        "    init(MLKEMParameters.ml_kem_768);\n"
        "  }\n"
        "}\n",
    )
    _write(
        tmp_path, "src/xwing/XWingKEMGenerator.java",
        "class XWingKEMGenerator {\n"
        "  void f() {\n"
        "    Object g = new MLKEMGenerator(random);\n"
        "  }\n"
        "}\n",
    )
    ticket = _ticket("src/xwing/XWingKEMGenerator.java", 3, "Hybrid",
                     "MLKEMGenerator")
    row = _row(
        "src/xwing/XWingKEMGenerator.java",
        {"primitive": "Hybrid", "mode": None, "curve": None, "key_size": None},
        raw="Object g = new MLKEMGenerator(random);",
    )
    fixed = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert fixed["fact"]["primitive"] == "ML-KEM"
    assert fixed["fact"]["mode"] == "ML-KEM-768"
    assert {c["rule"] for c in fixed["crypto_fix_audit"]["corrections"]} == {
        "xwing_sibling_mlkem_parameter"}
    old = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-crypto-fix-v3.1")
    assert old["fact"]["primitive"] == "Hybrid"
    assert old["fact"]["mode"] is None

    _write(
        tmp_path, "src/amb/XWingPublicKeyParameters.java",
        "class XWingPublicKeyParameters {\n"
        "  void f() {\n"
        "    init(MLKEMParameters.ml_kem_768);\n"
        "    init(MLKEMParameters.ml_kem_1024);\n"
        "  }\n"
        "}\n",
    )
    _write(
        tmp_path, "src/amb/XWingKEMGenerator.java",
        "class XWingKEMGenerator {\n"
        "  void f() {\n"
        "    Object g = new MLKEMGenerator(random);\n"
        "  }\n"
        "}\n",
    )
    amb_ticket = _ticket("src/amb/XWingKEMGenerator.java", 3, "Hybrid",
                         "MLKEMGenerator")
    amb_row = _row(
        "src/amb/XWingKEMGenerator.java",
        {"primitive": "Hybrid", "mode": None, "curve": None, "key_size": None},
        raw="Object g = new MLKEMGenerator(random);",
    )
    ambiguous = apply_crypto_fix(
        amb_row, amb_ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert ambiguous["fact"]["primitive"] == "Hybrid"
    assert ambiguous["fact"]["mode"] is None
    assert ambiguous["crypto_fix_audit"]["corrections"] == []


def test_pqc_name_fix_v1_inherits_v31_ec_binding(tmp_path):
    _write(
        tmp_path, "src/ec.py",
        "def derive():\n"
        "    curve = ec.SECP256K1()\n"
        "    return ec.generate_private_key(curve)\n",
    )
    ticket = _ticket("src/ec.py", 3, "ECDSA", "ec.generate_private_key")
    ticket["language"] = "python"
    row = _row(
        "src/ec.py",
        {"primitive": "ECDSA", "mode": None, "curve": None, "key_size": None},
        raw="return ec.generate_private_key(curve)",
    )
    fixed = apply_crypto_fix(
        row, ticket, tmp_path, rules_version="w5-pqc-name-fix-v1")
    assert fixed["fact"]["curve"] == "secp256k1"
    assert any(c["rule"].startswith("ec_python_")
               for c in fixed["crypto_fix_audit"]["corrections"])


def test_config_wrapper_reads_crypto_fix_flag():
    from m2agent.s0_cli import _load_scaffold_config

    base = Path(__file__).resolve().parents[1] / "data/w5_candidate_configs"
    v1 = _load_scaffold_config(base / "u2_2_with_crypto_fix.json")
    assert v1["S3"]["crypto_fix"] is True
    assert v1["S3"]["usage_resolver"] == "evidence_v2"
    v2 = _load_scaffold_config(base / "u2_2_crypto_fix_v2.json")
    assert v2["S3"]["crypto_fix"] is True
    assert v2["S3"]["crypto_fix_rules_version"] == "w5-crypto-fix-v2"
    v3 = _load_scaffold_config(base / "u2_2_crypto_fix_v3.json")
    assert v3["S3"]["crypto_fix"] is True
    assert v3["S3"]["crypto_fix_rules_version"] == "w5-crypto-fix-v3"
    two_stage = _load_scaffold_config(base / "u2_2_crypto_fix_v3_two_stage.json")
    assert two_stage["S3"]["crypto_fix_rules_version"] == "w5-crypto-fix-v3"
    assert two_stage["S5"]["experience_retrieval"] == "two_stage"
    v31 = _load_scaffold_config(base / "u2_2_crypto_fix_v3_1_expansion_v1.json")
    assert v31["S3"]["crypto_fix"] is True
    assert v31["S3"]["crypto_fix_rules_version"] == "w5-crypto-fix-v3.1"
    pqc = _load_scaffold_config(base / "u2_2_pqc_name_fix_v1_expansion_v1.json")
    assert pqc["S3"]["crypto_fix"] is True
    assert pqc["S3"]["crypto_fix_rules_version"] == "w5-pqc-name-fix-v1"



def test_s0_cli_post_verifier_changes_decision_without_changing_loop(tmp_path, monkeypatch, capsys):
    from m2agent import s0_cli

    repo = tmp_path / "repos" / "demo"
    _write(
        repo,
        "src/a.py",
        "def encaps(pk):\n"
        "    return MLKEM768PublicKey.from_public_bytes(pk).encapsulate()\n",
    )
    ticket = {
        "ticket_id": "T-test",
        "repo_id": "demo",
        "file": "src/a.py",
        "line": 2,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "ML-KEM",
            "call": "encapsulate",
            "unresolved_slots": [],
            "literal_params": {},
        },
    }
    tickets_path = tmp_path / "tickets.jsonl"
    tickets_path.write_text(json.dumps(ticket) + "\n", encoding="utf-8")
    response = json.dumps({
        "fact": {"primitive": "ML-KEM", "mode": None, "curve": None, "key_size": None},
        "usage_candidates": [
            {"usage": "Key_Exchange", "evidence_ids": ["ev_0"], "confidence": 0.8}
        ],
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "mode", "gap_type": "missing_value",
                  "why": "parameter set not specified", "tool": "trace_symbol_def",
                  "args": {"symbol": "mode"}}],
    })

    captured_kwargs = []

    class FakeOllama:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            captured_kwargs.append(kwargs)

        def generate(self, messages):
            return response

    monkeypatch.setattr(s0_cli, "OllamaModel", FakeOllama)
    base_config = {
        "S0": {"max_rounds": 1, "max_tool_calls": 0, "max_tasks_per_round": 0},
        "S2": {},
        "S3": {
            "usage_resolver": "evidence_v2",
            "usage_recall_threshold": 0.10,
            "max_usage_gaps": 0,
        },
    }
    plain_config = tmp_path / "plain.json"
    plain_config.write_text(json.dumps(base_config), encoding="utf-8")
    fixed_cfg = json.loads(json.dumps(base_config))
    fixed_cfg["S3"]["crypto_fix"] = True
    fixed_cfg["S3"]["crypto_fix_rules_version"] = "w5-crypto-fix-v2"
    fixed_config = tmp_path / "fixed.json"
    fixed_config.write_text(json.dumps(fixed_cfg), encoding="utf-8")

    plain_out = tmp_path / "plain.jsonl"
    fixed_out = tmp_path / "fixed.jsonl"
    for config_path, out_path in (
        (plain_config, plain_out), (fixed_config, fixed_out),
    ):
        rc = s0_cli.main([
            "--tickets", str(tickets_path),
            "--repo-root", str(tmp_path / "repos"),
            "--out", str(out_path),
            "--backend", "ollama",
            "--model", "fake",
            "--seed", "11",
            "--scaffold-config", str(config_path),
            "--limit", "0",
        ])
        assert rc == 0
    capsys.readouterr()
    plain = json.loads(plain_out.read_text(encoding="utf-8"))
    fixed = json.loads(fixed_out.read_text(encoding="utf-8"))

    assert plain["resolution_status"] == "abstain"
    assert fixed["resolution_status"] == "resolved"
    assert fixed["fact"]["mode"] == "ML-KEM-768"
    assert fixed["rounds"] == plain["rounds"]
    assert fixed["tool_calls"] == plain["tool_calls"]
    assert fixed["crypto_fix_audit"]["before"]["resolution_status"] == "abstain"
    assert fixed["crypto_fix_audit"]["changed"] is True
    assert fixed["crypto_fix_audit"]["rules_version"] == "w5-crypto-fix-v2"
    assert captured_kwargs and all(item.get("seed") == 11 for item in captured_kwargs)
