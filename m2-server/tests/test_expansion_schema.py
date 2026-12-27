import hashlib
import json

import pytest

from m2agent import crypto_fix
from m2agent.experience_evolution import score_row
from m2agent.models import DummyModel
from m2agent.s0 import (
    EvidenceUnit,
    SYSTEM_PROMPT,
    build_messages,
    normalize_crypto_fact,
    normalize_primitive,
    plan_required_gaps,
    run_s0,
    seed_fact,
    system_prompt_for_profile,
    validate_crypto_fact,
)
from m2agent.usage_evidence import resolve_usage_evidence
from m2agent.usage_policy import UsageCandidate


def _expansion_ticket(*, file="tests/test_pw.py", line=2,
                      difficulty="L4_Hard_Negative", subtype="TEST_CODE"):
    return {
        "ticket_id": "T-expansion-1",
        "repo_id": "demo",
        "file": file,
        "line": line,
        "language": "python",
        "difficulty": difficulty,
        "l4_subtype": subtype,
        "candidate": {
            "primitive": "Argon2",
            "call": "argon2.hash_secret",
            "unresolved_slots": [],
            "literal_params": {},
        },
    }


def test_legacy_prompt_and_primitive_behavior_remain_frozen():
    assert system_prompt_for_profile("legacy") == SYSTEM_PROMPT
    assert hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest() == (
        "c5869c30c19b9b6db444487af30257a9e2d269304ebc81bbe55e245b9699ce6a")
    fact, errors = normalize_crypto_fact(
        {"primitive": "Argon2", "mode": "Argon2id", "key_size": None},
        schema_profile="legacy",
    )
    assert fact["primitive"] is None
    assert "primitive is missing or not an allowed value" in errors


def test_expansion_prompt_is_explicitly_versioned():
    legacy = system_prompt_for_profile("legacy")
    expansion = system_prompt_for_profile("expansion-v1")
    assert expansion != legacy
    assert "PBKDF2, HKDF, scrypt, bcrypt, Argon2, Hybrid" in expansion
    assert "X-Wing -> Hybrid" in expansion
    assert "CAPABILITY_PROBE overrides the L4 rule" in expansion
    with pytest.raises(ValueError):
        system_prompt_for_profile("unknown")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"primitive": "PBKDF2", "mode": "PBKDF2-HMAC-SHA256", "key_size": None},
         {"primitive": "PBKDF2", "mode": "PBKDF2-HMAC-SHA256", "curve": None,
          "key_size": None}),
        ({"primitive": "PBKDF2", "mode": "pbkdf2_sha256", "key_size": None},
         {"primitive": "PBKDF2", "mode": "PBKDF2-HMAC-SHA256", "curve": None,
          "key_size": None}),
        ({"primitive": "HKDF", "mode": "HKDF-SHA512", "key_size": 256},
         {"primitive": "HKDF", "mode": "HKDF-SHA512", "curve": None,
          "key_size": 256}),
        ({"primitive": "scrypt", "mode": "scrypt", "key_size": None},
         {"primitive": "scrypt", "mode": "scrypt", "curve": None,
          "key_size": None}),
        ({"primitive": "bcrypt", "mode": "bcrypt", "key_size": None},
         {"primitive": "bcrypt", "mode": "bcrypt", "curve": None,
          "key_size": None}),
        ({"primitive": "ARGON2ID", "mode": "Argon2id", "key_size": None},
         {"primitive": "Argon2", "mode": "Argon2id", "curve": None,
          "key_size": None}),
        ({"primitive": "X-Wing", "mode": "MLDSA44-Ed25519-SHA512",
          "key_size": None},
         {"primitive": "Hybrid", "mode": "MLDSA44-Ed25519-SHA512",
          "curve": None, "key_size": None}),
    ],
)
def test_expansion_profile_normalizes_new_primitives(raw, expected):
    fact, errors = normalize_crypto_fact(raw, schema_profile="expansion-v1")
    assert fact == expected
    assert errors == []


def test_expansion_profile_normalizes_pqc_prefixes_and_slh_variants():
    assert normalize_primitive(
        "ML-KEM-768", schema_profile="expansion-v1") == "ML-KEM"
    assert normalize_primitive(
        "SLH-DSA-SHA2-128s", schema_profile="expansion-v1") == "SLH-DSA"
    assert normalize_primitive(
        "MLDSA44-Ed25519-SHA512", schema_profile="expansion-v1") == "Hybrid"
    fact, errors = normalize_crypto_fact(
        {"primitive": "SLH-DSA", "mode": "SLH-DSA-SHA2-128S",
         "key_size": None},
        schema_profile="expansion-v1",
    )
    assert fact["mode"] == "SLH-DSA-SHA2-128s"
    assert errors == []
    fact, errors = normalize_crypto_fact(
        {"primitive": "SLH-DSA", "mode": "SLH-DSA-128", "key_size": None},
        schema_profile="expansion-v1",
    )
    assert fact["mode"] is None
    assert "mode is required for SLH-DSA" in errors


def test_expansion_profile_normalizes_nist_ecdsa_curve_aliases():
    fact, errors = normalize_crypto_fact(
        {"primitive": "ECDSA", "mode": "NIST_P256", "curve": None,
         "key_size": None},
        schema_profile="expansion-v1",
    )
    assert fact["curve"] == "P-256"
    assert errors == []

    fact, errors = normalize_crypto_fact(
        {"primitive": "AES", "mode": "GCM-SIV", "key_size": 128},
        schema_profile="expansion-v1",
    )
    assert fact["mode"] == "SIV"
    assert errors == []


def test_expansion_seed_fact_preserves_candidate_and_pqc_parameters():
    base = {
        "ticket_id": "T-seed", "repo_id": "demo", "file": "x.py",
        "line": 1, "language": "python", "difficulty": "L1_Direct",
        "l4_subtype": None,
    }
    mlkem = dict(base, candidate={
        "primitive": "ML-KEM", "call": "getInstance",
        "literal_params": {"algorithm": "ML-KEM-768"},
    })
    assert seed_fact(mlkem, schema_profile="expansion-v1") == {
        "primitive": "ML-KEM", "mode": "ML-KEM-768"}

    slh = dict(base, candidate={
        "primitive": "SLH-DSA", "call": "getInstance",
        "literal_params": {"algorithm": "SLH-DSA-SHA2-128S"},
    })
    assert seed_fact(slh, schema_profile="expansion-v1") == {
        "primitive": "SLH-DSA", "mode": "SLH-DSA-SHA2-128s"}

    ec = dict(base, candidate={
        "primitive": "ECDSA", "call": "getInstance",
        "literal_params": {"algorithm": "EC"},
    })
    assert seed_fact(ec, schema_profile="expansion-v1") == {"primitive": "ECDSA"}

    hybrid = dict(base, candidate={
        "primitive": "ML-DSA", "call": "getInstance",
        "literal_params": {"algorithm": "MLDSA44-Ed25519-SHA512"},
    })
    assert seed_fact(hybrid, schema_profile="expansion-v1") == {
        "primitive": "Hybrid", "mode": "MLDSA44-Ed25519-SHA512"}


def test_expansion_profile_enforces_mode_and_key_size_boundaries():
    fact, errors = normalize_crypto_fact(
        {"primitive": "PBKDF2", "mode": None, "key_size": None},
        schema_profile="expansion-v1",
    )
    assert fact["primitive"] == "PBKDF2"
    assert "mode is required for PBKDF2" in errors
    assert [gap.field for gap in plan_required_gaps(
        fact, _expansion_ticket(), schema_profile="expansion-v1")] == ["mode"]

    for primitive in ("PBKDF2", "HKDF", "Argon2", "Hybrid"):
        fact, errors = normalize_crypto_fact(
            {"primitive": primitive, "mode": primitive, "key_size": None},
            schema_profile="expansion-v1",
        )
        assert fact["mode"] is None
        assert f"mode is required for {primitive}" in errors

    for primitive, mode in (("bcrypt", "bcrypt"),
                            ("Argon2", "Argon2id"),
                            ("Hybrid", "MLDSA44Ed25519")):
        fact, errors = normalize_crypto_fact(
            {"primitive": primitive, "mode": mode, "key_size": 256},
            schema_profile="expansion-v1",
        )
        assert fact["key_size"] is None
        assert errors == []

    fact, errors = normalize_crypto_fact(
        {"primitive": "HKDF", "mode": "HKDF-SHA256", "key_size": 7},
        schema_profile="expansion-v1",
    )
    assert fact["key_size"] is None
    assert "key_size is not plausible for HKDF" in errors


def test_validate_crypto_fact_keeps_expansion_primitive_and_mode():
    evidence = {
        "ev_0": EvidenceUnit(
            evidence_id="ev_0", kind="local", summary="argon2id call",
            file_path="src/PasswordHasher.java", start_line=1, end_line=10,
            raw_code='Argon2id.hash_password(password, salt);',
            source_tool="preview", supports=["primitive", "mode"],
        ),
    }
    fact, filtered, gaps, dropped = validate_crypto_fact(
        {"primitive": "Argon2", "mode": "Argon2id", "key_size": None},
        {"primitive": ["ev_0"], "mode": ["ev_0"]},
        evidence,
        ticket=_expansion_ticket(file="src/PasswordHasher.java"),
        schema_profile="expansion-v1",
    )
    assert fact["primitive"] == "Argon2"
    assert fact["mode"] == "Argon2id"
    assert filtered["primitive"] == ["ev_0"]
    assert filtered["mode"] == ["ev_0"]
    assert gaps == []
    assert dropped == []


def test_s0_expansion_profile_resolves_scrypt_password_hashing(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "hash.py").write_text(
        "import hashlib\n"
        "def hash_password(password, salt):\n"
        "    return hashlib.scrypt(password, salt=salt, n=1024, r=8, p=1, dklen=32)\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-expansion-scrypt",
        "repo_id": "demo",
        "file": "src/hash.py",
        "line": 3,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "scrypt",
            "call": "hashlib.scrypt",
            "unresolved_slots": [],
            "literal_params": {},
        },
    }
    response = json.dumps({
        "fact": {"primitive": "scrypt", "mode": "scrypt", "curve": None,
                 "key_size": None},
        "usage_candidates": [{
            "usage": "Password_Hashing", "evidence_ids": ["ev_0"],
            "confidence": 0.9,
        }],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response]),
        usage_resolver="evidence_v2", max_usage_gaps=0,
        schema_profile="expansion-v1",
    )
    assert result.status == "accepted"
    assert result.resolution_status() == "resolved"
    assert result.fact["primitive"] == "scrypt"
    assert result.fact["mode"] == "scrypt"
    assert result.fact["usage"] == "Password_Hashing"


def test_build_messages_selects_profile_prompt():
    ticket = _expansion_ticket()
    evidence = [EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="x", file_path="x.py",
        start_line=1, end_line=1, raw_code="", source_tool="preview",
    )]
    legacy = build_messages(ticket, {}, evidence, schema_profile="legacy")
    expansion = build_messages(
        ticket, {}, evidence, schema_profile="expansion-v1")
    assert legacy[0]["content"] == SYSTEM_PROMPT
    assert expansion[0]["content"] == system_prompt_for_profile("expansion-v1")


def test_build_messages_no_asset_prompt_is_byte_identical():
    ticket = _expansion_ticket()
    evidence = [EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="x", file_path="x.py",
        start_line=1, end_line=1, raw_code="", source_tool="preview",
    )]
    base = build_messages(ticket, {}, evidence, schema_profile="expansion-v1")
    empty = build_messages(
        ticket, {}, evidence, experience_hints=[],
        schema_profile="expansion-v1")
    none = build_messages(
        ticket, {}, evidence, experience_hints=None,
        schema_profile="expansion-v1")
    assert base == empty == none
    assert base[0]["content"] == system_prompt_for_profile("expansion-v1")
    assert "Retrieved experience hints" not in base[0]["content"]
    assert "Retrieved experience hints" not in base[1]["content"]


def test_hkdf_requires_visible_encryption_consumer_for_at_rest_usage():
    ticket = _expansion_ticket(
        file="src/kdf.py", line=3, difficulty="L1_Direct", subtype=None,
    )
    direct = EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="HKDF data-key derivation",
        file_path="src/kdf.py", start_line=1, end_line=5,
        raw_code=(
            "def derive_data_encryption_key(key):\n"
            "    return hkdf.deriveKey(key, info=b'data_encryption_key')\n"
        ),
        source_tool="preview", supports=[],
    )
    decision = resolve_usage_evidence(
        ticket, {"primitive": "HKDF"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.9)],
        [direct],
    )
    assert decision.status == "resolved"
    assert decision.value == "Data_At_Rest_Encryption"

    context_only = EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="HKDF derive only",
        file_path="src/kdf.py", start_line=1, end_line=5,
        raw_code="def derive(key):\n    return hkdf.deriveKey(key)\n",
        source_tool="preview", supports=[],
    )
    decision = resolve_usage_evidence(
        ticket, {"primitive": "HKDF"},
        [UsageCandidate("Data_At_Rest_Encryption", ["ev_0"], 0.9)],
        [context_only],
    )
    assert decision.status == "insufficient"
    assert decision.value is None


def test_expansion_password_api_is_direct_evidence():
    ticket = _expansion_ticket(
        file="src/passwords.py", line=2, difficulty="L1_Direct", subtype=None,
    )
    evidence = EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="Argon2id hash",
        file_path="src/passwords.py", start_line=1, end_line=4,
        raw_code=(
            "def hash_password(password, salt):\n"
            "    return argon2.low_level.hash_secret(password, salt, type=Type.ID)\n"
        ),
        source_tool="preview", supports=[],
    )
    decision = resolve_usage_evidence(
        ticket, {"primitive": "Argon2"},
        [UsageCandidate("Password_Hashing", ["ev_0"], 0.9)],
        [evidence],
    )
    assert decision.status == "resolved"
    assert decision.value == "Password_Hashing"


def test_capability_probe_is_direct_only_when_expansion_profile_enabled():
    ticket = _expansion_ticket(
        file="src/CapabilityProbe.java", line=3,
        difficulty="L4_Hard_Negative", subtype="CAPABILITY_PROBE",
    )
    evidence = EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="provider capability check",
        file_path="src/CapabilityProbe.java", start_line=1, end_line=8,
        raw_code=(
            "public static boolean isSupported() {\n"
            "  try { KeyFactory.getInstance(ALG, provider); return true; }\n"
            "  catch (GeneralSecurityException e) { return false; }\n"
            "}\n"
        ),
        source_tool="preview", supports=[],
    )
    candidate = [UsageCandidate("Capability_Probe", ["ev_0"], 0.9)]
    expansion = resolve_usage_evidence(
        ticket, {"primitive": "Hybrid"}, candidate, [evidence],
        enable_capability_probe=True,
    )
    assert expansion.status == "resolved"
    assert expansion.value == "Capability_Probe"

    legacy = resolve_usage_evidence(
        ticket, {"primitive": "Hybrid"}, candidate, [evidence],
    )
    assert legacy.status == "insufficient"
    assert legacy.value is None


def test_s0_expansion_capability_probe_overrides_l4_test_vector_rule(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "CapabilityProbe.java").write_text(
        "class CapabilityProbe {\n"
        "  static boolean isSupported() {\n"
        "    try { KeyFactory.getInstance(ALG, provider); return true; }\n"
        "    catch (GeneralSecurityException e) { return false; }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-expansion-capability",
        "repo_id": "demo",
        "file": "src/CapabilityProbe.java",
        "line": 3,
        "language": "java",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "CAPABILITY_PROBE",
        "candidate": {
            "primitive": "Hybrid",
            "call": "KeyFactory.getInstance",
            "unresolved_slots": [],
            "literal_params": {},
        },
    }
    response = json.dumps({
        "fact": {"primitive": "Hybrid", "mode": "MLDSA44-Ed25519-SHA512",
                 "curve": None, "key_size": None},
        "usage_candidates": [{
            "usage": "Capability_Probe", "evidence_ids": ["ev_0"],
            "confidence": 0.9,
        }],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response]),
        usage_resolver="evidence_v2", max_usage_gaps=0,
        schema_profile="expansion-v1",
    )
    assert result.status == "accepted"
    assert result.resolution_status() == "resolved"
    assert result.fact["usage"] == "Capability_Probe"
    assert result.fact["usage"] != "Test_Vector"


def test_capability_probe_l4_uses_subtype_specific_l4_fp():
    ticket = {
        "ticket_id": "T-capability-score",
        "repo_id": "demo",
        "file": "src/CapabilityProbe.java",
        "line": 3,
        "language": "java",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "CAPABILITY_PROBE",
    }
    label = {
        "fact_status": "Complete", "primitive": "AES",
        "mode_or_curve": "GCM", "key_size": 256,
        "usage_context": "Capability_Probe",
    }
    correct = {
        "resolution_status": "resolved",
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256,
                 "usage": "Capability_Probe"},
    }
    wrong = {
        "resolution_status": "resolved",
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256,
                 "usage": "Test_Vector"},
    }
    assert score_row(correct, ticket, label)["l4_fp"] == 0
    assert score_row(correct, ticket, label)["joint_ok"] is True
    assert score_row(wrong, ticket, label)["l4_fp"] == 1


def test_crypto_fix_post_verifier_threads_schema_profile(monkeypatch):
    ticket = _expansion_ticket()
    evidence = EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="argon2id call",
        file_path=ticket["file"], start_line=1, end_line=5,
        raw_code='argon2.hash_secret(password, salt, type=Type.ID)',
        source_tool="preview", supports=["primitive", "mode"],
    )
    row = {
        "ticket_id": ticket["ticket_id"],
        "status": "accepted",
        "resolution_status": "resolved",
        "fact": {"primitive": "Argon2", "mode": "Argon2id",
                 "curve": None, "key_size": None},
        "crypto_fact": {"primitive": "Argon2", "mode": "Argon2id",
                        "curve": None, "key_size": None},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "evidence": [evidence.to_dict()],
        "gaps": [],
    }

    def fake_apply_crypto_fix(current, *_args, **_kwargs):
        fixed = dict(current)
        fixed["crypto_fix_audit"] = {"corrections": [{"rule": "test"}]}
        return fixed

    monkeypatch.setattr(crypto_fix, "apply_crypto_fix", fake_apply_crypto_fix)
    out = crypto_fix.finalize_result_with_crypto_fix(
        row, ticket, None, schema_profile="expansion-v1",
    )
    assert out["fact"]["primitive"] == "Argon2"
    assert out["fact"]["mode"] == "Argon2id"
    assert out["resolution_status"] == "resolved"
