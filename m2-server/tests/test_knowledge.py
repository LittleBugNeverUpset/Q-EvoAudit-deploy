import json
from pathlib import Path

from m2agent.knowledge import KnowledgeBase, KnowledgeEvidence, verify_knowledge_evidence
from m2agent.models import DummyModel
from m2agent.s0 import (
    EvidenceUnit, build_messages, run_s0, validate_crypto_fact,
)
from m2agent.tools import ToolError, Toolbox
from m2agent.usage_policy import knowledge_usage_candidates, resolve_usage

KB_PATH = Path(__file__).resolve().parents[1] / "data" / "knowledge" / "crypto_kb_v1.jsonl"


def _kb():
    return KnowledgeBase(KB_PATH)


def _repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text(
        "class A {\n"
        "  void f() throws Exception {\n"
        '    Cipher.getInstance("AES/GCM/NoPadding");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


def _ticket():
    return {
        "ticket_id": "T-2026-999999",
        "repo_id": "demo",
        "file": "src/A.java",
        "line": 3,
        "language": "java",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "AES",
            "call": "Cipher.getInstance",
            "unresolved_slots": [],
            "literal_params": {},
        },
    }


def test_kb_v1_loads_and_all_entries_verify():
    kb = _kb()
    assert len(kb) >= 100
    bad = []
    for entry in kb.entries:
        result = kb.verify_entry(entry)
        if not result.passed:
            bad.append((entry["kb_id"], result.reason))
    assert bad == []
    assert kb.validate_all() == []
    assert kb.get("kb_v1_jca_aes_gcm_nopadding") is not None


def test_lookup_respects_token_boundaries():
    kb = _kb()
    ecdsa_hits = kb.lookup("ECDSA sign", context={"context": "ECDSA signature"}, top_k=5)
    assert all(h.kb_id != "kb_v1_std_dsa" for h in ecdsa_hits)

    dsa_hits = kb.lookup("DSA", top_k=3)
    assert any(h.kb_id == "kb_v1_std_dsa" for h in dsa_hits)

    siv_hits = kb.lookup(
        "cryptography AESGCMSIV",
        context={"calls": ["AESGCMSIV"], "imports": ["cryptography"]},
        top_k=5,
    )
    assert siv_hits and siv_hits[0].kb_id == "kb_v1_pyca_aesgcmsiv"
    assert all(h.kb_id != "kb_v1_pyca_aesgcm" for h in siv_hits)


def test_legacy_lookup_with_primitive_seed_still_uses_context():
    kb = _kb()
    hits = kb.lookup(
        "Cipher.getInstance",
        context={"calls": ["Cipher.getInstance"], "context": "AES/GCM/NoPadding",
                 "primitive_seed": "AES"},
        top_k=3,
    )
    assert hits and hits[0].kb_id == "kb_v1_jca_aes_gcm_nopadding"
    evp = kb.lookup("EVP_aes_256_cbc", context={"context": "OpenSSL EVP_aes_256_cbc()"},
                    top_k=3)
    assert evp and evp[0].kb_id == "kb_v1_openssl_aes256cbc"


def test_kb_v2_loads_and_verifies():
    kb_v2_path = Path(__file__).resolve().parents[1] / "data" / "knowledge" / "crypto_kb_v2.jsonl"
    kb = KnowledgeBase(kb_v2_path)
    assert len(kb) == 244
    bad = []
    for entry in kb.entries:
        result = kb.verify_entry(entry)
        if not result.passed:
            bad.append((entry["kb_id"], result.reason))
    assert bad == []
    hits = kb.lookup(
        "Cipher.getInstance",
        context={"calls": ["Cipher.getInstance"], "context": "AES/GCM/NoPadding",
                 "literal_tokens": ["AES/GCM/NoPadding"],
                 "local_context": "Cipher.getInstance(\"AES/GCM/NoPadding\")",
                 "primitive_seed": "AES"},
        top_k=1,
    )
    assert hits and hits[0].kb_id == "kb_v1_jca_aes_gcm_nopadding"


def test_lookup_exact_api_returns_verified_knowledge_evidence():
    kb = _kb()
    hits = kb.lookup(
        "Cipher.getInstance AES/GCM/NoPadding",
        context={"calls": ["Cipher.getInstance"], "context": "AES/GCM/NoPadding"},
        top_k=3,
    )
    assert hits
    top = hits[0]
    assert top.kb_id == "kb_v1_jca_aes_gcm_nopadding"
    assert top.kind == "knowledge"
    assert top.assertions["primitive"] == "AES"
    assert top.assertions["mode"] == "GCM"
    assert set(top.supports) == {"primitive", "mode"}
    assert top.verified is True
    assert top.evidence_id == "ev_kb_1"
    payload = top.to_dict()
    assert payload["kind"] == "knowledge"
    assert payload["quote"]
    prompt = top.to_prompt_dict()
    assert prompt["kind"] == "knowledge"
    assert "raw_code" not in prompt


def test_lookup_kind_filter_and_top_k():
    kb = _kb()
    hits = kb.lookup("ES256", kind="api", top_k=2)
    assert hits and hits[0].kb_id == "kb_v1_jwa_es256"
    assert hits[0].assertions["curve"] == "P-256"
    assert hits[0].assertions["primitive"] == "ECDSA"

    params = kb.lookup("ML-KEM-768", kind="parameter", top_k=1)
    assert params and params[0].kb_id == "kb_v1_ml_kem_768"
    assert params[0].assertions.get("supports") == []
    assert params[0].constraints.get("allowed_modes") == ["ML-KEM-768"]

    two = kb.lookup("SHA-256", top_k=2)
    # R3 dedupe: bc/std entries with identical assertions collapse to one.
    assert len(two) == 1
    assert two[0].assertions.get("primitive") == "SHA-256"


def test_build_ticket_query_is_ticket_anchored():
    from m2agent.knowledge import build_ticket_query
    from m2agent.s0 import seed_fact

    ticket = {
        "ticket_id": "T-test", "file": "src/A.java", "line": 100,
        "candidate": {
            "primitive": "AES", "call": "Cipher.getInstance",
            "unresolved_slots": [], "literal_params": {"transformation": "AES/GCM/NoPadding"},
        },
    }
    preview = "\n".join([
        "src/A.java:75-125",
        *[f"{n:>3} | {'AES/GCM/NoPadding' if n == 100 else 'unrelated line'}"
          for n in range(75, 126)],
    ])
    map_context = {
        "imports": ["import javax.crypto.Cipher;", "import java.util.List;",
                    "import other.irrelevant.Thing;"],
        "classes": ["A"], "enclosing_scope": "f",
    }
    q = build_ticket_query(ticket, preview, map_context, seed_fact(ticket), radius=5)
    assert q.calls == ["Cipher.getInstance"]
    assert "AES/GCM/NoPadding" in q.literal_tokens
    assert q.primitive_seed == "AES"
    assert q.line == 100 and "AES/GCM/NoPadding" in q.line_content
    assert "100: AES/GCM/NoPadding" in q.local_context
    assert "75: unrelated line" not in q.local_context
    assert any("javax.crypto.Cipher" in line for line in q.imports)
    assert all("Thing" not in line for line in q.imports)


def test_lookup_consistency_filter_and_literal_gating():
    kb = _kb()
    # Seed primitive DH must filter a DSA KB entry matched by literal "DSA".
    hits = kb.lookup(context={
        "calls": ["KeyPairGenerator.getInstance"],
        "literal_tokens": ["DSA"],
        "local_context": "DSA public key",
        "primitive_seed": "DH",
    }, top_k=3)
    assert all(h.kb_id != "kb_v1_std_dsa" for h in hits)

    # Literal HmacSHA256 must not pull sibling HmacSHA384/512 entries from the
    # surrounding ±5-line block.
    hits = kb.lookup(context={
        "calls": ["SecretKeySpec"],
        "literal_tokens": ["HmacSHA256"],
        "local_context": 'return new SecretKeySpec(bytes, "HmacSHA384");\n'
                         'return new SecretKeySpec(bytes, "HmacSHA256");',
        "primitive_seed": "HMAC",
    }, top_k=3)
    assert all(h.kb_id not in {"kb_v1_std_hmacsha384", "kb_v1_std_hmacsha512"}
               for h in hits)


def test_knowledge_verifier_rejects_tampering():
    kb = _kb()
    good = kb.lookup("ES256", top_k=1)[0]
    assert kb.verify_evidence(good).passed

    tampered_quote = good.to_dict()
    tampered_quote["quote"] = "this is not in the snapshot"
    res = kb.verify_evidence(KnowledgeEvidence.from_dict(tampered_quote))
    assert not res.passed
    assert any(c.name == "quote_exact_span" and not c.passed for c in res.checks)

    bad_assertion = good.to_dict()
    bad_assertion["assertions"]["mode"] = "GCM"  # supports has no mode
    res = kb.verify_evidence(KnowledgeEvidence.from_dict(bad_assertion))
    assert not res.passed
    assert any(c.name == "assertions_supported" and not c.passed for c in res.checks)

    bad_constraint = good.to_dict()
    bad_constraint["constraints"]["do_not_assert"] = ["primitive"]
    res = kb.verify_evidence(KnowledgeEvidence.from_dict(bad_constraint))
    assert not res.passed
    assert any(c.name == "do_not_assert_no_conflict" and not c.passed for c in res.checks)

    missing = good.to_dict()
    missing["kb_id"] = "kb_v1_does_not_exist"
    res = kb.verify_evidence(KnowledgeEvidence.from_dict(missing))
    assert not res.passed
    assert any(c.name == "kb_entry_exists" and not c.passed for c in res.checks)

    mismatch = good.to_dict()
    mismatch["assertions"]["curve"] = "P-384"  # valid shape, but differs from KB entry
    res = kb.verify_evidence(KnowledgeEvidence.from_dict(mismatch))
    assert not res.passed
    assert any(c.name == "matches_kb_entry" and not c.passed for c in res.checks)


def test_toolbox_lookup_knowledge_tool(tmp_path):
    kb = _kb()
    box = Toolbox(tmp_path, knowledge_base=kb)
    raw = box.call("lookup_knowledge", {"query": "ES256", "top_k": 1})
    payload = json.loads(raw)
    assert payload[0]["kb_id"] == "kb_v1_jwa_es256"
    assert payload[0]["kind"] == "knowledge"
    assert len(box.calls) == 1

    no_kb = Toolbox(tmp_path)
    try:
        no_kb.call("lookup_knowledge", {"query": "ES256"})
    except ToolError as exc:
        assert "knowledge base not configured" in str(exc)
    else:
        raise AssertionError("lookup_knowledge without KB should raise ToolError")


def test_s0_injects_knowledge_evidence_and_prompt_rules(tmp_path):
    kb = _kb()
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "usage_candidates": [],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([response]),
                    knowledge_base=kb, knowledge_top_k=2)
    assert result.status == "accepted"
    knowledge = result.knowledge_hints
    assert knowledge and knowledge[0].kb_id == "kb_v1_jca_aes_gcm_nopadding"
    assert all(e.verified for e in knowledge)
    assert not any(getattr(e, "kind", "") == "knowledge" for e in result.evidence)
    row = result.to_dict()
    assert row["knowledge_hints"][0]["kind"] == "knowledge"
    assert all(e.get("kind") != "knowledge" for e in row["evidence"])
    from m2agent.s0_cli import _kb_hit_count
    assert _kb_hit_count(result) == len(result.knowledge_hints) == 1

    messages = build_messages(
        _ticket(), {"imports": [], "classes": []}, result.evidence,
        seed={}, knowledge_enabled=True, knowledge_hints=result.knowledge_hints)
    assert "Knowledge evidence rules" in messages[0]["content"]
    assert "Source evidence:" in messages[1]["content"]
    assert "Knowledge hints" in messages[1]["content"]
    assert "kb_v1_jca_aes_gcm_nopadding" in messages[1]["content"]
    plain = build_messages(_ticket(), {"imports": [], "classes": []}, result.evidence, seed={})
    assert "Knowledge evidence rules" not in plain[0]["content"]
    assert "Knowledge hints" not in plain[1]["content"]
    empty_kb = build_messages(
        _ticket(), {"imports": [], "classes": []}, result.evidence,
        seed={}, knowledge_enabled=True, knowledge_hints=[])
    assert empty_kb == plain


def test_knowledge_cannot_support_crypto_fact_fields(tmp_path):
    kb = _kb()
    ke = kb.lookup("ES256", top_k=1)[0]
    ev0 = EvidenceUnit("ev_0", "local", "window", "A.java", 1, 1,
                       "x", "preview", supports=["primitive", "mode", "key_size"],
                       confidence=0.4)
    fact, filtered, gaps, _ = validate_crypto_fact(
        {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        {"primitive": [ke.evidence_id], "mode": ["ev_0"], "key_size": ["ev_0"]},
        {"ev_0": ev0, ke.evidence_id: ke},
    )
    assert "primitive" not in filtered
    assert any(g.field == "primitive" for g in gaps)

    fact, filtered, gaps, _ = validate_crypto_fact(
        {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        {"primitive": ["ev_0", ke.evidence_id], "mode": ["ev_0"],
         "key_size": ["ev_0"]},
        {"ev_0": ev0, ke.evidence_id: ke},
    )
    assert filtered["primitive"] == ["ev_0"]
    assert not any(g.field == "primitive" for g in gaps)


def test_unknown_primitive_not_backed_by_knowledge(tmp_path):
    kb = _kb()
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "UNKNOWN", "mode": None, "curve": None, "key_size": None},
        "field_evidence": {"primitive": ["ev_kb_1"]},
        "gaps": [],
    })
    result = run_s0(
        _ticket(), repo,
        DummyModel([response, json.dumps({"resolution": "Abstain",
                                          "abstain_reason": "done"})]),
        knowledge_base=kb, knowledge_top_k=1,
    )
    assert result.status == "abstain"
    assert result.fact.get("primitive") == "UNKNOWN"


def test_s0_knowledge_tool_gap_can_add_knowledge_evidence(tmp_path):
    kb = _kb()
    repo = _repo(tmp_path)
    first = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [{"field": "mode", "gap_type": "semantic_lookup",
                  "why": "check transformation semantics",
                  "tool": "lookup_knowledge",
                  "args": {"query": "ES256", "top_k": 1}}],
    })
    second = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([first, second]),
                    knowledge_base=kb, knowledge_top_k=0,
                    max_tasks_per_round=2)
    assert result.status == "accepted"
    assert result.tool_calls == 1
    assert any(getattr(e, "kind", "") == "knowledge"
               and getattr(e, "kb_id", "") == "kb_v1_jwa_es256"
               for e in result.knowledge_hints)
    assert not any(getattr(e, "kind", "") == "knowledge" for e in result.evidence)


def test_s0_heals_knowledge_only_crypto_citations(tmp_path):
    kb = _kb()
    repo = _repo(tmp_path)
    first = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "field_evidence": {"primitive": ["ev_kb_1"], "mode": ["ev_kb_1"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    second = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "field_evidence": {"primitive": ["ev_2"], "mode": ["ev_3"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        _ticket(), repo, DummyModel([first, second]),
        knowledge_base=kb, knowledge_top_k=1,
        max_tasks_per_round=2,
    )
    assert result.status == "accepted"
    assert result.field_evidence["primitive"] == ["ev_2"]
    assert result.field_evidence["mode"] == ["ev_3"]
    assert set(result.knowledge_audit["knowledge_only_citations"]) == {"primitive", "mode"}
    assert set(result.knowledge_audit["healed_gaps"]) == {"primitive", "mode"}
    assert all(e.source_tool == "inspect_code_window" for e in result.evidence[2:])


def test_resolve_usage_from_knowledge_token_signing():
    kb = _kb()
    ke = kb.lookup("EdDSA JWS", context={"context": "RFC 8037 EdDSA JWS"}, top_k=1)[0]
    assert ke.kb_id == "kb_v1_rfc8037_eddsa"
    cands = knowledge_usage_candidates([ke])
    assert cands[0].usage == "Token_Signing"
    assert cands[0].evidence_ids == [ke.evidence_id]

    ticket = {
        "ticket_id": "T-2026-999999", "file": "src/alg.py", "line": 1,
        "difficulty": "L1_Direct", "l4_subtype": None,
        "candidate": {"primitive": "Ed25519", "call": "eddsa_sign",
                      "unresolved_slots": [], "literal_params": {}},
    }
    source_ev = [{
        "evidence_id": "ev_0", "kind": "local", "source_tool": "preview",
        "summary": "alg selection", "file_path": "src/alg.py",
        "raw_code": 'algorithm = "EdDSA"',
    }]
    out = resolve_usage(ticket, {"primitive": "Ed25519"}, [], source_ev,
                        knowledge_evidence=[ke])
    assert out.value == "Token_Signing"
    assert out.method == "knowledge"
    assert out.rule == "kb_token_signing"
    assert out.evidence_ids == [ke.evidence_id]


def test_r5_kb_token_signing_requires_explicit_protocol_context():
    kb = _kb()
    ke = kb.lookup("EdDSA JWS", context={"context": "RFC 8037 EdDSA JWS"}, top_k=1)[0]
    assert ke.kb_id == "kb_v1_rfc8037_eddsa"

    # T-2026-280003: generic Ed25519 signing must not become Token_Signing.
    ticket = {
        "ticket_id": "T-2026-280003",
        "file": "src/pqblocks_jose/optimized/liboqs_backend.py", "line": 364,
        "difficulty": "L2_Wrapper", "l4_subtype": None,
        "candidate": {
            "primitive": "Ed25519",
            "call": "_ed25519.Ed25519PrivateKey.from_private_bytes(sk[:32]).sign",
            "unresolved_slots": [], "literal_params": {},
        },
    }
    out = resolve_usage(ticket, {"primitive": "Ed25519"}, [], [],
                        knowledge_evidence=[ke])
    assert out.value == "Authentication_Signature"
    assert out.rule != "kb_token_signing"

    # T-2026-280004: X25519 key exchange must stay Key_Exchange.
    ticket = {
        "ticket_id": "T-2026-280004",
        "file": "src/pqblocks_jose/optimized/liboqs_backend.py", "line": 335,
        "difficulty": "L2_Wrapper", "l4_subtype": None,
        "candidate": {
            "primitive": "X25519",
            "call": "_x25519.X25519PrivateKey.from_private_bytes(sk).exchange",
            "unresolved_slots": [], "literal_params": {},
        },
    }
    out = resolve_usage(ticket, {"primitive": "X25519"}, [], [],
                        knowledge_evidence=[ke])
    assert out.value == "Key_Exchange"
    assert out.rule == "kem_or_dh"

    # T-2026-160007: generic EdDSA signing wrapper must not become Token_Signing.
    ticket = {
        "ticket_id": "T-2026-160007",
        "file": "jwskate/jwa/signature/eddsa.py", "line": 35,
        "difficulty": "L2_Wrapper", "l4_subtype": None,
        "candidate": {
            "primitive": "Ed25519",
            "call": "ed25519.Ed25519PrivateKey.generate",
            "unresolved_slots": [], "literal_params": {},
        },
    }
    source_ev = [{
        "evidence_id": "ev_0", "kind": "local", "source_tool": "preview",
        "summary": "sign method", "file_path": "jwskate/jwa/signature/eddsa.py",
        "raw_code": "def sign(self, data: bytes) -> bytes: ...",
    }]
    out = resolve_usage(ticket, {"primitive": "Ed25519"}, [], source_ev,
                        knowledge_evidence=[ke])
    assert out.value == "Authentication_Signature"
    assert out.rule != "kb_token_signing"


def test_resolve_usage_knowledge_fallback_after_policy():
    kb = _kb()
    ke = kb.lookup("RFC 6979 deterministic signature",
                   context={"context": "RFC 6979 deterministic DSA/ECDSA"},
                   top_k=1)[0]
    assert ke.kb_id == "kb_v1_rfc6979_deterministic"
    ticket = {
        "ticket_id": "T-2026-999999", "file": "src/foo.py", "line": 1,
        "difficulty": "L1_Direct", "l4_subtype": None,
        "candidate": {"primitive": "HMAC", "call": "hmac_sign",
                      "unresolved_slots": [], "literal_params": {}},
    }
    out = resolve_usage(ticket, {"primitive": "HMAC"}, [], [ke],
                        knowledge_evidence=[ke])
    assert out.value == "Authentication_Signature"
    assert out.method == "knowledge"
    assert out.rule == "kb_usage"
    assert out.evidence_ids == [ke.evidence_id]
