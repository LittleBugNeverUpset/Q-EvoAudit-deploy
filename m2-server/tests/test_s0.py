import json
from pathlib import Path

from m2agent.models import DummyModel
from m2agent.s0 import RepoMap, run_s0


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
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "app.yaml").write_text("crypto:\n  key_size: 256\n", encoding="utf-8")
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
        "candidate": {"primitive": "AES", "call": "Cipher.getInstance",
                      "unresolved_slots": ["usage"], "literal_params": {}},
    }


def _resp1():
    return json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": None,
                 "usage": "Data_At_Rest_Encryption"},
        "usage_candidates": [{"usage": "Data_At_Rest_Encryption",
                              "evidence_ids": ["ev_0"], "confidence": 0.5}],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value",
                  "why": "key size not in window", "tool": "lookup_config",
                  "args": {"key_pattern": "key_size|bits"}}],
    })


def _resp2():
    return json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256,
                 "usage": "Data_At_Rest_Encryption"},
        "usage_candidates": [{"usage": "Data_At_Rest_Encryption",
                              "evidence_ids": ["ev_2"], "confidence": 0.8}],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_2"]},
        "gaps": [],
    })


def test_s0_accepts_after_gap_closure(tmp_path):
    repo = _repo(tmp_path)
    result = run_s0(_ticket(), repo, DummyModel([_resp1(), _resp2()]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Unknown"
    assert result.usage_resolution is not None
    assert result.usage_resolution.method == "unknown"
    assert result.usage_candidates[0].usage == "Data_At_Rest_Encryption"
    assert result.rounds == 2
    assert result.tool_calls == 1
    assert any(unit.source_tool == "lookup_config" for unit in result.evidence)
    assert result.evidence[-1].supports == ["key_size"]


def test_forced_diagnostic_trace_symbol_prepends_source_definition(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "call.py").write_text(
        "def use():\n    return jwt.encode(claims, key)\n", encoding="utf-8")
    (repo / "lib.py").write_text(
        'def encode(claims, key, algorithm="HS256"):\n    return "token"\n',
        encoding="utf-8")
    ticket = {
        "ticket_id": "T-2026-999998",
        "repo_id": "demo",
        "file": "src/call.py",
        "line": 2,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "UNKNOWN", "call": "jwt.encode",
            "unresolved_slots": ["algorithm"], "literal_params": {},
        },
    }
    response = json.dumps({
        "fact": {"primitive": "HMAC", "mode": "HMAC-SHA256"},
        "field_evidence": {"primitive": ["ev_2"], "mode": ["ev_2"]},
        "gaps": [], "confidence": 0.9,
    })
    result = run_s0(
        ticket, repo, DummyModel([response]),
        max_rounds=1, max_tool_calls=2,
        forced_diagnostic_tool="trace_symbol_def",
    )
    assert result.status == "accepted"
    assert result.diagnostic_audit["enabled"] is True
    assert result.diagnostic_audit["executed"] is True
    assert result.diagnostic_audit["tool"] == "trace_symbol_def"
    assert result.diagnostic_audit["evidence_id"] == "ev_2"
    assert result.tool_calls == 1
    unit = result.evidence[-1]
    assert unit.evidence_id == "ev_2"
    assert unit.kind == "diagnostic"
    assert unit.file_path == "lib.py"
    assert "HS256" in unit.raw_code


def test_pre_abstain_tool_route_runs_once_and_enables_resynthesis(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "call.py").write_text(
        "def use():\n    return jwt.encode(claims, key)\n", encoding="utf-8")
    (repo / "lib.py").write_text(
        'def encode(claims, key, algorithm="HS256"):\n    return "token"\n',
        encoding="utf-8")
    ticket = {
        "ticket_id": "T-2026-999997",
        "repo_id": "demo",
        "file": "src/call.py",
        "line": 2,
        "language": "python",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "TEST_CODE",
        "candidate": {
            "primitive": "UNKNOWN", "call": "jwt.encode",
            "unresolved_slots": ["algorithm"], "literal_params": {},
        },
    }
    from m2agent.experience import make_asset, retrieve_assets, ticket_features

    asset = make_asset(
        asset_type="tool_route",
        title="Trace encode definition before abstaining",
        when={"language": "python", "call_family": "jwt.encode", "l4": True},
        action={
            "tool": "trace_symbol_def",
            "when_gap": "primitive",
            "expected_support": ["primitive", "mode"],
            "allow_pre_abstain": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}",
                "from_file": "{ticket.file}",
            },
        },
        status="kept",
    )
    hints = retrieve_assets([asset], ticket_features(ticket), top_k=1)
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "algorithm missing"})
    final = json.dumps({
        "fact": {"primitive": "HMAC", "mode": "HMAC-SHA256"},
        "field_evidence": {"primitive": ["ev_2"], "mode": ["ev_2"]},
        "gaps": [], "confidence": 0.9,
    })
    result = run_s0(
        ticket, repo, DummyModel([abstain, final]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
    )
    assert result.status == "accepted"
    assert result.rounds == 2
    assert result.tool_calls == 1
    assert result.experience_audit["delivery"] == "system_checklist"
    routes = result.experience_audit["routes_applied"]
    assert routes == [{
        "asset_id": asset["asset_id"],
        "gap_field": "primitive",
        "tool": "trace_symbol_def",
        "phase": "pre_abstain",
        "round": 1,
    }]
    unit = result.evidence[-1]
    assert unit.evidence_id == "ev_2"
    assert unit.supports == ["primitive", "mode"]
    assert unit.file_path == "lib.py"
    assert "HS256" in unit.raw_code


def test_pre_resolution_tool_route_runs_when_optional_field_is_null(tmp_path):
    repo = tmp_path
    (repo / "tests").mkdir()
    (repo / "tests" / "test_jwt.py").write_text(
        "import jwt\n\n"
        "def key():\n"
        '    return "secret"\n\n'
        "def test_case():\n"
        "    jwt.encode(claims, key())\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-2026-999996",
        "repo_id": "demo",
        "file": "tests/test_jwt.py",
        "line": 7,
        "language": "python",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "TEST_CODE",
        "candidate": {
            "primitive": "HMAC", "call": "jwt.encode",
            "unresolved_slots": ["key_size"], "literal_params": {},
        },
    }
    from m2agent.experience import make_asset, retrieve_assets, ticket_features

    asset = make_asset(
        asset_type="tool_route",
        title="Grep key fixture before resolving null key_size",
        when={
            "language": "python", "call_family": "jwt.encode",
            "l4": True, "primitive_hint": {"in": ["unknown", "hmac"]},
        },
        action={
            "tool": "grep_repo",
            "when_gap": ["primitive", "key_size"],
            "expected_support": ["primitive", "mode", "key_size"],
            "allow_pre_resolution": True,
            "args_template": {"pattern": "def key|return \"", "max_hits": 5},
        },
        status="candidate",
    )
    hints = retrieve_assets([asset], ticket_features(ticket), top_k=1,
                            statuses=("candidate",))
    first = json.dumps({
        "fact": {"primitive": "HMAC", "mode": "HMAC-SHA256",
                 "curve": None, "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "usage_candidates": [{"usage": "Test_Vector",
                              "evidence_ids": ["ev_0"], "confidence": 1.0}],
        "gaps": [],
    })
    final = json.dumps({
        "fact": {"primitive": "HMAC", "mode": "HMAC-SHA256",
                 "curve": None, "key_size": 48, "usage": "Test_Vector"},
        "field_evidence": {
            "primitive": ["ev_0"], "mode": ["ev_0"], "key_size": ["ev_2"],
        },
        "usage_candidates": [{"usage": "Test_Vector",
                              "evidence_ids": ["ev_0"], "confidence": 1.0}],
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([first, final]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
    )
    assert result.status == "accepted"
    assert result.rounds == 2
    assert result.tool_calls == 1
    assert result.fact["key_size"] == 48
    assert result.experience_audit["routes_applied"] == [{
        "asset_id": asset["asset_id"],
        "gap_field": "key_size",
        "tool": "grep_repo",
        "phase": "pre_resolution",
        "round": 1,
    }]
    assert result.evidence[-1].source_tool == "grep_repo"
    assert 'return "secret"' in result.evidence[-1].raw_code


def test_pre_resolution_skips_optional_hmac_mode_without_unresolved_slot(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_text(
        "import hmac\nhmac.new(secret, msg, digestmod='sha256')\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-2026-999994",
        "repo_id": "demo",
        "file": "src/a.py",
        "line": 2,
        "language": "python",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "candidate": {
            "primitive": "HMAC", "call": "hmac.new",
            "unresolved_slots": [], "literal_params": {},
        },
    }
    from m2agent.experience import make_asset, retrieve_assets, ticket_features

    asset = make_asset(
        asset_type="tool_route",
        title="Optional mode route",
        when={"language": "python", "call_family": "hmac.new",
              "primitive_hint": "hmac"},
        action={
            "tool": "grep_repo", "when_gap": "mode",
            "expected_support": ["mode"],
            "allow_pre_resolution": True,
            "args_template": {"pattern": "digestmod", "max_hits": 5},
        },
        status="candidate",
    )
    hints = retrieve_assets(
        [asset], ticket_features(ticket), top_k=1, statuses=("candidate",))
    assert hints
    response = json.dumps({
        "fact": {"primitive": "HMAC", "mode": None, "curve": None,
                 "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {"primitive": ["ev_0"]},
        "usage_candidates": [{"usage": "Test_Vector",
                              "evidence_ids": ["ev_0"], "confidence": 1.0}],
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
    )
    assert result.tool_calls == 0
    assert not any(
        item.get("phase") == "pre_resolution"
        for item in result.experience_audit.get("routes_applied") or []
    )


def test_pre_resolution_tool_route_runs_for_unknown_usage(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  void f() {\n"
        "    KeyPairGenerator k = KeyPairGenerator.getInstance(\"ML-KEM\");\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-2026-999997",
        "repo_id": "demo",
        "file": "src/A.java",
        "line": 3,
        "language": "java",
        "difficulty": "L1_Direct",
        "candidate": {
            "primitive": "ML-KEM", "call": "getInstance",
            "unresolved_slots": ["usage_role"], "literal_params": {},
        },
    }
    from m2agent.experience import make_asset, retrieve_assets, ticket_features

    asset = make_asset(
        asset_type="tool_route",
        title="Inspect callers for ML-KEM usage",
        when={
            "language": "java", "call_family": "getinstance",
            "primitive_hint": "ml-kem",
        },
        action={
            "tool": "find_calls",
            "when_gap": "usage",
            "expected_support": ["usage"],
            "allow_pre_resolution": True,
            "args_template": {"symbol": "{ticket.call}", "max_hits": 10},
        },
        status="candidate",
    )
    hints = retrieve_assets(
        [asset], ticket_features(ticket), top_k=1, statuses=("candidate",))
    assert hints
    response = json.dumps({
        "fact": {
            "primitive": "ML-KEM", "mode": "ML-KEM-768",
            "curve": None, "key_size": None,
        },
        "usage_candidates": [],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response, response]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
    )
    assert result.status == "accepted"
    assert result.tool_calls >= 1
    assert any(
        route.get("phase") == "pre_resolution"
        and route.get("gap_field") == "usage"
        and route.get("tool") == "find_calls"
        for route in result.experience_audit["routes_applied"]
    )


def test_s0_explicit_abstain_without_seed(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": None, "call": "x", "unresolved_slots": [],
                           "literal_params": {}}
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "dynamic usage"})
    result = run_s0(ticket, repo, DummyModel([abstain]))
    assert result.status == "abstain"
    assert result.reason == "dynamic usage"


def test_s0_abstains_when_no_new_evidence(tmp_path):
    repo = _repo(tmp_path)
    resp = json.dumps({
        "fact": {"primitive": "AES", "usage": "Unknown"},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "usage", "gap_type": "missing_caller",
                  "tool": "inspect_code_window",
                  "args": {"file": "missing.java", "line": 1}}],
    })
    result = run_s0(_ticket(), repo, DummyModel([resp]))
    assert result.status == "abstain"
    assert "no new evidence" in (result.reason or "")


def test_s0_invalid_json_abstains(tmp_path):
    repo = _repo(tmp_path)
    result = run_s0(_ticket(), repo, DummyModel(["not json"]))
    assert result.status == "abstain"
    assert "invalid JSON" in (result.reason or "")


def test_repo_map_java_scope_and_config(tmp_path):
    repo = _repo(tmp_path)
    mapping = RepoMap(repo)
    assert "class A" in mapping.classes_for("src/A.java")[0] or mapping.classes_for("src/A.java")[0] == "A"
    assert mapping.enclosing_scope("src/A.java", 3) == "f"
    assert any("key_size" in line for line in mapping.config_keys())


def test_repo_map_protocol_usage_context_for_auth_hash(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    path = repo / "src" / "Applet.java"
    path.write_text(
        "import javacard.security.MessageDigest;\n"
        "class Applet {\n"
        "  private final MessageDigest md;\n"
        "  Applet() {\n"
        "    md = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);\n"
        "  }\n"
        "  byte[] Sign(byte[] data) {\n"
        "    md.update(data);\n"
        "    return md.digest();\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    context = RepoMap(repo).protocol_usage_context("src/Applet.java", 5)
    assert context["hash_variable"] == "md"
    assert "Sign" in context["hash_usage_methods"]
    assert context["hash_auth_methods"] == ["Sign"]
    assert "javacard" in context["protocols"]


def test_repo_map_protocol_usage_context_rejects_generic_hash_helper(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Helper.java").write_text(
        "import javacard.security.MessageDigest;\n"
        "class Helper {\n"
        "  MessageDigest hashEngine;\n"
        "  void initialize() {\n"
        "    hashEngine = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);\n"
        "  }\n"
        "  void compute(byte[] data) {\n"
        "    hashEngine.update(data);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    context = RepoMap(repo).protocol_usage_context("src/Helper.java", 5)
    assert context["hash_usage_methods"] == ["compute"]
    assert context["hash_auth_methods"] == []


def test_normalize_fact_aliases_and_applicability():
    from m2agent.s0 import normalize_fact

    fact, errors = normalize_fact({
        "primitive": "HS256", "mode": "HMAC", "curve": "N/A",
        "key_size": 0, "usage": "signing",
    })
    assert fact["primitive"] == "HMAC"
    assert fact["mode"] is None
    assert fact["curve"] is None
    assert fact["key_size"] is None
    assert fact["usage"] is None
    assert errors  # usage invalid

    fact, errors = normalize_fact({
        "primitive": "ECDSA", "mode": "ECDSA", "curve": "SECP256R1",
        "key_size": 256, "usage": "Authentication_Signature",
    })
    assert fact["primitive"] == "ECDSA"
    assert fact["mode"] is None
    assert fact["curve"] == "P-256"
    assert fact["key_size"] is None
    assert errors == []


def test_s0_ignores_invalid_usage_candidate(tmp_path):
    repo = _repo(tmp_path)
    bad = json.dumps({
        "fact": {"primitive": "ECDSA", "mode": "ECDSA", "curve": "SECP256R1",
                 "key_size": 256, "usage": "signing"},
        "field_evidence": {"primitive": ["ev_0"], "curve": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([bad]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Unknown"
    assert result.usage_candidates == []


def test_seed_fact_and_hmac_applicability():
    from m2agent.s0 import plan_required_gaps, seed_fact

    ticket = _ticket()
    ticket["candidate"] = {
        "primitive": "UNKNOWN", "call": "Cipher.getInstance",
        "unresolved_slots": [],
        "literal_params": {"transformation": "AES/GCM/NoPadding", "bits": 256},
    }
    seed = seed_fact(ticket)
    assert seed["primitive"] == "AES"
    assert seed["mode"] == "GCM"
    assert seed["key_size"] == 256

    hmac_fact = {"primitive": "HMAC", "mode": None, "curve": None,
                 "key_size": None, "usage": "Authentication_Signature"}
    assert plan_required_gaps(hmac_fact, ticket) == []


def test_s0_accepts_hmac_without_key_size(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "HMAC", "call": "hmac.new",
                           "unresolved_slots": ["digestmod"], "literal_params": {}}
    response = json.dumps({
        "fact": {"primitive": "HMAC", "mode": None, "curve": None,
                 "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {"primitive": ["ev_0"], "usage": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.fact["primitive"] == "HMAC"


def test_s0_challenges_one_premature_abstain(tmp_path):
    repo = _repo(tmp_path)
    first = json.dumps({"resolution": "Abstain", "abstain_reason": "not enough"})
    second = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256,
                 "usage": "Data_At_Rest_Encryption"},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"], "usage": ["ev_2"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([first, second]))
    assert result.status == "accepted"
    assert result.rounds == 2
    assert result.tool_calls >= 1


def test_s0_forces_l4_usage_to_test_vector(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["difficulty"] = "L4_Hard_Negative"
    ticket["l4_subtype"] = "TEST_CODE"
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None,
                 "key_size": 256, "usage": "Data_At_Rest_Encryption"},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"], "usage": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Test_Vector"
    assert result.usage_resolution is not None
    assert result.usage_resolution.method == "test_rule"
    assert result.usage_candidates[0].usage == "Test_Vector"
    assert result.resolution_status() == "resolved"


def test_s0_requires_tool_evidence_for_unknown_primitive(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "UNKNOWN", "call": "jwt.encode",
                           "unresolved_slots": ["algorithm"], "literal_params": {}}
    first = json.dumps({
        "fact": {"primitive": "UNKNOWN", "mode": None, "curve": None,
                 "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {"primitive": ["ev_0"], "usage": ["ev_0"]},
        "gaps": [],
    })
    second = json.dumps({"resolution": "Abstain", "abstain_reason": "still unknown"})
    result = run_s0(ticket, repo, DummyModel([first, second]))
    assert result.status == "abstain"
    assert result.tool_calls >= 1


def test_legacy_usage_is_candidate_not_fact(tmp_path):
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256,
                 "usage": "Data_At_Rest_Encryption"},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"], "usage": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Unknown"
    assert result.usage_candidates[0].usage == "Data_At_Rest_Encryption"
    assert result.usage_candidates[0].legacy is True


def test_normalize_hmac_mode_and_ml_parameter_set():
    from m2agent.s0 import normalize_fact, seed_fact

    fact, errors = normalize_fact({
        "primitive": "HMAC", "mode": "HMAC-SHA-512", "key_size": 48,
        "usage": "Test_Vector",
    })
    assert fact["mode"] == "HMAC-SHA512"
    assert errors == []

    fact, errors = normalize_fact({
        "primitive": "ML-DSA", "mode": None, "usage": "Authentication_Signature",
    })
    assert any("mode" in e for e in errors)

    ticket = _ticket()
    ticket["candidate"] = {"primitive": "ML-KEM", "call": "ml_kem_decaps",
                           "unresolved_slots": [],
                           "literal_params": {"parameter_set": 768}}
    assert seed_fact(ticket)["mode"] == "ML-KEM-768"


def test_hs_alias_and_pqc_mode_gap(tmp_path):
    from m2agent.s0 import normalize_fact

    fact, errors = normalize_fact({
        "primitive": "HMAC", "mode": "HS256",
        "usage": "Test_Vector",
    })
    assert fact["mode"] == "HMAC-SHA256"
    assert errors == []

    ticket = _ticket()
    ticket["candidate"] = {"primitive": "ML-DSA", "call": "mldsa.sign",
                           "unresolved_slots": [], "literal_params": {}}
    response = json.dumps({
        "fact": {"primitive": "ML-DSA", "mode": None, "curve": None,
                 "key_size": None, "usage": "Authentication_Signature"},
        "field_evidence": {"primitive": ["ev_0"], "usage": ["ev_0"]},
        "gaps": [],
    })
    second = json.dumps({"resolution": "Abstain", "abstain_reason": "no parameter set"})
    result = run_s0(ticket, _repo(tmp_path), DummyModel([response, second]))
    assert result.status == "abstain"
    assert any(g.field == "mode" for g in result.gaps)


def test_parse_usage_candidates_and_legacy():
    from m2agent.s0 import _parse_usage_candidates

    payload = {
        "fact": {"usage": "Authentication_Signature"},
        "usage_candidates": [
            {"usage": "Token_Signing", "evidence_ids": ["ev_2"], "confidence": 0.8,
             "cue": "jwt.encode"},
            {"usage": "Token_Signing", "evidence_ids": ["ev_3"], "confidence": 0.9},
            {"usage": "not_a_usage"},
            {"usage": "Key_Exchange", "evidence_ids": "ev_4", "confidence": 2.0},
        ],
    }
    candidates = _parse_usage_candidates(payload, {"usage": ["ev_0"]})
    assert [c.usage for c in candidates] == [
        "Token_Signing", "Key_Exchange", "Authentication_Signature"]
    assert candidates[0].evidence_ids == ["ev_2"]
    assert candidates[1].confidence == 1.0
    assert candidates[2].legacy is True


def test_s0_result_exposes_contract_fields(tmp_path):
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256},
        "usage_candidates": [{"usage": "Data_At_Rest_Encryption",
                              "evidence_ids": ["ev_0"], "confidence": 0.6}],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([response]))
    row = result.to_dict()
    assert row["status"] == "accepted"
    assert row["crypto_fact"]["primitive"] == "AES"
    assert row["usage_candidates"][0]["usage"] == "Data_At_Rest_Encryption"
    assert row["usage_resolution"]["method"] == "unknown"
    assert row["usage_resolution"]["manual_review"] is True
    assert row["resolution_status"] == "manual_review"
    assert row["fact"]["usage"] == "Unknown"


def test_s0_legacy_output_keeps_frozen_result_shape(tmp_path):
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": 256},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(_ticket(), repo, DummyModel([response]))
    row = result.to_dict()
    assert "usage_audit" not in row
    assert all("focus_line" not in unit for unit in row["evidence"])


def test_s0_resolves_jwt_usage(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "HMAC", "call": "jwt.encode",
                           "unresolved_slots": [], "literal_params": {}}
    response = json.dumps({
        "fact": {"primitive": "HMAC", "mode": None, "curve": None, "key_size": None},
        "usage_candidates": [{"usage": "Authentication_Signature",
                              "evidence_ids": ["ev_0"], "confidence": 0.5}],
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Token_Signing"
    assert result.usage_resolution.rule == "jwt_token_signing"
    assert result.resolution_status() == "resolved"


def test_s0_resolves_kem_and_tls(tmp_path):
    repo = _repo(tmp_path)
    kem_ticket = _ticket()
    kem_ticket["candidate"] = {"primitive": "ML-KEM", "call": "ml_kem_encaps",
                               "unresolved_slots": [], "literal_params": {}}
    kem = json.dumps({
        "fact": {"primitive": "ML-KEM", "mode": "ML-KEM-768", "curve": None,
                 "key_size": None},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(kem_ticket, repo, DummyModel([kem]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Key_Exchange"

    tls_ticket = _ticket()
    tls_ticket["candidate"] = {"primitive": "AES", "call": "tls_transport",
                               "unresolved_slots": [], "literal_params": {}}
    tls = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None, "key_size": 256},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(tls_ticket, repo, DummyModel([tls]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Data_In_Transit_Encryption"


def test_s0_resolves_fido_signature(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "ECDSA", "call": "fido_sign",
                           "unresolved_slots": [], "literal_params": {}}
    response = json.dumps({
        "fact": {"primitive": "ECDSA", "mode": None, "curve": "P-256",
                 "key_size": None},
        "field_evidence": {"primitive": ["ev_0"], "curve": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.fact["usage"] == "Authentication_Signature"


def test_pqc_mode_normalization_and_key_null():
    from m2agent.s0 import normalize_fact

    fact, errors = normalize_fact({
        "primitive": "ML-KEM", "mode": "ML-KEM768", "key_size": None,
        "usage": "Key_Exchange",
    })
    assert fact["mode"] == "ML-KEM-768"
    assert errors == []

    fact, errors = normalize_fact({
        "primitive": "ML-DSA", "mode": "MLDSA65", "key_size": 32,
        "usage": "Authentication_Signature",
    })
    assert fact["mode"] == "ML-DSA-65"
    assert fact["key_size"] is None
    assert errors == []


def test_self_named_curve_derivation_and_evidence_reuse():
    from m2agent.s0 import EvidenceUnit, normalize_fact, validate_crypto_fact

    for primitive in ("X25519", "Ed25519", "Ed448"):
        fact, errors = normalize_fact({
            "primitive": primitive, "mode": None, "curve": None,
            "key_size": None, "usage": "Key_Exchange",
        })
        assert fact["curve"] == primitive
        assert fact["key_size"] is None
        assert errors == []

    unit = EvidenceUnit(
        "ev_0", "local", "x25519 keygen", "src/A.py", 3, 3,
        "x25519.X25519PrivateKey.generate()", "preview",
        supports=["primitive"], confidence=1.0,
    )
    fact, filtered, gaps, _ = validate_crypto_fact(
        {"primitive": "X25519", "mode": None, "curve": None, "key_size": None},
        {"primitive": ["ev_0"]},
        {"ev_0": unit},
    )
    assert fact["curve"] == "X25519"
    assert filtered["curve"] == ["ev_0"]
    assert gaps == []


def test_s0_resolves_self_named_curve_without_extra_gap(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.py").write_text(
        "def f():\n    return x25519.X25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    ticket = _ticket()
    ticket.update({
        "file": "src/A.py", "line": 2, "language": "python",
        "candidate": {"primitive": "X25519", "call": "x25519.X25519PrivateKey.generate",
                      "unresolved_slots": [], "literal_params": {}},
    })
    response = json.dumps({
        "fact": {"primitive": "X25519", "mode": None, "curve": None,
                 "key_size": None},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "curve", "gap_type": "missing_value",
                  "why": "curve missing"}],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.resolution_status() == "resolved"
    assert result.fact["curve"] == "X25519"
    assert result.field_evidence["curve"] == ["ev_0"]
    assert result.gaps == []


def test_dsa_dh_key_size_applicability_depends_on_call_context():
    from m2agent.s0 import normalize_fact, plan_required_gaps

    for primitive in ("DSA", "DH"):
        fact, errors = normalize_fact({
            "primitive": primitive, "mode": None, "curve": None,
            "key_size": None, "usage": "Authentication_Signature" if primitive == "DSA"
            else "Key_Exchange",
        })
        assert fact["key_size"] is None
        assert errors == []

        bare = {"primitive": primitive, "mode": None, "curve": None, "key_size": None}
        keygen_ticket = {
            "source_rule_id": f"java_{primitive.lower()}_keypairgen_getinstance",
            "candidate": {"primitive": primitive, "call": "getInstance"},
        }
        assert "key_size" in {
            gap.field for gap in plan_required_gaps(bare, keygen_ticket)
        }
        for rule in ("java_keyfactory_getinstance", "java_signature_getinstance",
                     "java_keyagreement_getinstance"):
            ticket = {"source_rule_id": rule,
                      "candidate": {"primitive": primitive, "call": "getInstance"}}
            assert "key_size" not in {
                gap.field for gap in plan_required_gaps(bare, ticket)
            }


def test_s0_drops_non_required_dsa_key_size_gap(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        "class A { void f() throws Exception {\n"
        "  Signature.getInstance(\"NONEwithDSA\");\n"
        "} }\n",
        encoding="utf-8",
    )
    ticket = _ticket()
    ticket.update({
        "file": "src/A.java", "line": 2, "language": "java",
        "difficulty": "L4_Hard_Negative", "l4_subtype": "TEST_CODE",
        "source_rule_id": "java_signature_getinstance",
        "candidate": {"primitive": "DSA", "call": "getInstance",
                      "unresolved_slots": [], "literal_params": {}},
    })
    response = json.dumps({
        "fact": {"primitive": "DSA", "mode": None, "curve": None,
                 "key_size": None},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "invalid_value",
                  "why": "key_size is required for DSA"}],
    })
    result = run_s0(ticket, repo, DummyModel([response]))
    assert result.status == "accepted"
    assert result.resolution_status() == "resolved"
    assert result.fact["key_size"] is None
    assert result.gaps == []


def test_scaffold_config_task_templates_and_budget(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "AES", "call": "Cipher.getInstance",
                           "unresolved_slots": [], "literal_params": {}}

    # No tool budget: the required key_size gap cannot execute.
    no_tool = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": None},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value"}],
    })
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "done"})
    result = run_s0(ticket, repo, DummyModel([no_tool, abstain]),
                    max_tasks_per_round=0)
    assert result.tool_calls == 0

    # A template fills a gap with no tool and executes one bounded task.
    templated = run_s0(
        ticket, repo, DummyModel([no_tool, abstain]),
        max_tasks_per_round=1,
        gap_task_templates=["inspect_code_window"],
        from_file_required=True,
    )
    assert templated.tool_calls == 1
    assert any(e.source_tool == "inspect_code_window" for e in templated.evidence)


def test_load_scaffold_config_unwraps_candidate_wrapper(tmp_path):
    from m2agent.s0_cli import _load_scaffold_config

    path = tmp_path / "candidate.json"
    path.write_text(json.dumps({
        "candidate_id": "c", "config": {"S0": {"max_rounds": 4},
                                         "S2": {"from_file_required": True}},
    }))
    config = _load_scaffold_config(path)
    assert config["S0"]["max_rounds"] == 4
    assert config["S2"]["from_file_required"] is True


def test_retry_alternate_and_required_inspect(tmp_path):
    repo = _repo(tmp_path)
    (repo / "config" / "app.yaml").write_text("other: 1\n", encoding="utf-8")
    ticket = _ticket()
    ticket["candidate"] = {"primitive": "ECDSA", "call": "SigningKey.generate",
                           "unresolved_slots": ["curve"], "literal_params": {}}
    first = json.dumps({
        "fact": {"primitive": "ECDSA", "mode": None, "curve": None, "key_size": None},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "curve", "gap_type": "missing_value",
                  "tool": "lookup_config", "args": {"key_pattern": "curve"}}],
    })
    second = json.dumps({"resolution": "Abstain", "abstain_reason": "done"})

    retried = run_s0(ticket, repo, DummyModel([first, second]),
                     max_tasks_per_round=2, retry_alternate_tool=True)
    assert retried.tool_calls == 2
    assert any(e.source_tool == "inspect_code_window" for e in retried.evidence)

    (repo / "config" / "app.yaml").write_text("curve: P-256\n", encoding="utf-8")
    forced = run_s0(ticket, repo, DummyModel([first, second]),
                    max_tasks_per_round=2,
                    require_inspect_on_required_gap=True)
    assert forced.tool_calls == 2
    assert any(e.source_tool == "lookup_config" for e in forced.evidence)
    assert any(e.source_tool == "inspect_code_window" for e in forced.evidence)


def test_prompt_keeps_late_evidence_lines_and_traces_constants(tmp_path):
    from m2agent.s0 import EvidenceUnit

    unit = EvidenceUnit("ev_x", "local", "x", "A.java", 1, 1,
                        "x" * 1211 + "4096", "inspect_code_window")
    assert "4096" in unit.to_prompt_dict()["raw_code"]

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  static final int KEY_BITS = 1536;\n"
        "  void f() { KeyPairGenerator.getInstance(\"DH\"); }\n"
        "}\n",
        encoding="utf-8")
    ticket = _ticket()
    ticket["file"] = "src/A.java"
    ticket["candidate"] = {"primitive": "DH", "call": "KeyPairGenerator.getInstance",
                           "unresolved_slots": ["key_size"], "literal_params": {}}
    first = json.dumps({
        "fact": {"primitive": "DH", "mode": None, "curve": None, "key_size": None},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value",
                  "tool": "inspect_code_window",
                  "args": {"file": "src/A.java", "line": 3, "radius": 25}}],
    })
    second = json.dumps({"resolution": "Abstain", "abstain_reason": "done"})
    result = run_s0(ticket, repo, DummyModel([first, second]),
                    max_tasks_per_round=3, trace_constants=True)
    assert any(e.source_tool == "trace_symbol_def" for e in result.evidence)
    assert any("1536" in e.raw_code for e in result.evidence)


def test_call_evidence_includes_raw_code(tmp_path):
    from m2agent.s0 import EvidenceUnit

    unit = EvidenceUnit("ev_c", "call", "caller", "A.java", 1, 1,
                        "line1\nline2", "find_calls")
    assert "line1" in unit.to_prompt_dict()["raw_code"]


def test_constant_symbols_prefer_field_keywords():
    from m2agent.s0 import _constant_symbols

    text = ("DSA_SIGNATURE_ALGORITHM = \"NONEwithDSA\"\n"
            "DSA_RAW_DATA_LENGTH_BYTES = 20\n"
            "DH_PRIVATE_KEY_MINIMUM_BIT_LENGTH = 1536\n")
    symbols = _constant_symbols(text, field="key_size", limit=2)
    assert "DH_PRIVATE_KEY_MINIMUM_BIT_LENGTH" in symbols


def test_key_size_semantics_and_modulus_bits():
    from m2agent.s0 import _constant_symbols, _modulus_bits, normalize_fact

    fact, errors = normalize_fact({
        "primitive": "DH", "mode": None, "curve": None,
        "key_size": 320, "usage": "Key_Exchange",
    })
    assert fact["key_size"] is None
    assert any("not plausible" in e for e in errors)

    fact, errors = normalize_fact({
        "primitive": "AES", "mode": "GCM", "key_size": 128,
        "usage": "Data_At_Rest_Encryption",
    })
    assert fact["key_size"] == 128 and errors == []

    hex_modulus = "F" * 192  # 768 bytes = 6144 bits? 192 hex digits = 768 bits
    # 192 hex digits = 768 bits; use 384 digits for 1536 bits.
    hex_modulus = "F" * 384
    text = f'static final BigInteger MODULUS = new BigInteger("{hex_modulus}", 16);'
    assert _modulus_bits(text) == 1536

    symbols = _constant_symbols(
        "DH_PRIVATE_KEY_MINIMUM_BIT_LENGTH = 320;\n"
        "static final BigInteger MODULUS = new BigInteger(\"FF\", 16);\n",
        field="key_size", primitive="DH", limit=2)
    assert symbols[0] == "MODULUS"


def test_rsa_test_vector_size_allowed():
    from m2agent.s0 import normalize_fact

    fact, errors = normalize_fact({
        "primitive": "RSA", "mode": None, "curve": None,
        "key_size": 384, "usage": "Test_Vector",
    })
    assert fact["key_size"] == 384
    assert errors == []


def test_rsa_l4_tiny_test_vector_allowed_but_production_rejected():
    from m2agent.s0 import EvidenceUnit, normalize_crypto_fact, validate_crypto_fact

    l4_ticket = {
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "TEST_CODE",
    }
    raw = {
        "primitive": "RSA", "mode": None, "curve": None,
        "key_size": 64,
    }
    fact, errors = normalize_crypto_fact(raw, ticket=l4_ticket)
    assert fact["key_size"] == 64
    assert errors == []

    prod_fact, prod_errors = normalize_crypto_fact(
        raw, ticket={"difficulty": "L1_Direct", "l4_subtype": None})
    assert prod_fact["key_size"] is None
    assert any("not plausible" in error for error in prod_errors)

    unit = EvidenceUnit(
        "ev_0", "local", "tiny RSA test key", "tests/test_integers.py", 25, 25,
        "rsa.newkeys(64)", "preview", supports=["primitive", "key_size"],
        confidence=0.8,
    )
    fact, filtered, gaps, _ = validate_crypto_fact(
        raw, {"primitive": ["ev_0"], "key_size": ["ev_0"]},
        {"ev_0": unit}, ticket=l4_ticket,
    )
    assert fact["key_size"] == 64
    assert filtered["key_size"] == ["ev_0"]
    assert gaps == []


def test_recursive_modulus_text_and_key_iv_filter():
    from m2agent.s0 import _constant_symbols, _modulus_bits

    assert _modulus_bits('MODULUS_TEXT = "' + "F" * 384 + '"') == 1536
    symbols = _constant_symbols(
        "int AES_CTR_BYTE_LENGTH = 16;\nint AES_KEY_BYTES = 16;\n",
        field="key_size", primitive="AES", limit=3)
    assert "AES_CTR_BYTE_LENGTH" not in symbols
    assert "AES_KEY_BYTES" in symbols


def test_recursive_constant_trace(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    hex_text = "F" * 384
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  static final BigInteger MODULUS = new BigInteger(MODULUS_TEXT, 16);\n"
        f'  static final String MODULUS_TEXT = "{hex_text}";\n'
        "}\n", encoding="utf-8")
    ticket = _ticket()
    ticket["file"] = "src/A.java"
    ticket["candidate"] = {"primitive": "DH", "call": "KeyPairGenerator.getInstance",
                           "unresolved_slots": ["key_size"], "literal_params": {}}
    first = json.dumps({
        "fact": {"primitive": "DH", "mode": None, "curve": None, "key_size": None},
        "field_evidence": {"primitive": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value",
                  "tool": "inspect_code_window",
                  "args": {"file": "src/A.java", "line": 2, "radius": 25}}],
    })
    second = json.dumps({"resolution": "Abstain", "abstain_reason": "done"})
    result = run_s0(ticket, repo, DummyModel([first, second]),
                    max_tasks_per_round=5, trace_constants=True,
                    trace_modulus=True, trace_recursive_constants=True)
    assert any("1536" in e.summary for e in result.evidence)


def test_s0_output_schema_contract():
    from m2agent.s0 import S0_OUTPUT_SCHEMA, USAGE_VALUES

    assert "fact" in S0_OUTPUT_SCHEMA["properties"]
    usage_enum = S0_OUTPUT_SCHEMA["properties"]["usage_candidates"]["items"]["properties"]["usage"]["enum"]
    assert set(usage_enum) == set(USAGE_VALUES)
    assert "trace_symbol_def" not in str(S0_OUTPUT_SCHEMA)  # schema is data shape only


def test_pareto_front_and_hypothesis_scoring():
    from m2agent.hypotheses import HypothesisPlan, pareto_front, score_hypothesis
    from m2agent.s0 import EvidenceUnit

    plan = HypothesisPlan(
        hypothesis_id="h1", gap_field="key_size", strategy="config",
        tool="lookup_config", args={"key_pattern": "key_size"},
        expected_support=["key_size"],
    )
    unit = EvidenceUnit(
        "ev_2", "local", "config value", "src/A.java", 1, 2,
        "key_size: 256\nother: 1\n", "lookup_config",
        supports=["key_size"], confidence=0.7,
    )
    good = score_hypothesis(plan, unit=unit, new_evidence=True,
                            tool_already_used=False)
    empty = score_hypothesis(plan, unit=None, new_evidence=False,
                             tool_already_used=False)
    assert good["feasible"] is True
    assert good["objectives"]["support"] == 1.0
    assert good["objectives"]["diversity"] == 1.0
    assert empty["feasible"] is False

    records = [
        {"id": "good", "feasible": True,
         "objectives": {"support": 1.0, "specificity": 1.0,
                        "diversity": 1.0, "efficiency": 1.0}},
        {"id": "dominated", "feasible": True,
         "objectives": {"support": 1.0, "specificity": 0.5,
                        "diversity": 1.0, "efficiency": 1.0}},
        {"id": "infeasible", "feasible": False,
         "objectives": {"support": 1.0, "specificity": 1.0,
                        "diversity": 1.0, "efficiency": 1.0}},
    ]
    assert [r["id"] for r in pareto_front(records)] == ["good"]


def test_s0_multi_hypothesis_executes_multiple_paths(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    first = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None,
                 "key_size": None},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value",
                  "tool": "lookup_config",
                  "args": {"key_pattern": "key_size|bits"}}],
    })
    second = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None,
                 "key_size": 256},
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"],
                            "key_size": ["ev_2", "ev_3", "ev_4"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([first, second]),
        max_rounds=2, max_tool_calls=8, max_tasks_per_round=3,
        multi_hypothesis=True, hypothesis_k=3,
    )
    assert result.status == "accepted"
    assert result.fact["key_size"] == 256
    assert result.tool_calls >= 2
    audit = result.hypothesis_audit
    assert audit["enabled"] is True
    assert audit["k"] == 3
    assert audit["rounds"]
    plans = audit["rounds"][0]["plans"]
    assert sum(1 for p in plans if p.get("executed")) >= 2
    assert any(p.get("selected") for p in plans)


def test_pqc_numeric_parameter_set_mode():
    from m2agent.s0 import normalize_fact

    fact, errors = normalize_fact({"primitive": "ML-KEM", "mode": "768",
                                   "usage": "Key_Exchange"})
    assert fact["mode"] == "ML-KEM-768"
    assert errors == []
    fact, errors = normalize_fact({"primitive": "ML-DSA", "mode": "65",
                                   "usage": "Authentication_Signature"})
    assert fact["mode"] == "ML-DSA-65"


def test_s0_evidence_v2_requires_direct_usage_evidence(tmp_path):
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None,
                 "key_size": 256},
        "usage_candidates": [{
            "usage": "Data_At_Rest_Encryption",
            "evidence_ids": ["ev_0"],
            "confidence": 0.95,
        }],
        "field_evidence": {
            "primitive": ["ev_0"], "mode": ["ev_0"], "key_size": ["ev_0"],
        },
        "gaps": [],
    })
    result = run_s0(
        _ticket(), repo, DummyModel([response]),
        usage_resolver="evidence_v2", max_usage_gaps=0,
    )
    assert result.status == "accepted"
    assert result.fact["usage"] == "Unknown"
    assert result.resolution_status() == "manual_review"
    assert result.usage_resolution is not None
    assert result.usage_resolution.manual_review is True
    assert result.usage_audit["mode"] == "evidence_v2"
    assert result.usage_audit["status"] == "insufficient"


def test_s0_evidence_v2_resolves_unique_direct_signature(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  void f() throws Exception {\n"
        '    Signature sig = Signature.getInstance("SHA256withECDSA");\n'
        "    sig.initSign(privateKey);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = _ticket()
    ticket["candidate"] = {
        "primitive": "ECDSA", "call": "Signature.getInstance",
        "unresolved_slots": [], "literal_params": {},
    }
    response = json.dumps({
        "fact": {"primitive": "ECDSA", "mode": None, "curve": "P-256",
                 "key_size": None},
        "usage_candidates": [{
            "usage": "Authentication_Signature",
            "evidence_ids": ["ev_0"],
            "confidence": 0.5,
        }],
        "field_evidence": {
            "primitive": ["ev_0"], "curve": ["ev_0"],
        },
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response]),
        usage_resolver="evidence_v2", max_usage_gaps=0,
    )
    assert result.status == "accepted"
    assert result.fact["usage"] == "Authentication_Signature"
    assert result.resolution_status() == "resolved"
    assert result.usage_resolution is not None
    assert result.usage_resolution.method == "evidence_v2_direct"
    assert result.usage_resolution.evidence_ids == ["ev_0"]


def test_s0_evidence_v2_targets_usage_evidence_without_abstaining(tmp_path):
    repo = _repo(tmp_path)
    response = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "curve": None,
                 "key_size": 256},
        "usage_candidates": [{
            "usage": "Data_At_Rest_Encryption",
            "evidence_ids": ["ev_0"],
            "confidence": 0.8,
        }],
        "field_evidence": {
            "primitive": ["ev_0"], "mode": ["ev_0"], "key_size": ["ev_0"],
        },
        "gaps": [],
    })
    result = run_s0(
        _ticket(), repo, DummyModel([response]),
        usage_resolver="evidence_v2", max_usage_gaps=1,
        max_rounds=2, max_tool_calls=4, max_tasks_per_round=1,
    )
    assert result.status == "accepted"
    assert result.fact["usage"] == "Unknown"
    assert result.resolution_status() == "manual_review"
    assert result.tool_calls == 1
    assert result.reason == "usage evidence could not be extended"


def test_s0_evidence_v2_keeps_complete_fact_when_model_abstains_after_trace(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  void helper() throws Exception {\n"
        '    KeyPairGenerator kg = KeyPairGenerator.getInstance("ECDH");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "B.java").write_text(
        "class B { void use() { new A().helper(); } }\n",
        encoding="utf-8",
    )
    ticket = _ticket()
    ticket.update({
        "file": "src/A.java",
        "line": 3,
        "candidate": {
            "primitive": "ECDH", "call": "KeyPairGenerator.getInstance",
            "unresolved_slots": ["usage"], "literal_params": {},
        },
    })
    first = json.dumps({
        "fact": {"primitive": "ECDH", "mode": None, "curve": "P-256",
                 "key_size": None},
        "usage_candidates": [{
            "usage": "Key_Exchange", "evidence_ids": ["ev_0"], "confidence": 0.8,
        }],
        "field_evidence": {"primitive": ["ev_0"], "curve": ["ev_0"]},
        "gaps": [],
    })
    second = json.dumps({
        "resolution": "Abstain",
        "abstain_reason": "caller does not reveal key agreement",
    })
    result = run_s0(
        ticket, repo, DummyModel([first, second]),
        usage_resolver="evidence_v2", max_usage_gaps=1,
        max_rounds=2, max_tool_calls=4, max_tasks_per_round=1,
    )
    assert result.status == "accepted"
    assert result.resolution_status() == "manual_review"
    assert result.fact["primitive"] == "ECDH"
    assert result.fact["curve"] == "P-256"
    assert result.fact["usage"] == "Unknown"
    assert result.tool_calls == 1
    assert "caller does not reveal key agreement" in (result.reason or "")


def test_s0_evidence_v2_reresolves_after_last_round_tool_evidence(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  void helper() throws Exception {\n"
        '    KeyPairGenerator kg = KeyPairGenerator.getInstance("EC");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "B.java").write_text(
        "class B {\n"
        "  void use() throws Exception {\n"
        "    new A().helper();\n"
        '    Signature sig = Signature.getInstance("SHA256withECDSA");\n'
        "    sig.initSign(privateKey);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = _ticket()
    ticket.update({
        "file": "src/A.java",
        "line": 3,
        "candidate": {
            "primitive": "ECDSA", "call": "KeyPairGenerator.getInstance",
            "unresolved_slots": ["usage"], "literal_params": {},
        },
    })
    response = json.dumps({
        "fact": {"primitive": "ECDSA", "mode": None, "curve": "P-256",
                 "key_size": None},
        "usage_candidates": [{
            "usage": "Authentication_Signature",
            "evidence_ids": ["ev_0"], "confidence": 0.7,
        }],
        "field_evidence": {"primitive": ["ev_0"], "curve": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response, response]),
        usage_resolver="evidence_v2", max_usage_gaps=1,
        max_rounds=2, max_tool_calls=2, max_tasks_per_round=1,
    )
    assert result.status == "accepted"
    assert result.resolution_status() == "resolved"
    assert result.fact["usage"] == "Authentication_Signature"
    assert result.usage_resolution is not None
    assert result.usage_resolution.method == "evidence_v2_direct"
    assert result.rounds == 2
    assert result.tool_calls == 2


def _p0_route(**overrides):
    from m2agent.experience import make_asset
    kwargs = dict(
        asset_type="tool_route",
        title="P0 guarded route",
        when={"language": "python", "call_family": "jwt.encode"},
        action={
            "tool": "inspect_code_window",
            "when_gap": "primitive",
            "expected_support": ["primitive"],
            "allow_pre_abstain": True,
            "args_template": {
                "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20,
            },
        },
        status="kept",
    )
    kwargs.update(overrides)
    return make_asset(**kwargs)


def _p0_ticket(**overrides):
    ticket = {
        "ticket_id": "T-2026-999990",
        "repo_id": "demo",
        "file": "src/call.py",
        "line": 2,
        "language": "python",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "TEST_CODE",
        "candidate": {
            "primitive": "UNKNOWN", "call": "jwt.encode",
            "unresolved_slots": ["algorithm"], "literal_params": {},
        },
    }
    ticket.update(overrides)
    return ticket


def test_p0_filters_structurally_mismatched_route_from_checklist(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "call.py").write_text(
        "def use():\n    return jwt.encode(claims, key)\n", encoding="utf-8")
    ticket = _p0_ticket()
    from m2agent.experience import retrieve_assets, ticket_features
    route = _p0_route(when={
        "language": "python", "call_family": "jwt.encode", "l4": False,
    })
    hints = retrieve_assets(
        [route], ticket_features(ticket), top_k=1, statuses=("kept",),
        retrieval_mode="two_stage")
    assert hints and "l4" in hints[0]["mismatched_keys"]
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "missing"})
    result = run_s0(
        ticket, repo, DummyModel([abstain]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
        experience_route_policy="p0_guard_v1",
    )
    assert result.status == "abstain"
    assert result.tool_calls == 0
    assert result.experience_audit["retrieved_count"] == 1
    assert result.experience_audit["injected_count"] == 0
    assert result.experience_audit["structurally_filtered_route_ids"] == [
        route["asset_id"]]
    assert result.experience_audit["routes_applied"] == []
    assert result.experience_audit["route_policy"] == "p0_guard_v1"


def test_p0_disables_usage_pre_resolution(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        "  void f() {\n"
        "    KeyPairGenerator k = KeyPairGenerator.getInstance(\"ML-KEM\");\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-2026-999989",
        "repo_id": "demo",
        "file": "src/A.java",
        "line": 3,
        "language": "java",
        "difficulty": "L1_Direct",
        "candidate": {
            "primitive": "ML-KEM", "call": "getInstance",
            "unresolved_slots": ["usage_role"], "literal_params": {},
        },
    }
    from m2agent.experience import retrieve_assets, ticket_features
    route = _p0_route(
        when={"language": "java", "call_family": "getinstance",
              "primitive_hint": "ml-kem"},
        action={
            "tool": "find_calls", "when_gap": "usage",
            "expected_support": ["usage"],
            "allow_pre_resolution": True,
            "args_template": {"symbol": "{ticket.call}", "max_hits": 10},
        },
        status="candidate",
    )
    hints = retrieve_assets(
        [route], ticket_features(ticket), top_k=1, statuses=("candidate",))
    assert hints
    response = json.dumps({
        "fact": {"primitive": "ML-KEM", "mode": "ML-KEM-768",
                 "curve": None, "key_size": None},
        "usage_candidates": [],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [],
    })
    result = run_s0(
        ticket, repo, DummyModel([response, response]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=hints,
        experience_route_policy="p0_guard_v1",
    )
    assert not any(
        route.get("phase") == "pre_resolution"
        for route in result.experience_audit.get("routes_applied") or []
    )


def test_p0_pre_abstain_requires_missing_field_and_expected_support(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "A.java").write_text(
        "class A { void f() { /* key */ } }\n", encoding="utf-8")
    ticket = _p0_ticket(
        language="java", file="src/A.java", line=1,
        difficulty="L1_Direct", l4_subtype=None,
        candidate={
            "primitive": "AES", "call": "Cipher.getInstance",
            "unresolved_slots": ["usage"], "literal_params": {},
        },
    )
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "unknown usage"})
    for route in (
        _p0_route(
            when={"language": "java"},
            action={
                "tool": "inspect_code_window", "when_gap": "primitive",
                "expected_support": ["primitive"],
                "allow_pre_abstain": True,
                "args_template": {
                    "file": "{ticket.file}", "line": "{ticket.line}",
                    "radius": 20,
                },
            },
        ),
        _p0_route(
            when={"language": "java"},
            action={
                "tool": "inspect_code_window", "when_gap": "usage",
                "expected_support": ["primitive"],
                "allow_pre_abstain": True,
                "args_template": {
                    "file": "{ticket.file}", "line": "{ticket.line}",
                    "radius": 20,
                },
            },
        ),
    ):
        result = run_s0(
            ticket, repo, DummyModel([abstain]),
            max_rounds=3, max_tool_calls=2,
            usage_resolver="evidence_v2", experience_hints=[route],
            experience_route_policy="p0_guard_v1",
        )
        assert result.experience_audit["routes_applied"] == []
        assert not any(
            route.get("phase") == "pre_abstain"
            for route in result.experience_audit.get("routes_applied") or []
        )


def test_p0_fallback_requires_primitive_hint_anchor(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "A.java").write_text(
        "class A {\n"
        '  void f() throws Exception {\n'
        '    Cipher.getInstance("AES/GCM/NoPadding");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = {
        "ticket_id": "T-2026-999988",
        "repo_id": "demo",
        "file": "src/A.java",
        "line": 3,
        "language": "java",
        "difficulty": "L1_Direct",
        "candidate": {
            "primitive": "AES", "call": "Cipher.getInstance",
            "unresolved_slots": ["key_size"], "literal_params": {},
        },
    }
    first = json.dumps({
        "fact": {"primitive": "AES", "mode": "GCM", "key_size": None,
                 "usage": "Data_At_Rest_Encryption"},
        "usage_candidates": [{"usage": "Data_At_Rest_Encryption",
                              "evidence_ids": ["ev_0"], "confidence": 0.9}],
        "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"]},
        "gaps": [{"field": "key_size", "gap_type": "missing_value",
                  "why": "not in window", "tool": "inspect_code_window",
                  "args": {"file": "missing.java", "line": 1, "radius": 5}}],
    })
    from m2agent.experience import retrieve_assets, ticket_features
    route = _p0_route(
        when={"language": "java", "call_family": "cipher.getinstance",
              "primitive_hint": "aes"},
        action={
            "tool": "inspect_code_window", "when_gap": "key_size",
            "expected_support": ["key_size"],
            "allow_pre_abstain": False, "allow_pre_resolution": False,
            "args_template": {
                "file": "{ticket.file}", "line": "{ticket.line}",
                "radius": 20,
            },
        },
    )
    hints = retrieve_assets(
        [route], ticket_features(ticket), top_k=1, statuses=("kept",))
    assert hints and "primitive_hint" in hints[0]["matched_keys"]
    result = run_s0(
        ticket, repo, DummyModel([first]),
        max_rounds=1, max_tool_calls=4, max_tasks_per_round=2,
        usage_resolver="evidence_v2", experience_hints=hints,
        experience_route_policy="p0_guard_v1",
    )
    assert any(
        item.get("phase") == "fallback"
        and item.get("gap_field") == "key_size"
        for item in result.experience_audit.get("routes_applied") or []
    )

    route_no_anchor = _p0_route(
        when={"language": "java", "call_family": "cipher.getinstance"},
        action=dict(route["action"]),
        status="candidate",
    )
    hints_no_anchor = retrieve_assets(
        [route_no_anchor], ticket_features(ticket), top_k=1,
        statuses=("candidate",))
    assert hints_no_anchor
    result_no_anchor = run_s0(
        ticket, repo, DummyModel([first]),
        max_rounds=1, max_tool_calls=4, max_tasks_per_round=2,
        usage_resolver="evidence_v2", experience_hints=hints_no_anchor,
        experience_route_policy="p0_guard_v1",
    )
    assert not any(
        item.get("phase") == "fallback"
        for item in result_no_anchor.experience_audit.get("routes_applied") or []
    )


def test_p0_post_route_outcome_guard_blocks_null_expected_field(tmp_path):
    repo = tmp_path
    (repo / "src").mkdir()
    (repo / "src" / "call.py").write_text(
        "def use():\n    return jwt.encode(claims, key)\n", encoding="utf-8")
    ticket = _p0_ticket()
    route = _p0_route(action={
        "tool": "inspect_code_window", "when_gap": "primitive",
        "expected_support": ["primitive", "mode"],
        "allow_pre_abstain": True,
        "args_template": {
            "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20,
        },
    })
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "missing"})
    incomplete = json.dumps({
        "fact": {"primitive": "ML-DSA", "mode": None, "curve": None,
                 "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {"primitive": ["ev_2"]},
        "usage_candidates": [{"usage": "Test_Vector",
                              "evidence_ids": ["ev_2"], "confidence": 1.0}],
        "gaps": [{"field": "mode", "gap_type": "missing_value",
                  "why": "mode missing", "tool": "grep_repo",
                  "args": {"pattern": "jwt.encode", "max_hits": 5}}],
        "confidence": 0.9,
    })
    blocked = run_s0(
        ticket, repo, DummyModel([abstain, incomplete]),
        max_rounds=2, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=[route],
        experience_route_policy="p0_guard_v1",
        schema_profile="expansion-v1",
    )
    assert blocked.status == "abstain"
    assert "route outcome guard blocked acceptance" in (blocked.reason or "")
    assert blocked.experience_audit["routes_applied"]
    assert any(
        "mode" in reason
        for reason in blocked.experience_audit.get("route_guard_blocks") or []
    )

    complete = json.dumps({
        "fact": {"primitive": "HMAC", "mode": "HMAC-SHA256", "curve": None,
                 "key_size": None, "usage": "Test_Vector"},
        "field_evidence": {
            "primitive": ["ev_2"], "mode": ["ev_2"],
        },
        "usage_candidates": [{"usage": "Test_Vector",
                              "evidence_ids": ["ev_2"], "confidence": 1.0}],
        "gaps": [], "confidence": 0.9,
    })
    ok = run_s0(
        ticket, repo, DummyModel([abstain, complete]),
        max_rounds=3, max_tool_calls=2,
        usage_resolver="evidence_v2", experience_hints=[route],
        experience_route_policy="p0_guard_v1",
        schema_profile="expansion-v1",
    )
    assert ok.status == "accepted"
    assert ok.experience_audit["routes_applied"]
    assert not ok.experience_audit.get("route_guard_blocks")


def test_p0_no_asset_prompt_messages_match_legacy(tmp_path):
    repo = _repo(tmp_path)
    ticket = _ticket()
    abstain = json.dumps({"resolution": "Abstain", "abstain_reason": "no evidence"})

    class RecordingModel(DummyModel):
        def __init__(self, responses):
            super().__init__(responses)
            self.calls = []

        def generate(self, messages):
            self.calls.append(messages)
            return super().generate(messages)

    legacy_model = RecordingModel([abstain])
    p0_model = RecordingModel([abstain])
    run_s0(
        ticket, repo, legacy_model, max_rounds=1, max_tool_calls=0,
        usage_resolver="evidence_v2", schema_profile="expansion-v1",
    )
    run_s0(
        ticket, repo, p0_model, max_rounds=1, max_tool_calls=0,
        usage_resolver="evidence_v2", schema_profile="expansion-v1",
        experience_route_policy="p0_guard_v1",
    )
    assert legacy_model.calls == p0_model.calls
