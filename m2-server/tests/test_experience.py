import json

import pytest

from m2agent.experience import (
    apply_experience_tool_routes,
    compile_tool_route,
    evidence_policy_violations,
    load_assets,
    make_asset,
    render_experience_hints,
    retrieve_assets,
    ticket_features,
    validate_asset,
    write_assets,
)
from m2agent.models import DummyModel
from m2agent.s0 import EvidenceGap, EvidenceUnit, build_messages, run_s0


def _ticket():
    return {
        "ticket_id": "T-2026-999999",
        "repo_id": "unseen_demo",
        "file": "src/private_module.py",
        "line": 10,
        "language": "python",
        "difficulty": "L4_Hard_Negative",
        "l4_subtype": "TEST_CODE",
        "source_rule_id": "py_jwt_encode",
        "candidate": {
            "primitive": "UNKNOWN",
            "call": "jwt.encode",
            "unresolved_slots": ["algorithm"],
            "literal_params": {"algorithm": "HS256"},
        },
    }


def _hint_asset(**overrides):
    kwargs = dict(
        asset_type="evidence_hint",
        title="Check JWT test defaults against source evidence",
        when={"language": "python", "call_family": "jwt.encode"},
        action={
            "guidance": "Inspect whether the algorithm is explicit or supplied by a fixture/default.",
            "checklist": ["find_calls", "inspect_code_window"],
            "avoid": ["Do not infer the algorithm from the repository name."],
        },
        tags=["jwt", "hmac", "test_default"],
        rationale="Failure cluster: omitted JWT algorithm is not always determinable.",
        status="kept",
        validation={"success_rate": 0.8},
    )
    kwargs.update(overrides)
    return make_asset(**kwargs)


def test_ticket_features_are_structural_only():
    features = ticket_features(_ticket())
    assert features["language"] == "python"
    assert features["call_family"] == "jwt.encode"
    assert features["l4"] is True
    assert "jwt" in features["api_tokens"]
    assert "repo_id" not in features
    assert "file" not in features
    assert "ticket_id" not in features


def test_evidence_policy_rejects_mapping_hash_suffix_to_key_size():
    bad_guidance = _hint_asset(asset_type="evidence_hint", action={
        "guidance": "Map the hash suffix (e.g., SHA-512) to the key size (512).",
        "checklist": [],
        "avoid": [],
    })
    bad_checklist = _hint_asset(asset_type="evidence_hint", action={
        "guidance": "Verify Java HMAC key size from algorithm string.",
        "checklist": ["Map the hash suffix (e.g., SHA-512) to the key size (512)."],
        "avoid": [],
    })
    assert "map_hash_to_key_size:guidance" in evidence_policy_violations(bad_guidance)
    assert "map_hash_to_key_size:checklist" in evidence_policy_violations(bad_checklist)


def test_asset_validation_rejects_repo_path_ticket_and_unsafe_action():
    with pytest.raises(ValueError):
        _hint_asset(when={"repo_id": "seed_pyjwt"})
    with pytest.raises(ValueError):
        _hint_asset(when={"file": "src/private.py"})
    with pytest.raises(ValueError):
        _hint_asset(action={"guidance": "Use T-2026-910001 as the answer"})
    with pytest.raises(ValueError):
        _hint_asset(asset_type="tool_route", action={"tool": "shell"})


def test_privacy_allows_algorithm_slashes_but_rejects_real_paths():
    asset = _hint_asset(action={
        "guidance": "Use AES/GCM/NoPadding and inspect whether the value is a fixture/default.",
    })
    assert validate_asset(asset) == []
    for bad in (
        "Inspect src/jwt/algorithms.py for the value",
        "Inspect jwt/api_jws before resolving",
        "Read private_module/constants",
        "Read /home/user/project/config.json",
        "Follow ../secrets.env before resolving",
        "Check https://example.invalid/private for the answer",
        "Open tests/test_algorithms.py",
    ):
        with pytest.raises(ValueError):
            _hint_asset(action={"guidance": bad})
    with pytest.raises(ValueError):
        _hint_asset(rationale="Derived from jwt/algorithms.py")
    with pytest.raises(ValueError):
        _hint_asset(provenance={"source": "unseen_pyjwt"})


def test_evidence_policy_rejects_unsupported_default_and_key_size_guessing():
    unsafe_default = _hint_asset(action={
        "guidance": "If no explicit algorithm is provided, assume the library default HS256.",
    })
    unsafe_key_size = _hint_asset(action={
        "guidance": "Determine key size based on the hash function (256 bits for SHA256).",
    })
    unsafe_list = _hint_asset(action={
        "guidance": "Resolve JWT HMAC parameters.",
        "checklist": ["Set key_size to 256, 384, or 512 bits respectively."],
    })
    safe_negated = _hint_asset(action={
        "guidance": "Do not assume the library default; verify the explicit callsite evidence.",
    })
    assert evidence_policy_violations(unsafe_default)
    assert evidence_policy_violations(unsafe_key_size)
    assert evidence_policy_violations(unsafe_list)
    assert evidence_policy_violations(safe_negated) == []


def _route_asset(**overrides):
    kwargs = dict(
        asset_type="tool_route",
        title="Look up key-size configuration",
        when={"language": "python", "call_family": "rsa.newkeys"},
        action={
            "tool": "lookup_config",
            "when_gap": "key_size",
            "expected_support": ["key_size"],
            "args_template": {"key_pattern": "key_bits|bits", "max_hits": 10},
        },
        status="kept",
    )
    kwargs.update(overrides)
    return make_asset(**kwargs)


def test_tool_route_requires_placeholders_for_files_and_known_gaps():
    assert validate_asset(_route_asset()) == []
    with pytest.raises(ValueError):
        _route_asset(action={
            "tool": "inspect_code_window", "when_gap": "key_size",
            "expected_support": ["key_size"],
            "args_template": {"file": "src/private.py", "line": 10},
        })
    with pytest.raises(ValueError):
        _route_asset(action={
            "tool": "trace_symbol_def", "when_gap": "unknown_field",
            "expected_support": ["curve"],
            "args_template": {"symbol": "{gap.field}", "from_file": "{repo.file}"},
        })


def test_tool_route_supports_pre_abstain_and_call_symbol_placeholder():
    ticket = _ticket()
    asset = _route_asset(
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
    )
    gap = EvidenceGap(field="primitive", gap_type="pre_abstain_route",
                      tool=None, args={})
    args = compile_tool_route(ticket, gap, asset)
    assert args == {"symbol": "encode", "from_file": "src/private_module.py"}
    applied = apply_experience_tool_routes([gap], [asset], ticket)
    assert applied[0]["tool"] == "trace_symbol_def"
    assert gap.supports == ["primitive", "mode"]
    with pytest.raises(ValueError):
        _route_asset(action={
            "tool": "trace_symbol_def",
            "when_gap": "primitive",
            "expected_support": ["primitive"],
            "allow_pre_abstain": "yes",
            "args_template": {"symbol": "{ticket.call_symbol}"},
        })


def test_tool_route_supports_pre_resolution_flag():
    asset = _route_asset(action={
        "tool": "grep_repo",
        "when_gap": ["primitive", "key_size"],
        "expected_support": ["primitive", "mode", "key_size"],
        "allow_pre_resolution": True,
        "args_template": {"pattern": "def key|return \""},
    })
    assert validate_asset(asset) == []
    rendered = render_experience_hints([asset])
    assert rendered[0]["allow_pre_resolution"] is True
    legacy = _route_asset(action={
        "tool": "grep_repo",
        "when_gap": "key_size",
        "expected_support": ["key_size"],
        "args_template": {"pattern": "def key"},
    })
    legacy_rendered = render_experience_hints([legacy])
    assert "allow_pre_resolution" not in legacy_rendered[0]
    with pytest.raises(ValueError):
        _route_asset(action={
            "tool": "grep_repo",
            "when_gap": "key_size",
            "expected_support": ["key_size"],
            "allow_pre_resolution": "yes",
            "args_template": {"pattern": "key"},
        })


def test_tool_route_compiles_placeholders_and_only_fills_missing_tool_by_default():
    ticket = _ticket()
    ticket["candidate"]["call"] = "rsa.newkeys"
    gap = EvidenceGap(
        field="key_size", gap_type="missing_value", why="key size missing",
        tool="grep_repo", args={"pattern": "bits"},
    )
    retrieved = retrieve_assets([_route_asset()], ticket_features(ticket), top_k=1)
    args = compile_tool_route(ticket, gap, retrieved[0])
    assert args == {"key_pattern": "key_bits|bits", "max_hits": 10}
    assert apply_experience_tool_routes([gap], retrieved, ticket) == []
    assert gap.tool == "grep_repo"
    applied = apply_experience_tool_routes(
        [gap], retrieved, ticket, only_missing=False)
    assert applied == [{
        "asset_id": retrieved[0]["asset_id"],
        "gap_field": "key_size",
        "tool": "lookup_config",
    }]
    assert gap.tool == "lookup_config"

    missing = EvidenceGap(
        field="key_size", gap_type="missing_value", why="key size missing",
        tool=None, args={},
    )
    filled = apply_experience_tool_routes([missing], retrieved, ticket)
    assert filled[0]["tool"] == "lookup_config"
    assert missing.tool == "lookup_config"


def test_run_s0_executes_retrieved_tool_route(tmp_path):
    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(
        "def make_key(bits):\n    key = rsa.newkeys(bits)\n", encoding="utf-8")
    (repo / "config.yaml").write_text("key_bits: 2048\n", encoding="utf-8")
    ticket = {
        "ticket_id": "T-2026-999998", "repo_id": "demo",
        "file": "src/a.py", "line": 2, "language": "python",
        "difficulty": "L1_Direct", "l4_subtype": None,
        "source_rule_id": "py_rsa_newkeys",
        "candidate": {
            "primitive": "RSA", "call": "rsa.newkeys",
            "unresolved_slots": ["key_size"], "literal_params": {},
        },
    }
    asset = _route_asset()
    retrieved = retrieve_assets([asset], ticket_features(ticket), top_k=1)
    model = DummyModel([
        json.dumps({
            "fact": {"primitive": "RSA", "key_size": None},
            "field_evidence": {"primitive": ["ev_0"]},
            "gaps": [{
                "field": "key_size", "gap_type": "missing_value",
                "why": "key size is not visible", "tool": "grep_repo",
                "args": {"pattern": "bits"},
            }],
            "confidence": 0.4,
        }),
        json.dumps({
            "fact": {"primitive": "RSA", "key_size": 2048},
            "field_evidence": {"primitive": ["ev_0"], "key_size": ["ev_3"]},
            "gaps": [], "confidence": 0.8,
        }),
    ])
    result = run_s0(
        ticket, repo, model, max_rounds=2, max_tool_calls=2,
        max_tasks_per_round=2, experience_hints=retrieved,
    )
    assert result.experience_audit["retrieved_asset_ids"] == [asset["asset_id"]]
    assert result.experience_audit["routes_applied"] == [{
        "asset_id": asset["asset_id"],
        "gap_field": "key_size", "tool": "lookup_config",
        "phase": "fallback", "round": 1,
    }]
    assert any(getattr(unit, "source_tool", None) == "lookup_config"
               for unit in result.evidence)


def test_two_stage_passive_route_stays_programmatic_and_runs_on_matching_gap(tmp_path):
    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(
        "def make_key(bits):\n    key = rsa.newkeys(bits)\n", encoding="utf-8")
    (repo / "config.yaml").write_text("key_bits: 2048\n", encoding="utf-8")
    ticket = {
        "ticket_id": "T-2026-999997", "repo_id": "demo",
        "file": "src/a.py", "line": 2, "language": "python",
        "difficulty": "L1_Direct", "l4_subtype": None,
        "source_rule_id": "py_rsa_newkeys",
        "candidate": {
            "primitive": "RSA", "call": "rsa.newkeys",
            "unresolved_slots": ["key_size"], "literal_params": {},
        },
    }
    retrieved = retrieve_assets(
        [_route_asset()], ticket_features(ticket), top_k=1,
        retrieval_mode="two_stage")
    assert retrieved[0]["retrieval_mode"] == "two_stage"
    assert render_experience_hints(retrieved) == []

    model = DummyModel([
        json.dumps({
            "fact": {"primitive": "RSA", "key_size": None},
            "field_evidence": {"primitive": ["ev_0"]},
            "gaps": [{
                "field": "key_size", "gap_type": "missing_value",
                "why": "key size is not visible", "tool": "grep_repo",
                "args": {"pattern": "bits"},
            }],
            "confidence": 0.4,
        }),
        json.dumps({
            "fact": {"primitive": "RSA", "key_size": 2048},
            "field_evidence": {"primitive": ["ev_0"], "key_size": ["ev_3"]},
            "gaps": [], "confidence": 0.8,
        }),
    ])
    result = run_s0(
        ticket, repo, model, max_rounds=2, max_tool_calls=2,
        max_tasks_per_round=2, experience_hints=retrieved,
    )
    assert result.experience_audit["delivery"] == "programmatic_only"
    assert result.experience_audit["injected_asset_ids"] == []
    assert result.experience_audit["routes_applied"] == [{
        "asset_id": retrieved[0]["asset_id"],
        "gap_field": "key_size", "tool": "lookup_config",
        "phase": "fallback", "round": 1,
    }]
    assert any(getattr(unit, "source_tool", None) == "lookup_config"
               for unit in result.evidence)


def test_asset_roundtrip_and_retrieval_ranking(tmp_path):
    specific = _hint_asset()
    generic = make_asset(
        asset_type="evidence_hint",
        title="Generic Python evidence check",
        when={"language": "python"},
        action={"guidance": "Verify claims against source evidence."},
        tags=["python"],
        status="passed",
        validation={"success_rate": 0.5},
    )
    rejected = _hint_asset(status="rejected", title="Rejected JWT hint")
    path = tmp_path / "assets.jsonl"
    write_assets(path, [generic, rejected, specific])
    loaded = load_assets(path)
    assert validate_asset(specific) == []

    retrieved = retrieve_assets(loaded, ticket_features(_ticket()), top_k=3)
    assert [item["asset_id"] for item in retrieved] == [
        specific["asset_id"], generic["asset_id"]]
    assert retrieved[0]["retrieval_score"] >= retrieved[1]["retrieval_score"]
    rendered = render_experience_hints(retrieved)
    assert rendered[0]["guidance"]
    assert "provenance" not in rendered[0]


def test_candidate_assets_require_explicit_trial_retrieval():
    candidate = _hint_asset(status="candidate")
    features = ticket_features(_ticket())
    assert retrieve_assets([candidate], features) == []
    retrieved = retrieve_assets(
        [candidate], features, statuses=("kept", "passed", "candidate"))
    assert [item["asset_id"] for item in retrieved] == [candidate["asset_id"]]


def _retrieval_ticket(language, call, primitive="UNKNOWN", difficulty="L2_Wrapper"):
    return {
        "ticket_id": "T-2026-999997",
        "repo_id": "demo",
        "language": language,
        "difficulty": difficulty,
        "l4_subtype": None,
        "source_rule_id": "demo_rule",
        "candidate": {
            "primitive": primitive,
            "call": call,
            "unresolved_slots": [],
            "literal_params": {},
        },
    }


def test_two_stage_retrieval_broadens_soft_context_with_primitive_safety():
    asset = make_asset(
        asset_type="evidence_hint",
        title="HMAC fixture key size",
        when={
            "language": "python", "call_family": "jwt.encode",
            "l4": True, "primitive_hint": "unknown",
        },
        action={"guidance": "Inspect the HMAC key fixture and count its bytes."},
        tags=["jwt", "hmac"],
        rationale="HMAC key size failures in JWT calls.",
        status="kept",
    )
    l2_hmac = ticket_features(_retrieval_ticket(
        "python", "jwt.encode", primitive="HMAC"))
    assert retrieve_assets(
        [asset], l2_hmac, retrieval_mode="strict") == []
    broad = retrieve_assets(
        [asset], l2_hmac, retrieval_mode="two_stage")
    assert len(broad) == 1
    assert broad[0]["retrieval_mode"] == "two_stage"
    assert broad[0]["mismatched_keys"] == ["l4", "primitive_hint"]
    assert "jwt" in broad[0]["matched_tokens"]

    # Primitive conflict, unknown primitive, and unrelated call families must
    # not be recalled by concrete-primitive assets through a generic call token.
    ecdsa_jwt = ticket_features(_retrieval_ticket(
        "python", "jwt.encode", primitive="ECDSA"))
    unknown_jwt = ticket_features(_retrieval_ticket(
        "python", "jwt.encode", primitive="UNKNOWN"))
    base64_call = ticket_features(_retrieval_ticket(
        "python", "base64.encode"))
    assert retrieve_assets([asset], ecdsa_jwt, retrieval_mode="two_stage") == []
    assert retrieve_assets([asset], unknown_jwt, retrieval_mode="two_stage") == []
    assert retrieve_assets([asset], base64_call, retrieval_mode="two_stage") == []

    # Language is a soft context signal when call/primitive anchors agree.
    java_jwt = ticket_features(_retrieval_ticket(
        "java", "jwt.encode", primitive="HMAC"))
    assert len(retrieve_assets(
        [asset], java_jwt, retrieval_mode="two_stage")) == 1


def test_two_stage_tool_route_requires_matching_language():
    route = make_asset(
        asset_type="tool_route",
        title="Trace ECDSA callsite definition",
        when={
            "language": "python", "call_family": "sign",
            "primitive_hint": "ecdsa",
        },
        action={
            "tool": "trace_symbol_def", "when_gap": "curve",
            "expected_support": ["curve"],
            "allow_pre_resolution": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        tags=["ecdsa", "curve", "tool_route"],
        status="kept",
    )
    python_ticket = ticket_features(_retrieval_ticket(
        "python", "sign", primitive="ECDSA"))
    java_ticket = ticket_features(_retrieval_ticket(
        "java", "sign", primitive="ECDSA"))
    assert len(retrieve_assets(
        [route], python_ticket, retrieval_mode="two_stage")) == 1
    assert retrieve_assets(
        [route], java_ticket, retrieval_mode="two_stage") == []


def test_two_stage_concrete_primitive_route_rejects_unknown_java_getinstance():
    route = make_asset(
        asset_type="tool_route",
        title="Trace ML-KEM getInstance definitions",
        when={
            "language": "java", "call_family": "getinstance",
            "primitive_hint": "ml-kem", "l4": False,
        },
        action={
            "tool": "trace_symbol_def", "when_gap": "primitive",
            "expected_support": ["primitive"],
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        tags=["ml-kem", "usage"],
        status="kept",
    )
    mlkem_ticket = ticket_features(_retrieval_ticket(
        "java", "getInstance", primitive="ML-KEM"))
    unknown_ticket = ticket_features(_retrieval_ticket(
        "java", "getInstance", primitive="UNKNOWN"))
    assert len(retrieve_assets([route], mlkem_ticket, retrieval_mode="two_stage")) == 1
    assert retrieve_assets([route], unknown_ticket, retrieval_mode="two_stage") == []


def test_two_stage_concrete_primitive_keeps_mldsa_and_slhdsa_distinct():
    route = make_asset(
        asset_type="tool_route",
        title="Trace ML-DSA signer definitions",
        when={
            "language": "java", "call_family": "getinstance",
            "primitive_hint": "ml-dsa", "l4": False,
        },
        action={
            "tool": "trace_symbol_def", "when_gap": "mode",
            "expected_support": ["mode"],
            "allow_pre_abstain": True,
            "args_template": {
                "symbol": "{ticket.call_symbol}", "from_file": "{ticket.file}",
            },
        },
        tags=["ml-dsa", "mode", "tool_route"],
        status="kept",
    )
    mldsa = ticket_features(_retrieval_ticket(
        "java", "getInstance", primitive="ML-DSA"))
    slhdsa = ticket_features(_retrieval_ticket(
        "java", "SLHDSASigner", primitive="SLH-DSA"))
    assert len(retrieve_assets(
        [route], mldsa, retrieval_mode="two_stage")) == 1
    assert retrieve_assets([route], slhdsa, retrieval_mode="two_stage") == []


def test_two_stage_retrieval_keeps_generic_assets_context_bound():
    generic = make_asset(
        asset_type="evidence_hint",
        title="Generic Python evidence check",
        when={"language": "python"},
        action={"guidance": "Verify claims against source evidence."},
        tags=["python"],
        status="kept",
    )
    python_ticket = ticket_features(_retrieval_ticket("python", "anything.call"))
    java_ticket = ticket_features(_retrieval_ticket("java", "anything.call"))
    assert len(retrieve_assets([generic], python_ticket, retrieval_mode="two_stage")) == 1
    assert retrieve_assets([generic], java_ticket, retrieval_mode="two_stage") == []
    with pytest.raises(ValueError):
        retrieve_assets([generic], python_ticket, retrieval_mode="unknown")


def test_build_messages_injects_optional_experience_hints():
    ticket = _ticket()
    evidence = [EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="preview",
        file_path=ticket["file"], start_line=1, end_line=20,
        raw_code="value = jwt.encode(payload, key)", source_tool="preview",
    )]
    base = build_messages(ticket, {"imports": []}, evidence)
    hinted = build_messages(
        ticket, {"imports": []}, evidence,
        experience_hints=[{
            "asset_id": "exp_demo123", "asset_type": "evidence_hint",
            "title": "Structural JWT hint",
            "action": {"guidance": "Check whether algorithm is explicit."},
        }],
    )
    assert "Retrieved experience hints" not in base[1]["content"]
    assert "Retrieved experience hints" not in base[0]["content"]
    assert "Retrieved experience hints" in hinted[0]["content"]
    assert "fields the base" in hinted[0]["content"]
    assert "call optional" in hinted[0]["content"]
    assert "Check whether algorithm is explicit" in hinted[0]["content"]
    assert "Retrieved experience hints" not in hinted[1]["content"]


def test_two_stage_passive_tool_route_is_not_injected_into_checklist():
    passive = {
        "asset_id": "exp_passive",
        "asset_type": "tool_route",
        "retrieval_mode": "two_stage",
        "title": "Inspect mode only when a mode gap exists",
        "action": {
            "tool": "inspect_code_window",
            "when_gap": "mode",
            "expected_support": ["mode"],
            "args_template": {
                "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20,
            },
            "allow_pre_abstain": False,
            "allow_pre_resolution": False,
        },
    }
    explicit = {
        **passive,
        "asset_id": "exp_explicit",
        "action": {
            **passive["action"],
            "allow_pre_abstain": True,
        },
    }
    assert render_experience_hints([passive]) == []
    rendered = render_experience_hints([explicit])
    assert [item["id"] for item in rendered] == ["exp_explicit"]


def test_s0_cli_retrieves_experience_assets_and_records_audit(tmp_path, monkeypatch, capsys):
    from m2agent import s0_cli

    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(
        "def test_case(key):\n    token = jwt.encode(claims, key)\n", encoding="utf-8")
    ticket = _ticket()
    ticket.update({"repo_id": "demo", "file": "src/a.py", "line": 2})
    tickets_path = tmp_path / "tickets.jsonl"
    tickets_path.write_text(json.dumps(ticket) + "\n", encoding="utf-8")
    assets_path = tmp_path / "assets.jsonl"
    write_assets(assets_path, [_hint_asset()])
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "S0": {"max_rounds": 1, "max_tool_calls": 0, "max_tasks_per_round": 0},
        "S2": {},
        "S3": {"usage_resolver": "evidence_v2"},
    }), encoding="utf-8")
    captured_messages = []

    class FakeOllama:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def generate(self, messages):
            captured_messages.extend(messages)
            return "not json"

    monkeypatch.setattr(s0_cli, "OllamaModel", FakeOllama)
    out = tmp_path / "results.jsonl"
    rc = s0_cli.main([
        "--tickets", str(tickets_path), "--repo-root", str(tmp_path / "repos"),
        "--out", str(out), "--backend", "ollama", "--model", "fake",
        "--scaffold-config", str(config_path), "--limit", "0",
        "--experience-assets", str(assets_path), "--experience-top-k", "1",
    ])
    assert rc == 0
    capsys.readouterr()
    row = json.loads(out.read_text(encoding="utf-8"))
    assert row["experience_audit"]["retrieved_count"] == 1
    assert any("Retrieved experience hints" in msg.get("content", "")
               for msg in captured_messages)


def test_s0_cli_requires_explicit_flag_for_candidate_assets(tmp_path, monkeypatch, capsys):
    from m2agent import s0_cli

    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(
        "def test_case(key):\n    token = jwt.encode(claims, key)\n", encoding="utf-8")
    ticket = _ticket()
    ticket.update({"repo_id": "demo", "file": "src/a.py", "line": 2})
    tickets_path = tmp_path / "tickets.jsonl"
    tickets_path.write_text(json.dumps(ticket) + "\n", encoding="utf-8")
    assets_path = tmp_path / "candidates.jsonl"
    write_assets(assets_path, [_hint_asset(status="candidate")])
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "S0": {"max_rounds": 1, "max_tool_calls": 0, "max_tasks_per_round": 0},
        "S2": {}, "S3": {"usage_resolver": "evidence_v2"},
    }), encoding="utf-8")

    class FakeOllama:
        def __init__(self, **kwargs):
            pass

        def generate(self, messages):
            return "not json"

    monkeypatch.setattr(s0_cli, "OllamaModel", FakeOllama)
    out = tmp_path / "results.jsonl"
    rc = s0_cli.main([
        "--tickets", str(tickets_path), "--repo-root", str(tmp_path / "repos"),
        "--out", str(out), "--backend", "ollama", "--model", "fake",
        "--scaffold-config", str(config_path), "--limit", "0",
        "--experience-assets", str(assets_path), "--experience-top-k", "1",
        "--experience-include-candidates",
    ])
    assert rc == 0
    capsys.readouterr()
    row = json.loads(out.read_text(encoding="utf-8"))
    assert row["experience_audit"]["retrieved_count"] == 1


def test_s0_cli_passes_temperature_and_records_summary(tmp_path, monkeypatch, capsys):
    from m2agent import s0_cli

    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("def test_case(key):\n    pass\n", encoding="utf-8")
    ticket = _ticket()
    ticket.update({"repo_id": "demo", "file": "src/a.py", "line": 2})
    tickets_path = tmp_path / "tickets.jsonl"
    tickets_path.write_text(json.dumps(ticket) + "\n", encoding="utf-8")
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "S0": {"max_rounds": 1, "max_tool_calls": 0, "max_tasks_per_round": 0},
        "S2": {}, "S3": {"usage_resolver": "evidence_v2"},
    }), encoding="utf-8")
    captured_kwargs = {}

    class FakeOllama:
        def __init__(self, **kwargs):
            captured_kwargs.update(kwargs)

        def generate(self, messages):
            return "not json"

    monkeypatch.setattr(s0_cli, "OllamaModel", FakeOllama)
    out = tmp_path / "results.jsonl"
    rc = s0_cli.main([
        "--tickets", str(tickets_path), "--repo-root", str(tmp_path / "repos"),
        "--out", str(out), "--backend", "ollama", "--model", "fake",
        "--scaffold-config", str(config_path), "--limit", "0",
        "--seed", "101", "--temperature", "0.3",
    ])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert captured_kwargs["temperature"] == 0.3
    assert captured_kwargs["seed"] == 101
    assert summary["temperature"] == 0.3
    assert summary["seed"] == 101


def test_asset_validation_rejects_malformed_code_like_call_family():
    malformed = [
        ("algorithm.kdf_type(algorithmalgorithm.kdf_hash_type()"
         "lengthl_csaltmessage_idinfostruct.pack()"
         "backenddefault_backend()).d"),
        "wk.public_key(0).encrypt",
        "foo(bar=1).baz",
        "foo..bar",
        "foo bar",
        "foo.",
        "get_raw_primitive().new_raw_encrypting_stream" + ".x" * 40,
    ]
    for value in malformed:
        with pytest.raises(ValueError):
            _hint_asset(when={"language": "python", "call_family": value})
        with pytest.raises(ValueError):
            _hint_asset(when={"language": "python",
                               "call_family": {"in": [value]}})
    for value in (
        "jwt.encode", "rsa.newkeys", "wk.public_key().encrypt",
        "get_raw_primitive().new_raw_decrypting_stream",
        "self._remaining_primitives.pop().new_raw_decrypting_stream",
    ):
        assert validate_asset(
            _hint_asset(when={"language": "python", "call_family": value})
        ) == []
    malformed_ticket = _retrieval_ticket(
        "python",
        "algorithm.kdf_type(algorithm=algorithm.kdf_hash_type(), "
        "length=L_C, salt=message_id).derive",
        primitive="HKDF",
    )
    assert ticket_features(malformed_ticket)["call_family"] == ""


def test_two_stage_kdf_and_stream_cipher_primitive_aliases():
    from m2agent.experience import _primitive_tokens_from_text

    expectations = {
        "HKDF": "hkdf",
        "hashlib.pbkdf2_hmac": "pbkdf2",
        "PBKDF2HMAC": "pbkdf2",
        "Argon2": "argon2",
        "Argon2BytesGenerator": "argon2",
        "ChaCha20": "chacha20",
        "ChaCha20-Poly1305": "chacha20",
        "SHA-256": "sha256",
        "SHA-512/256": "sha512",
        "SHA-224": "sha224",
        "bcrypt": "bcrypt",
        "scrypt": "scrypt",
    }
    for text, canonical in expectations.items():
        assert canonical in _primitive_tokens_from_text(text), text
    cases = [
        ("hashlib.pbkdf2_hmac", "PBKDF2HMAC", "PBKDF2", "PBKDF2"),
        ("algorithms.hkdf", "HKDF", "HKDF", "HKDF"),
        ("Argon2BytesGenerator", "Argon2BytesGenerator", "Argon2", "Argon2"),
        ("algorithms.chacha20", "SecretKeySpec", "ChaCha20", "ChaCha20"),
        ("hashlib.sha256", "hashlib.sha256", "SHA-256", "SHA-256"),
    ]
    for asset_call, ticket_call, ticket_primitive, title in cases:
        asset = make_asset(
            asset_type="evidence_hint",
            title=f"Inspect {title} evidence",
            when={"language": "python", "call_family": asset_call},
            action={"guidance": f"Verify the {title} parameter against source evidence."},
            tags=[title.lower()],
            status="kept",
        )
        ticket = _retrieval_ticket("python", ticket_call,
                                   primitive=ticket_primitive)
        retrieved = retrieve_assets(
            [asset], ticket_features(ticket), retrieval_mode="two_stage")
        assert len(retrieved) == 1, (asset_call, ticket_primitive)


def test_two_stage_generic_token_alone_cannot_anchor():
    generic = make_asset(
        asset_type="evidence_hint",
        title="Generic procedure",
        when={"language": "python", "api_tokens": ["algorithm", "mode"]},
        action={"guidance": "Verify algorithm and mode against source evidence."},
        tags=["algorithm"],
        status="kept",
    )
    ticket = _retrieval_ticket("java", "SecretKeySpec", primitive="ChaCha20")
    ticket["candidate"]["literal_params"] = {"algorithm": "ChaCha20"}
    assert retrieve_assets(
        [generic], ticket_features(ticket), retrieval_mode="two_stage") == []

    raw_bad = {
        "asset_id": "exp_bad",
        "asset_type": "evidence_hint",
        "title": "Verify HKDF mode from hash type argument",
        "when": {
            "call_family": (
                "algorithm.kdf_type(algorithmalgorithm.kdf_hash_type()"
                "lengthl_csaltmessage_idinfostruct.pack()"
                "backenddefault_backend()).d"),
            "language": "python",
            "primitive_hint": "unknown",
        },
        "action": {
            "guidance": "Inspect the HKDF hash type argument to identify the mode.",
            "checklist": ["Confirm the primitive is HKDF based on the kdf_type call."],
        },
        "tags": ["HKDF", "Python"],
        "rationale": "HKDF mode resolution.",
        "status": "candidate",
        "version": 1,
    }
    assert retrieve_assets(
        [raw_bad], ticket_features(ticket), statuses=("candidate",),
        retrieval_mode="two_stage") == []


def test_flagged_tool_route_checklist_requires_relevant_missing_field():
    route_mode = {
        "asset_id": "exp_mode_route",
        "asset_type": "tool_route",
        "retrieval_mode": "two_stage",
        "title": "Inspect mode only when mode is missing",
        "action": {
            "tool": "inspect_code_window",
            "when_gap": "mode",
            "expected_support": ["mode"],
            "args_template": {
                "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20,
            },
            "allow_pre_abstain": False,
            "allow_pre_resolution": True,
        },
    }
    ticket = _retrieval_ticket("python", "PBKDF2HMAC", primitive="PBKDF2")
    ticket["candidate"]["unresolved_slots"] = ["length", "iterations", "usage_role"]
    assert render_experience_hints([route_mode], ticket=ticket) == []
    ticket["candidate"]["unresolved_slots"] = ["key_size"]
    assert render_experience_hints([route_mode], ticket=ticket) == []

    route_key = {
        **route_mode,
        "asset_id": "exp_key_route",
        "action": {
            **route_mode["action"],
            "when_gap": ["primitive", "key_size"],
            "expected_support": ["primitive", "mode", "key_size"],
        },
    }
    rendered = render_experience_hints([route_key], ticket=ticket)
    assert [item["id"] for item in rendered] == ["exp_key_route"]

    evidence = [EvidenceUnit(
        evidence_id="ev_0", kind="local", summary="preview",
        file_path="src/a.py", start_line=1, end_line=20,
        raw_code="token = PBKDF2HMAC(length=32)", source_tool="preview",
    )]
    ticket_irrelevant = _retrieval_ticket("python", "PBKDF2HMAC", primitive="PBKDF2")
    ticket_irrelevant["candidate"]["unresolved_slots"] = ["usage_role"]
    base = build_messages(ticket_irrelevant, {"imports": []}, evidence)
    hinted = build_messages(
        ticket_irrelevant, {"imports": []}, evidence,
        experience_hints=[route_mode],
    )
    assert hinted == base


def test_two_stage_exact_language_rejects_cross_language_evidence_hint():
    asset = _hint_asset()
    java_jwt = ticket_features(_retrieval_ticket(
        "java", "jwt.encode", primitive="HMAC"))
    # Legacy two-stage keeps language soft for evidence_hint.
    assert len(retrieve_assets(
        [asset], java_jwt, retrieval_mode="two_stage")) == 1
    # The opt-in exact-language mode rejects the cross-language evidence hint.
    assert retrieve_assets(
        [asset], java_jwt, retrieval_mode="two_stage_exact_language") == []
    python_jwt = ticket_features(_retrieval_ticket(
        "python", "jwt.encode", primitive="HMAC"))
    exact = retrieve_assets(
        [asset], python_jwt, retrieval_mode="two_stage_exact_language")
    assert len(exact) == 1
    assert exact[0]["retrieval_mode"] == "two_stage_exact_language"


def test_two_stage_exact_language_keeps_passive_route_out_of_checklist():
    passive = {
        "asset_id": "exp_exact_passive",
        "asset_type": "tool_route",
        "retrieval_mode": "two_stage_exact_language",
        "title": "Inspect mode only when a mode gap exists",
        "action": {
            "tool": "inspect_code_window",
            "when_gap": "mode",
            "expected_support": ["mode"],
            "args_template": {
                "file": "{ticket.file}", "line": "{ticket.line}", "radius": 20,
            },
            "allow_pre_abstain": False,
            "allow_pre_resolution": False,
        },
    }
    explicit = {
        **passive,
        "asset_id": "exp_exact_explicit",
        "action": {**passive["action"], "allow_pre_abstain": True},
    }
    assert render_experience_hints([passive]) == []
    rendered = render_experience_hints([explicit])
    assert [item["id"] for item in rendered] == ["exp_exact_explicit"]


def test_s0_cli_reads_p0_policy_and_exact_language_from_s5_config(
        tmp_path, monkeypatch, capsys):
    from m2agent import s0_cli
    from m2agent.models import DummyModel

    repo = tmp_path / "repos" / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(
        "def test_case(key):\n    token = jwt.encode(claims, key)\n",
        encoding="utf-8")
    ticket = _ticket()
    ticket.update({"repo_id": "demo", "file": "src/a.py", "line": 2})
    tickets_path = tmp_path / "tickets.jsonl"
    tickets_path.write_text(json.dumps(ticket) + "\n", encoding="utf-8")
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "S0": {"max_rounds": 1, "max_tool_calls": 0, "max_tasks_per_round": 0},
        "S2": {}, "S3": {"usage_resolver": "evidence_v2"},
        "S5": {
            "experience_retrieval": "two_stage_exact_language",
            "experience_route_policy": "p0_guard_v1",
        },
    }), encoding="utf-8")
    captured = {}
    original_run_s0 = s0_cli.run_s0

    def wrapped_run_s0(*args, **kwargs):
        captured.update(kwargs)
        return original_run_s0(*args, **kwargs)

    class FakeOllama:
        def __init__(self, **kwargs):
            pass

        def generate(self, messages):
            return "not json"

    monkeypatch.setattr(s0_cli, "OllamaModel", FakeOllama)
    monkeypatch.setattr(s0_cli, "run_s0", wrapped_run_s0)
    out = tmp_path / "results.jsonl"
    rc = s0_cli.main([
        "--tickets", str(tickets_path), "--repo-root", str(tmp_path / "repos"),
        "--out", str(out), "--backend", "ollama", "--model", "fake",
        "--scaffold-config", str(config_path), "--limit", "0",
    ])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert '"experience_retrieval_mode": "two_stage_exact_language"' in stdout
    assert '"experience_route_policy": "p0_guard_v1"' in stdout
    assert captured["experience_route_policy"] == "p0_guard_v1"
