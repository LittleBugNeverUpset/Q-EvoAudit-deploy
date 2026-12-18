import json
from pathlib import Path

from m2agent.cards import (
    load_library,
    render_cards,
    select_cards,
    select_playbook,
)
from m2agent.models import DummyModel
from m2agent.runner import PROMPT_VERSION, build_messages, run_ticket

DATA = Path(__file__).resolve().parents[1] / "data"


def _ticket(**overrides):
    ticket = {
        "ticket_id": "T-0001",
        "repo_id": "demo",
        "file": "ssh/HostKeyProvider.java",
        "line": 3,
        "language": "java",
        "difficulty": "L1_Direct",
        "l4_subtype": None,
        "notes": "SSH host key generation",
        "candidate": {"primitive": "RSA", "call": "KeyPairGenerator.getInstance"},
    }
    ticket.update(overrides)
    return ticket


def test_assets_load_and_are_admitted():
    cards = load_library(DATA / "experience_cards.jsonl")
    playbooks = load_library(DATA / "playbooks.jsonl")
    assert len(cards) == 3
    assert len(playbooks) == 2
    assert all(card["status"] == "passed" for card in cards + playbooks)


def test_select_ssh_card_and_playbook():
    cards = load_library(DATA / "experience_cards.jsonl")
    playbooks = load_library(DATA / "playbooks.jsonl")
    text = "ssh hostkeyprovider keypairgenerator host key"
    chosen = select_cards(cards, "RSA", text)
    assert "card_ssh_hostkey_signing_usage" in [c["artifact_id"] for c in chosen]
    pb = select_playbook(playbooks, "RSA", text)
    assert pb is not None and pb["artifact_id"] == "playbook_ssh_hostkey"


def test_select_tls_card():
    cards = load_library(DATA / "experience_cards.jsonl")
    chosen = select_cards(cards, "HMAC", "tls recordlayer transcript maccontext")
    assert "card_tls_transport_usage" in [c["artifact_id"] for c in chosen]


def test_prompt_injects_cards_but_not_for_l4():
    cards = load_library(DATA / "experience_cards.jsonl")
    playbooks = load_library(DATA / "playbooks.jsonl")
    preview = 'class HostKeyProvider { KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); }'
    messages = build_messages(_ticket(), preview, cards=cards, playbooks=playbooks)
    assert "Experience cards" in messages[1]["content"]
    assert "card_ssh_hostkey_signing_usage" in messages[1]["content"]

    l4 = _ticket(difficulty="L4_Hard_Negative", l4_subtype="TEST_CODE")
    messages_l4 = build_messages(l4, preview, cards=cards, playbooks=playbooks)
    assert "Experience cards" not in messages_l4[1]["content"]


def test_prompt_without_cards_is_unchanged_shape():
    messages = build_messages(_ticket(), "x = 1")
    assert "Experience cards" not in messages[1]["content"]
    assert PROMPT_VERSION == "m2.v6"


def test_render_card_contains_warning():
    cards = load_library(DATA / "experience_cards.jsonl")
    text = render_cards(cards[:1])
    assert "pitfall" in text and "check" in text


def test_only_passed_assets_are_used(tmp_path):
    path = tmp_path / "cards.jsonl"
    payload = {
        "artifact_id": "card_pending",
        "type": "experience_card",
        "version": 1,
        "source_traces": ["x"],
        "source_labels": [],
        "content": {
            "trigger_primitives": ["RSA"],
            "context_clues": ["ssh"],
            "pitfall_warning": "x",
            "verification_rule": "y",
        },
        "status": "pending",
        "created_by": "t",
        "created_at": "2026-12-09T00:00:00Z",
    }
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    assert select_cards(load_library(path), "RSA", "ssh") == []


def test_run_ticket_with_cards_end_to_end(tmp_path):
    (tmp_path / "ssh").mkdir()
    (tmp_path / "ssh" / "HostKeyProvider.java").write_text(
        "class HostKeyProvider {\n"
        "  void f() throws Exception {\n"
        '    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    ticket = _ticket(ticket_id="T-2026-999999", file="ssh/HostKeyProvider.java", line=3)
    final = json.dumps({
        "action": "final", "primitive": "RSA", "mode": None, "curve": None,
        "key_size": 3072, "usage": "Authentication_Signature", "confidence": 0.9,
        "evidence_file_line": "ssh/HostKeyProvider.java:3",
        "evidence_quote": 'KeyPairGenerator.getInstance("RSA")',
    })
    cards = load_library(DATA / "experience_cards.jsonl")
    playbooks = load_library(DATA / "playbooks.jsonl")
    trace = run_ticket(ticket, tmp_path, DummyModel([final]), cards=cards, playbooks=playbooks,
                       run_id="card-e2e")
    assert trace.outcome.value == "success"
    assert trace.output.usage.value == "Authentication_Signature"
    assert trace.prompt_version == "m2.v6"
