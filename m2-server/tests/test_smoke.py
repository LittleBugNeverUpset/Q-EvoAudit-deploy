import json

import pytest

from m2agent.models import DummyModel
from m2agent.runner import run_ticket, save_trace
from m2agent.tools import BudgetExceeded, ToolError, Toolbox

TICKET = {
    "ticket_id": "T-2026-900001",
    "repo_id": "demo",
    "file": "src/A.java",
    "line": 3,
    "language": "java",
    "candidate": {"primitive": "AES", "call": "getInstance",
                  "unresolved_slots": ["key_size"], "literal_params": {}},
    "difficulty": "L1_Direct",
}

GOOD_FINAL = json.dumps({
    "action": "final", "primitive": "AES", "mode": "GCM", "curve": None,
    "key_size": 256, "usage": "Data_At_Rest_Encryption", "confidence": 0.9,
    "evidence_file_line": "src/A.java:3",
    "evidence_quote": 'Cipher.getInstance("AES/GCM/NoPadding")',
})


@pytest.fixture()
def repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text(
        'class A {\n  void f() throws Exception {\n'
        '    Cipher.getInstance("AES/GCM/NoPadding");\n  }\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "B.java").write_text(
        "class B {\n  private static final String CIPHER = \"AES/GCM/NoPadding\";\n"
        "  void g() throws Exception { Cipher.getInstance(CIPHER); }\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "app.yaml").write_text("jwt:\n  algorithm: RS256\n", encoding="utf-8")
    return tmp_path


def _tool(name, **args):
    return json.dumps({"action": "tool", "tool": name, "args": args})


def test_tools_and_budget(repo):
    box = Toolbox(repo, max_calls=1)
    assert "src/A.java:2-4" in box.inspect_code_window("src/A.java", 3, radius=1)
    assert "src/B.java:2" in box.trace_symbol_def("CIPHER", "src/A.java")
    assert "config/app.yaml:2" in box.lookup_config("algorithm")
    with pytest.raises(ToolError):
        box.inspect_code_window("../outside", 1)
    box.call("inspect_code_window", {"file": "src/A.java", "line": 3})
    with pytest.raises(BudgetExceeded):
        box.call("inspect_code_window", {"file": "src/A.java", "line": 3})


def test_find_calls_skips_java_method_definitions(repo):
    box = Toolbox(repo)
    assert box.find_calls("f") == "(no call sites)"
    (repo / "src" / "C.java").write_text(
        "class C { void h() { f(); } }\n",
        encoding="utf-8",
    )
    assert "src/C.java:1" in box.find_calls("f")


def test_runner_success(repo):
    model = DummyModel([_tool("inspect_code_window", file="src/A.java", line=3), GOOD_FINAL])
    trace = run_ticket(TICKET, repo, model, run_id="t1")
    assert trace.outcome.value == "success"
    assert trace.verifier.status.value == "passed"
    assert len(trace.steps) == 1


def test_runner_bad_evidence(repo):
    bad = GOOD_FINAL.replace('Cipher.getInstance(\\"AES/GCM/NoPadding\\")', "NOT_THERE")
    trace = run_ticket(TICKET, repo, DummyModel([bad]), verifier_retries=0, run_id="t2")
    assert trace.outcome.value == "fail"
    assert trace.output.resolution.value == "Failed_Evidence"


def test_save_trace(repo, tmp_path):
    trace = run_ticket(TICKET, repo, DummyModel([GOOD_FINAL]), run_id="t3")
    out = tmp_path / "traces.jsonl"
    save_trace(trace, out)
    assert json.loads(out.read_text(encoding="utf-8"))["ticket_id"] == TICKET["ticket_id"]


def test_cli_end_to_end(tmp_path, monkeypatch):
    from m2agent import cli

    root = tmp_path / "repos"
    repo = root / "demo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text(
        'class A {\n  void f() throws Exception {\n'
        '    Cipher.getInstance("AES/GCM/NoPadding");\n  }\n}\n',
        encoding="utf-8",
    )
    tickets = tmp_path / "tickets.jsonl"
    tickets.write_text(json.dumps(TICKET) + "\n", encoding="utf-8")
    out = tmp_path / "traces.jsonl"

    monkeypatch.setattr(
        cli, "build_model", lambda args: DummyModel([GOOD_FINAL])
    )
    code = cli.main(
        ["--tickets", str(tickets), "--repo-root", str(root), "--out", str(out)]
    )
    assert code == 0
    trace = json.loads(out.read_text(encoding="utf-8").strip())
    assert trace["outcome"] == "success"
    assert trace["verifier"]["status"] == "passed"
