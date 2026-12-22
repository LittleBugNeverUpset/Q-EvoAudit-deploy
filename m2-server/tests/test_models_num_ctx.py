from m2agent.models import OllamaModel


def test_ollama_num_ctx_option(monkeypatch):
    captured = {}

    class Response:
        status_code = 200

        def json(self):
            return {
                "message": {"content": "{}", "thinking": ""},
                "done_reason": "stop",
                "prompt_eval_count": 12,
                "eval_count": 3,
            }

    def fake_post(url, json=None, timeout=None):
        captured.update(json or {})
        return Response()

    import sys, types
    requests = types.ModuleType("requests")
    requests.post = fake_post
    monkeypatch.setitem(sys.modules, "requests", requests)
    schema = {"type": "object", "properties": {"x": {"type": "string"}}}
    model = OllamaModel("http://localhost:11434", "qwen2.5-coder:14b",
                        num_ctx=16384, max_tokens=4096, format_schema=schema,
                        think=False)
    assert model.generate([{"role": "user", "content": "x"}]) == "{}"
    assert captured["options"]["num_ctx"] == 16384
    assert captured["options"]["num_predict"] == 4096
    assert captured["format"] == schema
    assert captured["think"] is False
    assert "seed" not in captured["options"]
    assert model.last_meta == {
        "done_reason": "stop",
        "prompt_eval_count": 12,
        "eval_count": 3,
        "content_chars": 2,
        "has_thinking": False,
    }


def test_ollama_fixed_seed_option(monkeypatch):
    captured = {}

    class Response:
        status_code = 200

        def json(self):
            return {"message": {"content": "{}"}}

    def fake_post(url, json=None, timeout=None):
        captured.update(json or {})
        return Response()

    import sys, types
    requests = types.ModuleType("requests")
    requests.post = fake_post
    monkeypatch.setitem(sys.modules, "requests", requests)
    model = OllamaModel("http://localhost:11434", "qwen2.5-coder:14b", seed=11)
    assert model.generate([{"role": "user", "content": "x"}]) == "{}"
    assert captured["options"]["seed"] == 11
