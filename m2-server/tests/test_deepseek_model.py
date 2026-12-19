import json

import pytest

from m2agent.models import DeepSeekModel, ModelError


def test_deepseek_body_uses_json_and_thinking(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-secret")
    model = DeepSeekModel(model="deepseek-v4-pro")
    body = model._body([{"role": "user", "content": "return json"}])
    assert body["model"] == "deepseek-v4-pro"
    assert body["response_format"] == {"type": "json_object"}
    assert body["thinking"] == {"type": "enabled"}
    assert body["reasoning_effort"] == "high"
    assert body["stream"] is False
    assert "test-secret" not in json.dumps(body)


def test_deepseek_requires_api_key(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(ModelError, match="DEEPSEEK_API_KEY"):
        DeepSeekModel()
