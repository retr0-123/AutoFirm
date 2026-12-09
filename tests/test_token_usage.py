import json

from auto_firm_agent.benchmark.tokens import TokenUsage, append_token_usage, parse_openai_usage


def test_parse_openai_usage_prefers_api_usage_fields():
    usage = parse_openai_usage({"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17})

    assert usage == TokenUsage(prompt_tokens=12, completion_tokens=5, total_tokens=17, source="api")


def test_parse_openai_usage_marks_missing_usage_unknown():
    usage = parse_openai_usage({})

    assert usage == TokenUsage(prompt_tokens=None, completion_tokens=None, total_tokens=None, source="unknown")


def test_append_token_usage_writes_jsonl(tmp_path):
    path = tmp_path / "tokens.jsonl"
    append_token_usage(path, run_id="fw-001/full", model="deepseek-chat", usage=TokenUsage(1, 2, 3, "api"))

    row = json.loads(path.read_text(encoding="utf-8"))
    assert row == {
        "run_id": "fw-001/full",
        "model": "deepseek-chat",
        "prompt_tokens": 1,
        "completion_tokens": 2,
        "total_tokens": 3,
        "source": "api",
    }
