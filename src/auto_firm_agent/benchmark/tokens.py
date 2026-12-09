import json
from pathlib import Path

from auto_firm_agent.benchmark.models import TokenUsage


def parse_openai_usage(payload: dict[str, object]) -> TokenUsage:
    usage = payload.get("usage") if "usage" in payload else payload
    if not isinstance(usage, dict):
        return TokenUsage(None, None, None, "unknown")
    prompt = _int_or_none(usage.get("prompt_tokens"))
    completion = _int_or_none(usage.get("completion_tokens"))
    total = _int_or_none(usage.get("total_tokens"))
    if prompt is None and completion is None and total is None:
        return TokenUsage(None, None, None, "unknown")
    return TokenUsage(prompt, completion, total, "api")


def append_token_usage(path: Path, run_id: str, model: str, usage: TokenUsage) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "run_id": run_id,
        "model": model,
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "total_tokens": usage.total_tokens,
        "source": usage.source,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) else None
