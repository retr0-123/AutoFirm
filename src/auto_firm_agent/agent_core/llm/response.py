from typing import Any, Dict, List


ZERO_USAGE = {
    "prompt_tokens": 0,
    "completion_tokens": 0,
    "total_tokens": 0,
    "cached_tokens": 0,
    "reasoning_tokens": 0,
}


def build_chat_request_kwargs(
    model: str,
    messages: List[Dict[str, Any]],
    temperature: Any,
    stream: bool,
    timeout: Any,
    seed: int = 42,
    max_tokens: int | None = None,
    reasoning_enabled: bool | None = None,
    structured_output_enabled: bool = False,
) -> Dict[str, Any]:
    kwargs = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "stream": stream,
        "timeout": timeout,
        "seed": seed,
    }
    if max_tokens is not None:
        kwargs["max_tokens"] = max_tokens
    if reasoning_enabled is not None:
        kwargs["extra_body"] = {
            "thinking": {"type": "enabled" if reasoning_enabled else "disabled"}
        }
    if structured_output_enabled:
        kwargs["response_format"] = {"type": "json_object"}
    return kwargs


def usage_from_response(response: Any) -> Dict[str, int]:
    try:
        prompt_details = getattr(response.usage, "prompt_tokens_details", None)
        completion_details = getattr(response.usage, "completion_tokens_details", None)
        return {
            "prompt_tokens": response.usage.prompt_tokens,
            "completion_tokens": response.usage.completion_tokens,
            "total_tokens": response.usage.total_tokens,
            "cached_tokens": int(getattr(prompt_details, "cached_tokens", 0) or 0),
            "reasoning_tokens": int(getattr(completion_details, "reasoning_tokens", 0) or 0),
        }
    except Exception:
        return dict(ZERO_USAGE)


def build_chat_completion_result(response: Any, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "content": response.choices[0].message.content,
        "usage": usage_from_response(response),
        "prompt_messages": messages,
    }


def build_stream_completion_result(content: str, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "content": content,
        "usage": dict(ZERO_USAGE),
        "prompt_messages": messages,
    }
