from typing import Any, Dict, List

from auto_firm_agent.agent_core.agent.history import prepare_llm_request_messages
from auto_firm_agent.agent_core.agent.stream_events import stream_parse_fallback_response_and_maybe_event
from auto_firm_agent.agent_core.agent.stream_llm_response import (
    parse_stream_llm_response_with_retries,
    parse_stream_llm_response_with_retries_async,
)


def parse_next_stream_response(
    agent: Any,
    conversation: List[Dict[str, Any]],
    format_prompt: str,
    mode_label: str,
    max_parse_retries: int = 3,
) -> Dict[str, Any]:
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
    parsed_response = parse_stream_llm_response_with_retries(
        agent,
        conversation,
        prompt_messages,
        format_prompt=format_prompt,
        mode_label=mode_label,
        max_parse_retries=max_parse_retries,
    )
    if parsed_response is None or "error" in parsed_response:
        print(f"Failed to parse LLM response, using default error response ({mode_label})")
        parsed_response = stream_parse_fallback_response_and_maybe_event(conversation)
    return parsed_response


async def parse_next_stream_response_async(
    agent: Any,
    conversation: List[Dict[str, Any]],
    format_prompt: str,
    mode_label: str,
    max_parse_retries: int = 3,
) -> Dict[str, Any]:
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
    parsed_response = await parse_stream_llm_response_with_retries_async(
        agent,
        conversation,
        prompt_messages,
        format_prompt=format_prompt,
        mode_label=mode_label,
        max_parse_retries=max_parse_retries,
    )
    if parsed_response is None or "error" in parsed_response:
        print(f"Failed to parse LLM response, using default error response ({mode_label})")
        parsed_response = stream_parse_fallback_response_and_maybe_event(conversation)
    return parsed_response
