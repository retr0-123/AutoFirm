import json
from typing import Any, Dict, List

from auto_firm_agent.agent_core.agent.history import prepare_llm_request_messages
from auto_firm_agent.agent_core.agent.stream_events import (
    record_stream_assistant_response,
    record_stream_parse_error_feedback,
    record_stream_parse_retry_exhausted,
)
from auto_firm_agent.agent_core.common import Message


def parse_stream_llm_response_with_retries(
    agent: Any,
    conversation: List[Dict[str, Any]],
    prompt_messages: List[Message],
    format_prompt: str,
    mode_label: str,
    max_parse_retries: int = 3,
) -> Dict[str, Any]:
    parsed_response = None
    raw_response = ""

    for retry_count in range(max_parse_retries):
        print(f"----- Calling LLM ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}) -----")
        try:
            output_dir = agent.context.get("output")
            response_obj = agent.get_llm_response(prompt_messages, output_dir=output_dir)
            raw_response = response_obj["content"]
            print(f"----- LLM Raw Response (first 500) -----\n{raw_response[:500]}{'...' if len(raw_response)>500 else ''}\n" + "-" * 20)

            record_stream_assistant_response(agent, conversation, raw_response, retry_count)

            print(f"----- Parsing LLM Response ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}) -----")
            parsed_response = agent._parse_llm_response(raw_response)
            print(f"----- Parsed Result -----\n{json.dumps(parsed_response, indent=2, ensure_ascii=False)}\n" + "-" * 20)

            if "error" in parsed_response:
                raise ValueError(f"Parsing error: {parsed_response['error']}: {parsed_response.get('message', 'Unknown error')}")

            break

        except Exception as e:
            print(f"Response parsing failed ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}): {e}")
            if retry_count < max_parse_retries - 1:
                record_stream_parse_error_feedback(
                    agent,
                    conversation,
                    e,
                    raw_response,
                    format_prompt,
                )
                prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
            else:
                print(f"Maximum retry attempts reached, failed to parse LLM response ({mode_label})")
                parsed_response = record_stream_parse_retry_exhausted(conversation, max_parse_retries)

    return parsed_response


async def parse_stream_llm_response_with_retries_async(
    agent: Any,
    conversation: List[Dict[str, Any]],
    prompt_messages: List[Message],
    format_prompt: str,
    mode_label: str,
    max_parse_retries: int = 3,
) -> Dict[str, Any]:
    parsed_response = None
    raw_response = ""

    for retry_count in range(max_parse_retries):
        print(f"----- Calling LLM ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}) -----")
        try:
            output_dir = agent.context.get("output")
            response_obj = await agent.get_llm_response_async(prompt_messages, output_dir=output_dir)
            raw_response = response_obj["content"]
            print(f"----- LLM Raw Response (first 500) -----\n{raw_response[:500]}{'...' if len(raw_response)>500 else ''}\n" + "-" * 20)

            record_stream_assistant_response(agent, conversation, raw_response, retry_count)

            print(f"----- Parsing LLM Response ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}) -----")
            parsed_response = agent._parse_llm_response(raw_response)
            print(f"----- Parsed Result -----\n{json.dumps(parsed_response, indent=2, ensure_ascii=False)}\n" + "-" * 20)

            if "error" in parsed_response:
                raise ValueError(f"Parsing error: {parsed_response['error']}: {parsed_response.get('message', 'Unknown error')}")

            break

        except Exception as e:
            print(f"Response parsing failed ({mode_label}, Attempt {retry_count + 1}/{max_parse_retries}): {e}")
            if retry_count < max_parse_retries - 1:
                record_stream_parse_error_feedback(
                    agent,
                    conversation,
                    e,
                    raw_response,
                    format_prompt,
                )
                prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
            else:
                print(f"Maximum retry attempts reached, failed to parse LLM response ({mode_label})")
                parsed_response = record_stream_parse_retry_exhausted(conversation, max_parse_retries)

    return parsed_response
