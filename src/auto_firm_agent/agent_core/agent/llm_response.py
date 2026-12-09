import json
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from auto_firm_agent.agent_core.common import Message
from auto_firm_agent.agent_core.agent.history import prepare_llm_request_messages
from auto_firm_agent.agent_core.agent.parse_feedback import parse_error_feedback_message
from auto_firm_agent.agent_core.agent.parse_recovery import (
    build_parse_fallback_response,
    build_parse_retry_exhausted_response,
)
from auto_firm_agent.agent_core.llmclient import LLMTransportError


@dataclass
class RunResponseResult:
    kind: str
    parsed_response: Dict[str, Any] | None = None
    should_continue: bool = False
    final_answer: Any = None


def get_and_parse_llm_response(agent: Any, prompt_messages: List[Message], iteration_number: int) -> Tuple[Dict[str, Any], str]:
    output_dir = agent.context.get("output")
    response_obj = agent.get_llm_response(prompt_messages, output_dir=output_dir)
    raw_response = response_obj["content"]
    print(f"LLM Raw Response (Iteration {iteration_number}):\n{raw_response}")
    agent.add_message("assistant", raw_response)
    parsed_response = agent._parse_llm_response(raw_response)
    print(f"Parsed LLM Response: {json.dumps(parsed_response, indent=2, ensure_ascii=False, default=str)}")
    if "error" in parsed_response:
        raise ValueError(f"Parsing error: {parsed_response['error']}: {parsed_response.get('message', 'Unknown error')}")
    return parsed_response, raw_response


def handle_sync_parse_failure(
    agent: Any,
    error_recorder: Any,
    error: Exception,
    raw_response: str,
    format_prompt: str,
    business_iterations: int,
) -> Tuple[bool, Any]:
    error_feedback_to_llm = parse_error_feedback_message(error, raw_response, format_prompt)
    should_continue = error_recorder.record_format_error(error_feedback_to_llm, business_iterations)
    return should_continue, error_recorder.final_answer


def handle_sync_transport_failure(
    agent: Any,
    error_recorder: Any,
    error: LLMTransportError,
    business_iterations: int,
) -> Any:
    return error_recorder.record_transport_error(error, business_iterations)


def next_sync_run_response(
    agent: Any,
    error_recorder: Any,
    format_prompt: str,
    iteration_number: int,
    business_iterations: int,
) -> RunResponseResult:
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
    raw_response = ""

    try:
        parsed_response, raw_response = get_and_parse_llm_response(
            agent,
            prompt_messages,
            iteration_number=iteration_number,
        )
    except LLMTransportError as e:
        print(f"LLM transport failed: {e}")
        final_answer = handle_sync_transport_failure(agent, error_recorder, e, business_iterations)
        return RunResponseResult(kind="technical_error", final_answer=final_answer)
    except Exception as e:
        print(f"Response parsing failed: {e}")
        should_continue, final_answer = handle_sync_parse_failure(
            agent,
            error_recorder,
            e,
            raw_response,
            format_prompt,
            business_iterations,
        )
        return RunResponseResult(
            kind="parse_error",
            should_continue=should_continue,
            final_answer=final_answer,
        )

    return RunResponseResult(kind="parsed", parsed_response=parsed_response)


def parsed_response_or_fallback(parsed_response: Dict[str, Any] | None) -> Dict[str, Any]:
    if parsed_response is None or "error" in parsed_response:
        return build_parse_fallback_response()
    return parsed_response


async def next_async_run_response(
    agent: Any,
    format_prompt: str,
    iteration_number: int,
) -> Dict[str, Any]:
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
    parsed_response = await parse_llm_response_with_retries_async(
        agent,
        prompt_messages,
        format_prompt=format_prompt,
        iteration_number=iteration_number,
    )
    if parsed_response is None or "error" in parsed_response:
        print("Failed to parse LLM response, using default error response")
    return parsed_response_or_fallback(parsed_response)


async def parse_llm_response_with_retries_async(
    agent: Any,
    prompt_messages: List[Message],
    format_prompt: str,
    iteration_number: int,
    max_parse_retries: int = 3,
) -> Dict[str, Any]:
    parsed_response = None
    raw_response = ""

    for retry_count in range(max_parse_retries):
        try:
            output_dir = agent.context.get("output")
            response_obj = await agent.get_llm_response_async(prompt_messages, output_dir=output_dir)
            raw_response = response_obj["content"]
            print(f"LLM Raw Response (Async Iteration {iteration_number}, Attempt {retry_count + 1}):\n{raw_response}")

            if retry_count == 0:
                agent.add_message("assistant", raw_response)
            parsed_response = agent._parse_llm_response(raw_response)
            print(f"Parsed LLM Response: {json.dumps(parsed_response, indent=2, ensure_ascii=False, default=str)}")

            if "error" in parsed_response:
                raise ValueError(f"Parsing error: {parsed_response['error']}: {parsed_response.get('message', 'Unknown error')}")

            break

        except Exception as e:
            if isinstance(e, LLMTransportError):
                return {
                    "status": "technical_error",
                    "error_type": "transport_error",
                    "transport_error_type": e.error_type,
                    "reason": str(e),
                }
            print(f"Response parsing failed (Async Attempt {retry_count + 1}/{max_parse_retries}): {e}")
            if retry_count < max_parse_retries - 1:
                error_feedback_to_llm = parse_error_feedback_message(e, raw_response, format_prompt)
                agent.add_message("user", error_feedback_to_llm, type="parse_error")
                prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
            else:
                print("Maximum retry attempts reached, failed to parse LLM response")
                parsed_response = build_parse_retry_exhausted_response(max_parse_retries)

    return parsed_response
