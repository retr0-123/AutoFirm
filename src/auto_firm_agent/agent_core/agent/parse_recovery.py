from typing import Any, Dict


DEFAULT_PARSE_FAILURE_FINAL_RESPONSE = "Sorry, I encountered a technical issue and couldn't process your request correctly."
STREAM_PARSE_FORMATTING_FINAL_RESPONSE = "Sorry, I encountered a technical issue with response formatting."


def build_parse_retry_exhausted_response(max_parse_retries: int, stream: bool = False) -> Dict[str, Any]:
    final_response = STREAM_PARSE_FORMATTING_FINAL_RESPONSE if stream else DEFAULT_PARSE_FAILURE_FINAL_RESPONSE
    return {
        "error": "parse_error_max_retries",
        "thought": f"After {max_parse_retries} attempts, still unable to generate a valid formatted response",
        "action": "finish",
        "action_input": {"final_response": final_response},
        "status": "complete",
    }


def build_parse_fallback_response() -> Dict[str, Any]:
    return {
        "thought": "Failed to parse response",
        "action": "finish",
        "action_input": {"final_response": DEFAULT_PARSE_FAILURE_FINAL_RESPONSE},
        "status": "complete",
    }


def stream_parse_failed_conversation_entry() -> Dict[str, str]:
    return {
        "role": "error",
        "content": "Failed to parse response, cannot continue processing",
    }


def stream_parse_retry_exhausted_conversation_entry(max_parse_retries: int) -> Dict[str, str]:
    return {
        "role": "error",
        "content": f"After {max_parse_retries} attempts, still unable to parse LLM response",
    }
