from typing import Any


def build_parse_error_feedback(error: Exception, raw_response: str, format_prompt: str) -> str:
    return f"""
Your previous response could not be parsed or validated correctly due to: {str(error)}
The raw response started with: {raw_response[:200]}...

Please strictly follow the required JSON schema and formatting instructions.
Ensure all required fields are present and the JSON is well-formed.

Required schema:
{format_prompt}

Retry generating the response.
"""


def parse_error_feedback_message(error: Exception, raw_response: str, format_prompt: str) -> str:
    return build_parse_error_feedback(error, raw_response, format_prompt)


def build_stream_parse_error_feedback(error: Exception, raw_response: str, format_prompt: str) -> str:
    return f"""
Your previous response could not be parsed or validated: {str(error)}.
Raw response started with: {raw_response[:200]}...
Please strictly follow the required JSON schema:
{format_prompt}
Retry generating the response.
"""
