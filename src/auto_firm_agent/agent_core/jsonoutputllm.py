import re
import json
from typing import List, Dict, Any, Callable, Optional

from auto_firm_agent.agent_core.basellm import BaseLLM
from auto_firm_agent.agent_core.llmclient import LLMClient
from auto_firm_agent.agent_core.common import Message


class JSONOutputLLM(BaseLLM):
    def __init__(
        self, 
        llm_client: Callable[[List[Message]], str],
        system_prompt: str = "You are a helpful AI assistant.",
        output_schema: Optional[Dict[str, Any]] = None
    ):
        self.output_schema = output_schema or {
            "type": "object",
            "properties": {
                "thought": {
                    "type": "string",
                    "description": "Thought process"
                },
                "response": {
                    "type": "string",
                    "description": "The final response to the user"
                }
            },
            "required": ["thought", "response"]
        }
        super().__init__(llm_client, system_prompt)
    
    def _get_response_format_prompt(self) -> str:
        output_schema_str = json.dumps(self.output_schema, ensure_ascii=False, indent=2)
        
        return f"""
You must respond in strict JSON format. Do not add any other text outside the JSON object.
Do not use markdown format (like ```json). Output a single JSON object directly.

The response must be a valid JSON object that conforms to the following schema:

{output_schema_str}

"""
    
    def _parse_llm_response(self, response_text: str) -> Dict[str, Any]:
        try:
            json_text = response_text.strip()
            fenced = re.match(r"^```(?:json)?\s*(\{.*\})\s*```$", json_text, re.DOTALL)
            if fenced:
                json_text = fenced.group(1)
            if not json_text.startswith("{"):
                raise json.JSONDecodeError("No valid JSON object found", response_text, 0)
            try:
                parsed, _end_index = json.JSONDecoder().raw_decode(json_text)
            except json.JSONDecodeError:
                try:
                    repaired_text = self._escape_embedded_double_quotes(json_text)
                    parsed, _end_index = json.JSONDecoder().raw_decode(repaired_text)
                except json.JSONDecodeError:
                    parsed = self._recover_action_payload(json_text)
            
            if not isinstance(parsed, dict):
                raise ValueError("Parsed result is not a JSON object")
            parsed = self._normalize_agent_payload(parsed)
                
            required_fields = self.output_schema.get("required", [])
            missing_fields = [field for field in required_fields if field not in parsed]
            if missing_fields:
                raise ValueError(f"Response is missing required fields: {', '.join(missing_fields)}")
            
            return parsed
            
        except json.JSONDecodeError as e:
            print(f"JSON parsing error: {e}. Response text (first 200 chars): '{response_text[:200]}'")
            raise
        except ValueError as e:
            print(f"JSON content validation error: {e}. Response text (first 200 chars): '{response_text[:200]}'")
            raise
        except Exception as e:
            print(f"Unknown error during response parsing: {e}. Response text (first 200 chars): '{response_text[:200]}'")
            raise

    def _normalize_agent_payload(self, parsed: Dict[str, Any]) -> Dict[str, Any]:
        if parsed.get("action"):
            return parsed
        tool_fields = [
            key for key, value in parsed.items()
            if key not in {"thought", "status"} and isinstance(value, dict)
        ]
        if len(tool_fields) == 1:
            parsed["action"] = tool_fields[0]
            parsed["action_input"] = parsed[tool_fields[0]]
            return parsed
        if self._is_direct_verification_payload(parsed):
            return {
                "thought": "Direct verifier verdict normalized to a finish action.",
                "action": "finish",
                "action_input": {"final_response": parsed},
                "status": "complete",
            }
        return parsed

    def _is_direct_verification_payload(self, parsed: Dict[str, Any]) -> bool:
        context = getattr(self, "context", None)
        if not context or not context.get("verification_kind"):
            return False
        return "grade" in parsed and "candidate_id" in parsed and any(
            field in parsed
            for field in (
                "artifact_correct",
                "source_controlled",
                "chain_complete",
                "security_impact",
            )
        )

    @staticmethod
    def _recover_action_payload(json_text: str) -> Dict[str, Any]:
        action_index = json_text.rfind('"action"')
        if action_index < 0:
            return JSONOutputLLM._incomplete_response_payload()
        try:
            candidate = "{" + json_text[action_index:]
            parsed, _end_index = json.JSONDecoder().raw_decode(candidate)
        except json.JSONDecodeError:
            return JSONOutputLLM._incomplete_response_payload()
        if not isinstance(parsed, dict) or "action" not in parsed:
            return JSONOutputLLM._incomplete_response_payload()
        parsed.setdefault("thought", "Recovered action after malformed response wrapper.")
        return parsed

    @staticmethod
    def _incomplete_response_payload() -> Dict[str, Any]:
        return {
            "thought": "The model response was incomplete.",
            "action": "finish",
            "action_input": {
                "final_response": {
                    "status": "technical_error",
                    "error_type": "incomplete_model_response",
                }
            },
            "status": "complete",
        }

    @staticmethod
    def _escape_embedded_double_quotes(text: str) -> str:
        output: list[str] = []
        in_string = False
        escaped = False
        for index, character in enumerate(text):
            if not in_string:
                if character == '"':
                    in_string = True
                output.append(character)
                continue
            if escaped:
                escaped = False
                output.append(character)
                continue
            if character == "\\":
                escaped = True
                output.append(character)
                continue
            if ord(character) < 0x20:
                output.append(f"\\u{ord(character):04x}")
                continue
            if character == '"':
                next_index = index + 1
                while next_index < len(text) and text[next_index].isspace():
                    next_index += 1
                closes_string = (
                    next_index >= len(text)
                    or text[next_index] in {",", ":", "}", "]"}
                )
                if closes_string:
                    in_string = False
                    output.append(character)
                    continue
                output.append("\\" + character)
                continue
            output.append(character)
        return "".join(output)

    def run(self, user_input: str = None) -> Any:
        if user_input:
            self.add_message("user", user_input)
        messages = self.get_messages()
        llm_response = self.get_llm_response(messages, stream=False)
        return self._parse_llm_response(llm_response.get("content"))

    async def arun(self, user_input: str = None) -> Any:
        if user_input:
            self.add_message("user", user_input)
        messages = self.get_messages()
        llm_response = await self.get_llm_response_async(messages, stream=False)
        return self._parse_llm_response(llm_response.get("content"))
