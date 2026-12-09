"""
PlannerAgent - File Analysis Agent that stores results after analysis.
"""
import json
import os
import re
from typing import Dict, List, Any, Optional, Type, Union

from auto_firm_agent.agent_core.baseagent import BaseAgent
from auto_firm_agent.agent_core.firmware.tools import FlexibleContext, ExecutableTool, GetContextInfoTool, ShellExecutorTool
from auto_firm_agent.agent_core.firmware.knowagent import KnowledgeBaseAgent
from auto_firm_agent.agent_core.firmware.kb_schema import FINDING_SCHEMA_REQUIRED_FIELDS
from auto_firm_agent.agent_core.firmware.tools.kb_store import StoreFindingsTool
from auto_firm_agent.agent_core.firmware.prompt.response_format import SHARED_RESPONSE_FORMAT_BLOCK
from auto_firm_agent.agent_core.firmware.prompt.planner_prompt import DEFAULT_FILE_SYSTEM_PROMPT
from auto_firm_agent.agent_core.firmware.prompt.function_prompt import DEFAULT_FUNCTION_SYSTEM_PROMPT
from auto_firm_agent.agent_core.firmware.prompt.kb_prompt import kb_system_prompt_for_mode


DEFAULT_TOOL_CLASSES: List[Union[Type[ExecutableTool], ExecutableTool]] = [
    GetContextInfoTool, ShellExecutorTool
]


class PlannerAgent(BaseAgent):
    """File Analysis Agent (receives external Context, dependencies injected externally, includes tool execution environment and objects), and stores results after analysis."""

    def __init__(
        self,
        tools: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
        system_prompt: str = None,
        output_schema: Optional[Dict[str, Any]] = None,
        max_iterations: int = 50,
        history_strategy = None,
        context: Optional[FlexibleContext] = None,
        messages_filters: List[Dict[str, str]] = None,
        **extra_params: Any
    ):
        self.file_path = context.get("file_path") if context else None
        self.file_name = os.path.basename(self.file_path) if self.file_path else None
        self.current_dir = context.get("current_dir")

        tools_to_pass = tools if tools is not None else DEFAULT_TOOL_CLASSES
        self.messages_filters = messages_filters if messages_filters else [{'from': context.get('base_path')+os.path.sep, 'to': ''}, {'from': 'user_name', 'to': 'user'}] if context and context.get('base_path') else []
        
        super().__init__(
            tools=tools_to_pass, 
            system_prompt=system_prompt, 
            output_schema=output_schema, 
            max_iterations=max_iterations, 
            history_strategy=history_strategy, 
            context=context,
            messages_filters=self.messages_filters,
            **extra_params
        )

        knowledge_mode = self.context.get("knowledge_mode", "layered")
        kb_context = self.context.copy()
        self.kb_storage_agent = KnowledgeBaseAgent(
            context=kb_context,
            system_prompt=kb_system_prompt_for_mode(knowledge_mode),
        )
   
    def run(self, user_input: str = None) -> Any:

        result = super().run(user_input=user_input)
        findings = str(result)
        
        if self.kb_storage_agent is not None:
            structured_findings = extract_structured_findings(result)
            if structured_findings:
                StoreFindingsTool(self.context).execute(structured_findings)
            elif _needs_kb_storage_triage(result):
                store_prompt = (
                    f"New analysis results are as follows:\n"
                    f"{findings}\n\n"
                    f"Based on the above analysis results, your current task is to determine whether they are critical. "
                    f"If they do, you need to store and organize the analysis results."
                    f"User's core requirement is: {self.context.get('user_input', 'Not provided')}\n"
                )
                self.kb_storage_agent.run(user_input=store_prompt)

        return findings


FUNCTION_ANALYSIS_TOOLS = []


def extract_structured_findings(result: Any) -> List[Dict[str, Any]]:
    candidate = _coerce_json_like(result)
    findings = _findings_from_json_like(candidate)
    return [finding for finding in findings if _is_supported_finding(finding)]


def _coerce_json_like(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return value

    text = value.strip()
    if not text:
        return value

    fenced_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    if fenced_match:
        text = fenced_match.group(1).strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return value


def _findings_from_json_like(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if not isinstance(value, dict):
        return []

    findings = value.get("findings")
    if isinstance(findings, list):
        return [item for item in findings if isinstance(item, dict)]

    for nested_key in ("final_response", "response", "result"):
        nested_value = value.get(nested_key)
        nested_findings = _findings_from_json_like(_coerce_json_like(nested_value))
        if nested_findings:
            return nested_findings

    return [value] if _is_supported_finding(value) else []


def _is_supported_finding(value: Dict[str, Any]) -> bool:
    return all(value.get(field) for field in FINDING_SCHEMA_REQUIRED_FIELDS)


def _needs_kb_storage_triage(result: Any) -> bool:
    candidate = _coerce_json_like(result)
    if isinstance(candidate, dict) and candidate.get("findings") == []:
        return False
    if isinstance(candidate, list) and not candidate:
        return False

    text = _result_text(result)
    if not text:
        return False

    normalized = text.lower()
    if "max iterations reached but no answer found" in normalized:
        return False
    if "max iterations reached before finish" in normalized and not _has_finding_markers(normalized):
        return False

    no_finding_markers = (
        "findings\": []",
        "findings': []",
        "findings: []",
        "no supported finding",
        "no supported findings",
        "no evidence-backed finding",
        "no evidence-backed findings",
        "no findings",
        "no vulnerability",
        "nothing to store",
    )
    if any(marker in normalized for marker in no_finding_markers):
        return False

    return _has_finding_markers(normalized)


def _result_text(result: Any) -> str:
    if isinstance(result, str):
        return result.strip()
    if isinstance(result, (dict, list)):
        return json.dumps(result, ensure_ascii=False, default=str)
    return str(result).strip()


def _has_finding_markers(normalized_text: str) -> bool:
    schema_markers = (
        "location",
        "description",
        "link_identifiers",
        "code_snippet",
        "risk_score",
        "confidence",
        "poc",
        "exploit sketch",
        "binary coverage",
    )
    marker_count = sum(1 for marker in schema_markers if marker in normalized_text)
    return marker_count >= 3
