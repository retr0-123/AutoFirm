import json
from typing import Mapping

from auto_firm_agent.agent_core.basetool import ExecutableTool


def format_tools_for_prompt(tools: Mapping[str, ExecutableTool]) -> str:
    if not tools:
        return "Current no available tools."

    return "\n\n".join(tool.format_for_prompt() for tool in tools.values())


def build_initial_system_message_content(
    system_prompt: str,
    tools: Mapping[str, ExecutableTool],
    format_section: str,
) -> str:
    full_content = f"{system_prompt}\n\n"
    if tools:
        tool_section = format_tools_for_prompt(tools)
        full_content += f"Current available tools:\n{tool_section}\n\n"

        if _has_background_capable_tool(tools):
            full_content += "**Background Execution & Task Scheduling**:\n"
            full_content += "- Set `run_in_background: true` in action_input to run tasks asynchronously.\n"
            full_content += "- Results from background tasks are automatically injected when they complete.\n"
            full_content += "- Use 'wait' action when you need background results before proceeding.\n\n"
            full_content += "Scheduling Strategy (avoid omissions & duplicates, maximize efficiency):\n"
            full_content += "1. Identify independent tasks and launch them in background if you don't immediately need results.\n"
            full_content += "2. Continue with other work while background tasks run in parallel.\n"
            full_content += "3. Use 'wait' when dependent tasks require background results.\n"
            full_content += "4. Track all launched background tasks mentally to avoid duplicates.\n"
            full_content += "5. Before 'finish', ensure all background tasks are complete and results incorporated.\n\n"
    else:
        full_content += "Current no available tools.\n\n"

    full_content += f"Response format requirements:\n{format_section}"
    return full_content


def record_initial_system_message(
    agent: object,
    system_prompt: str,
    tools: Mapping[str, ExecutableTool],
    format_section: str,
) -> str:
    content = build_initial_system_message_content(system_prompt, tools, format_section)
    agent.add_message("system", content)
    return content


def append_final_output_schema_prompt(base_prompt: str, final_output_schema: object) -> str:
    if not final_output_schema:
        return base_prompt

    final_schema_str = json.dumps(final_output_schema, ensure_ascii=False, indent=2)
    final_prompt_part = f"""

--- Final Output Schema ---
When you use the 'finish' action, the value of the 'final_response' key in 'action_input' must be a JSON object that conforms to the following schema:

{final_schema_str}
"""
    return base_prompt + final_prompt_part


def _has_background_capable_tool(tools: Mapping[str, ExecutableTool]) -> bool:
    for tool in tools.values():
        if hasattr(tool, "parameters") and isinstance(tool.parameters, dict):
            properties = tool.parameters.get("properties", {})
            if "run_in_background" in properties:
                return True
    return False
