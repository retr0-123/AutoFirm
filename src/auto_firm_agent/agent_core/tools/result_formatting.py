import json
from typing import Any

from auto_firm_agent.agent_core.context import FlexibleContext


def tool_result_keep_chars(context: FlexibleContext) -> int:
    try:
        return int(context.get("history_tool_keep_chars", 3000) or 3000)
    except (TypeError, ValueError):
        return 3000


def format_tool_result_for_history(
    tool_name: str,
    tool_input: dict[str, Any],
    result: Any,
    keep_chars: int,
) -> str:
    tool_input_str_for_log = json.dumps(tool_input, ensure_ascii=False, default=str)
    if result is None:
        result_str = "<No return value>"
    else:
        result_str = str(result)
        if not result_str.strip() and result_str != "":
            result_str = "<Empty string>"
    if keep_chars > 0 and len(result_str) > keep_chars:
        result_str = (
            f"{result_str[:keep_chars]}\n"
            f"[Tool result truncated before history: kept {keep_chars} of {len(result_str)} characters]"
        )
    return f"Tool: {tool_name}\nParameters: {tool_input_str_for_log}\nResult:\n {result_str}"
