from typing import Any, Dict


def default_agent_output_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "thought": {
                "type": "string",
                "description": (
                    "Briefly analyze the current situation and decide the next action. "
                    "Keep this field concise; put detailed findings only in the final response."
                ),
            },
            "action": {
                "type": "string",
                "description": "Select the next action. Must be one of the available tool names, 'wait', or 'finish'.",
            },
            "action_input": {
                "oneOf": [
                    {"type": "object"},
                    {"type": "string"},
                ],
                "description": (
                    "Parameters for the tool call or the final response. If action is a tool name, "
                    "provide the required parameters for that tool (usually an object); if it's "
                    "'finish', provide the final response using 'final_response' as the key for "
                    "action_input (usually an object containing a string)."
                ),
            },
            "status": {
                "type": "string",
                "enum": ["continue", "complete"],
                "description": "Must be 'continue' (if a tool is selected) or 'complete' (if 'finish' is selected).",
            },
        },
        "required": ["thought", "action"],
    }
