import inspect
from typing import Optional, Type, Union

from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext


def initialize_tools_from_list(
    tool_inputs: list[Union[Type[ExecutableTool], ExecutableTool]],
    context: Optional[FlexibleContext],
    owner_name: str,
) -> list[ExecutableTool]:
    final_tools_list: list[ExecutableTool] = []
    processed_names = set()

    if not tool_inputs:
        return []

    for tool_input in tool_inputs:
        tool_instance: Optional[ExecutableTool] = None
        tool_name = "Unknown"

        try:
            if inspect.isclass(tool_input) and issubclass(tool_input, ExecutableTool):
                tool_class = tool_input
                tool_name = getattr(tool_class, 'name', tool_class.__name__)
                if tool_name in processed_names:
                    continue
                if context is None:
                    print(f"Warning: Cannot instantiate tool class {tool_name} without context. Skipping.")
                    continue
                tool_instance = tool_class(context=context)
                processed_names.add(tool_name)

            elif isinstance(tool_input, ExecutableTool):
                tool_instance = tool_input
                tool_name = getattr(tool_instance, 'name', tool_instance.__class__.__name__)
                if tool_name in processed_names:
                    continue

                if hasattr(tool_instance, 'context') and context is not None:
                    if tool_instance.context is None or id(tool_instance.context) != id(context):
                        tool_instance.context = context
                    else:
                        pass
                processed_names.add(tool_name)

            else:
                print(f"Warning: Skipping invalid item in tools list: {tool_input} (Type: {type(tool_input)})")
                continue

            if tool_instance:
                required_attrs = ['name', 'description', 'execute', 'parameters']
                if not all(hasattr(tool_instance, attr) for attr in required_attrs):
                    print(
                        f"Warning: Tool instance {tool_name} is missing required attributes "
                        f"({required_attrs}) for Tool registration. Skipping."
                    )
                    continue

                execute_method = getattr(tool_instance, 'execute', None)
                if not callable(execute_method):
                    print(f"Warning: Tool instance {tool_name} has a non-callable 'execute' attribute. Skipping.")
                    continue

                final_tools_list.append(tool_instance)

        except Exception as e:
            print(f"Error: Processing tool '{tool_name}' failed: {e}")

    print(f"{owner_name} tools: {[t.name for t in final_tools_list]}")
    return final_tools_list


def build_tools_by_name(
    tool_inputs: list[Union[Type[ExecutableTool], ExecutableTool]],
    context: Optional[FlexibleContext],
    owner_name: str,
) -> dict[str, ExecutableTool]:
    initialized_tools = initialize_tools_from_list(tool_inputs, context, owner_name=owner_name)
    return {tool.name: tool for tool in initialized_tools}
