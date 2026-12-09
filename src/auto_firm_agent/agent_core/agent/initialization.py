import asyncio
from typing import Any, Dict, List, Optional, Type, Union

from auto_firm_agent.agent_core.agent.logging import initialize_agent_identity
from auto_firm_agent.agent_core.agent.output_schema import default_agent_output_schema
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.historystrategy import HistoryStrategy
from auto_firm_agent.agent_core.llmclient import LLMClient
from auto_firm_agent.agent_core.tools.execution import build_tool_executors
from auto_firm_agent.agent_core.tools.initialization import build_tools_by_name


def initialize_base_agent_state(
    agent: Any,
    llm_client: Optional[LLMClient],
    tools: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]],
    system_prompt: str,
    output_schema: Optional[Dict[str, Any]],
    max_iterations: int,
    history_strategy: Optional[HistoryStrategy],
    messages_filters: Optional[List[Dict[str, str]]],
    context: Optional[FlexibleContext],
    agent_instance_name: Optional[str],
    owner_name: str,
) -> None:
    agent.context = context if context is not None else FlexibleContext()
    agent.llm_client = llm_client or LLMClient(llm_overrides=agent.context.get("llm_overrides"))
    agent.tool_configs = tools if tools is not None else []
    agent.system_prompt = system_prompt
    agent.max_iterations = max_iterations
    agent.history_strategy = history_strategy
    if messages_filters is not None:
        agent.messages_filters = messages_filters
    agent.background_tasks: Dict[str, asyncio.Task] = {}
    agent.background_jobs: Dict[str, Dict] = {}

    log_identifier = agent_instance_name or owner_name
    initialize_agent_identity(agent, log_identifier, owner_name)

    agent.tools = build_tools_by_name(
        agent.tool_configs,
        agent.context,
        owner_name=owner_name,
    )
    agent._execute_tool, agent._execute_tool_async = build_tool_executors(agent)

    agent.output_schema = output_schema or default_agent_output_schema()
    agent.final_output_schema = None
