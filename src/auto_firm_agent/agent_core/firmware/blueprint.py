from typing import List, Optional, Type, Union

from auto_firm_agent.agent_core.core.assistants import BaseAssistant, ParallelBaseAssistant
from auto_firm_agent.agent_core.core.builder import AgentConfig, AssistantToolConfig
from auto_firm_agent.agent_core.firmware.delegator import (
    DeepDirectoryAnalysisAssistant,
    DeepFileAnalysisAssistant,
    ParallelDeepDirectoryAnalysisDelegator,
    ParallelDeepFileAnalysisDelegator,
    ParallelFunctionDelegator,
)
from auto_firm_agent.agent_core.firmware.executor_agent import ExecutorAgent, DEFAULT_TOOL_CLASSES
from auto_firm_agent.agent_core.firmware.knowagent import KnowledgeBaseAgent, ListUniqueValuesTool, QueryFindingsTool, StoreFindingsTool
from auto_firm_agent.agent_core.firmware.planner_agent import PlannerAgent, FUNCTION_ANALYSIS_TOOLS
from auto_firm_agent.agent_core.firmware.prompt.executor_prompt import worker_executor_prompt_for_mode
from auto_firm_agent.agent_core.firmware.prompt.function_prompt import DEFAULT_FUNCTION_SYSTEM_PROMPT
from auto_firm_agent.agent_core.firmware.prompt.kb_prompt import kb_system_prompt_for_mode
from auto_firm_agent.agent_core.firmware.prompt.planner_prompt import file_system_prompt_for_mode
from auto_firm_agent.agent_core.firmware.tools import ExecutableTool, GetContextInfoTool, ShellExecutorTool
from auto_firm_agent.agent_core.firmware.tools.agent_tree import QueryAgentTreeTool


def _agent_tree_tools(include_agent_tree: bool) -> List[Type[ExecutableTool]]:
    return [QueryAgentTreeTool] if include_agent_tree else []


def _create_nested_call_chain_config(max_iterations: int, max_depth: int = 4, include_agent_tree: bool = False) -> AgentConfig:
    """Create nested ParallelFunctionDelegator configs for call-chain analysis."""
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1 for call chain config.")

    current_config = AgentConfig(
        agent_class=ExecutorAgent,
        tool_configs=[*FUNCTION_ANALYSIS_TOOLS, *_agent_tree_tools(include_agent_tree)],
        system_prompt=DEFAULT_FUNCTION_SYSTEM_PROMPT,
        max_iterations=max_iterations,
    )

    for _ in range(max_depth - 1):
        delegator_tool = AssistantToolConfig(
            assistant_class=ParallelFunctionDelegator,
            sub_agent_config=current_config,
        )
        wrapper_tools = [*FUNCTION_ANALYSIS_TOOLS, *_agent_tree_tools(include_agent_tree), delegator_tool]
        current_config = AgentConfig(
            agent_class=ExecutorAgent,
            tool_configs=wrapper_tools,
            system_prompt=DEFAULT_FUNCTION_SYSTEM_PROMPT,
            max_iterations=max_iterations,
        )

    return current_config


def create_kb_agent_config(
    max_iterations: int = 50,
    knowledge_mode: str = "layered",
) -> AgentConfig:
    return AgentConfig(
        agent_class=KnowledgeBaseAgent,
        tool_configs=[QueryFindingsTool, ListUniqueValuesTool, StoreFindingsTool],
        system_prompt=kb_system_prompt_for_mode(knowledge_mode),
        max_iterations=max_iterations,
    )


def _kb_assistant_config(kb_config: AgentConfig) -> AssistantToolConfig:
    return AssistantToolConfig(
        assistant_class=BaseAssistant,
        sub_agent_config=kb_config,
        name="FirmKBMemory",
        description=(
            "Store an evidence-backed local candidate or query related firmware evidence by an exact "
            "path, identifier, function, service, parameter, or config key. Do not use for broad search."
        ),
    )


def create_file_analysis_config(
    include_kb: bool,
    max_iterations: int = 50,
    subagent_max_iterations: int | None = None,
    main_system_prompt: Optional[str] = None,
    sub_level_system_prompt: Optional[str] = None,
    file_worker_tools: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
    include_agent_tree: bool = False,
    knowledge_mode: str = "layered",
) -> AgentConfig:
    """
    Blueprint for file analysis tasks.

    L0 is a planner that can delegate to L1. L1 is a terminal executor with
    direct tools, registry-backed worker tools, and function call-chain analysis.
    """
    file_prompt = file_system_prompt_for_mode(knowledge_mode)
    effective_main_prompt = main_system_prompt or file_prompt
    final_sub_level_prompt = sub_level_system_prompt or file_prompt
    sub_iterations = subagent_max_iterations or max_iterations

    nested_call_chain_sub_agent_config = _create_nested_call_chain_config(
        sub_iterations,
        max_depth=4,
        include_agent_tree=include_agent_tree,
    )
    call_chain_assistant_tool_cfg = AssistantToolConfig(
        assistant_class=ParallelFunctionDelegator,
        sub_agent_config=nested_call_chain_sub_agent_config,
    )

    l1_tool_configs: List[Union[Type[ExecutableTool], ExecutableTool, AssistantToolConfig]] = [
        *DEFAULT_TOOL_CLASSES.copy(),
        *_agent_tree_tools(include_agent_tree),
        *(file_worker_tools or []),
        call_chain_assistant_tool_cfg,
    ]

    if include_kb:
        kb_config = create_kb_agent_config(max_iterations=sub_iterations, knowledge_mode=knowledge_mode)
        l1_tool_configs.append(_kb_assistant_config(kb_config))

    l1_agent_cfg = AgentConfig(
        agent_class=ExecutorAgent,
        tool_configs=l1_tool_configs,
        system_prompt=final_sub_level_prompt,
        max_iterations=sub_iterations,
    )

    l0_tool_configs: List[Union[Type[ExecutableTool], AssistantToolConfig]] = [
        GetContextInfoTool,
        ShellExecutorTool,
        *_agent_tree_tools(include_agent_tree),
        AssistantToolConfig(
            assistant_class=BaseAssistant,
            sub_agent_config=l1_agent_cfg,
            description="The assistant can interact with files to perform specific file analysis tasks. Use case: When you need analysis results for a single-step task before deciding the next analysis task.",
        ),
        AssistantToolConfig(
            assistant_class=ParallelBaseAssistant,
            sub_agent_config=l1_agent_cfg,
            description="Each assistant can interact with files, executing multiple file analysis sub-tasks in parallel. Use cases: 1. When a complex task needs to be broken down into multiple independent sub-tasks. 2. Sub-tasks have no strict execution order dependencies. 3. Recommended for large-scale and complex tasks to execute multiple sub-tasks in parallel, improving analysis efficiency.",
        ),
    ]

    return AgentConfig(
        agent_class=PlannerAgent,
        tool_configs=l0_tool_configs,
        system_prompt=effective_main_prompt,
        max_iterations=max_iterations,
    )


def create_firmware_analysis_blueprint(
    include_kb: bool = True,
    max_levels: int = 4,
    max_iterations_per_agent: int = 50,
    subagent_max_iterations: int | None = None,
    extra_worker_tools: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
    include_agent_tree: bool = False,
    knowledge_mode: str = "layered",
) -> AgentConfig:
    """
    Create the multi-layer planner/executor firmware analysis agent config.
    """
    if max_levels < 1:
        raise ValueError("max_levels must be at least 1.")

    file_worker_tools = extra_worker_tools or []
    sub_iterations = subagent_max_iterations or max_iterations_per_agent
    file_analyzer_config = create_file_analysis_config(
        include_kb=include_kb,
        max_iterations=max_iterations_per_agent,
        subagent_max_iterations=sub_iterations,
        file_worker_tools=file_worker_tools,
        include_agent_tree=include_agent_tree,
        knowledge_mode=knowledge_mode,
    )
    kb_query_tool_cfg = create_kb_agent_config(max_iterations=sub_iterations, knowledge_mode=knowledge_mode)
    worker_prompt = worker_executor_prompt_for_mode(knowledge_mode)

    terminal_worker_config = AgentConfig(
        agent_class=ExecutorAgent,
        tool_configs=[
            GetContextInfoTool,
            ShellExecutorTool,
            *_agent_tree_tools(include_agent_tree),
            AssistantToolConfig(
                assistant_class=DeepFileAnalysisAssistant,
                sub_agent_config=file_analyzer_config,
            ),
            AssistantToolConfig(
                assistant_class=ParallelDeepFileAnalysisDelegator,
                sub_agent_config=file_analyzer_config,
            ),
        ],
        system_prompt=worker_prompt,
        max_iterations=sub_iterations,
    )

    for level_index in range(max_levels - 1, -1, -1):
        worker_tools = [
            GetContextInfoTool,
            ShellExecutorTool,
            *_agent_tree_tools(include_agent_tree),
            AssistantToolConfig(
                assistant_class=DeepFileAnalysisAssistant,
                sub_agent_config=file_analyzer_config,
            ),
            AssistantToolConfig(
                assistant_class=DeepDirectoryAnalysisAssistant,
                sub_agent_config=terminal_worker_config,
            ),
            AssistantToolConfig(
                assistant_class=ParallelDeepFileAnalysisDelegator,
                sub_agent_config=file_analyzer_config,
            ),
            AssistantToolConfig(
                assistant_class=ParallelDeepDirectoryAnalysisDelegator,
                sub_agent_config=terminal_worker_config,
            ),
        ]
        if include_kb:
            worker_tools.append(_kb_assistant_config(kb_query_tool_cfg))

        terminal_worker_config = AgentConfig(
            agent_class=ExecutorAgent,
            tool_configs=worker_tools,
            system_prompt=worker_prompt,
            max_iterations=max_iterations_per_agent if level_index == 0 else sub_iterations,
        )

    return terminal_worker_config
