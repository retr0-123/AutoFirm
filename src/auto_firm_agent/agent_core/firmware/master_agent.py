"""
FirmwareMasterAgent - Main orchestrator for firmware analysis and verification.
"""
import os
import time
from typing import Dict, List, Any, Optional

from auto_firm_agent.agent_core.core.builder import build_agent
from auto_firm_agent.agent_core.firmware.tools import FlexibleContext
from auto_firm_agent.agent_core.firmware.blueprint import create_firmware_analysis_blueprint


class FirmwareMasterAgent:
    def __init__(
        self,
        firmware_root_path: str,
        output_dir: str,
        user_input: str,
        max_levels_for_blueprint: int = 4,
        max_iterations_per_agent: int = 50,
        agent_instance_name: Optional[str] = "FirmwareMasterAgent",
        extra_worker_tools: Optional[List[Any]] = None,
        llm_overrides: Optional[Dict[str, Any]] = None,
        agent_tree_query: bool = False,
        knowledge_mode: str = "layered",
        tree_aware_retrieval: bool = False,
        subagent_max_iterations: Optional[int] = None,
        max_parallel_tasks_per_delegation: int = 3,
        max_shell_output_chars: int = 12000,
        history_tool_keep_chars: int = 3000,
        history_keep_last_n: int = 24,
        max_format_errors: int = 5,
        max_tool_usage_errors: int = 5,
        kb_query_top_k: int = 24,
        kb_query_token_budget: int = 6000,
        tool_cache_enabled: bool = True,
        hypothesis_verification: bool = False,
        runtime_inventory_summary: str = "",
        runtime_exploration_index: Optional[Dict[str, Any]] = None,
        runtime_exploration_summary: str = "",
        runtime_initial_targets: Optional[List[str]] = None,
    ):
        if not os.path.isdir(firmware_root_path):
            raise ValueError(f"Firmware root path '{firmware_root_path}' does not exist or is not a directory.")
        
        self.firmware_root_path = os.path.abspath(firmware_root_path)
        self.output_dir = os.path.abspath(output_dir)
        self.user_input = user_input
        self.max_levels = max_levels_for_blueprint
        self.max_iterations = max_iterations_per_agent
        self.agent_instance_name = agent_instance_name
        self.subagent_max_iterations = subagent_max_iterations or max_iterations_per_agent
        self.max_parallel_tasks_per_delegation = max_parallel_tasks_per_delegation
        self.runtime_inventory_summary = runtime_inventory_summary.strip()
        self.runtime_exploration_index = runtime_exploration_index or {}
        self.runtime_exploration_summary = runtime_exploration_summary.strip()
        self.runtime_initial_targets = tuple(runtime_initial_targets or ())
        self.llm_overrides = llm_overrides or {}
        self.analysis_duration = 0.0

        agent_tree_path = os.path.join(self.output_dir, "agent_tree.jsonl")
        self.context = FlexibleContext(
            base_path=self.firmware_root_path,
            current_dir=self.firmware_root_path,
            output=self.output_dir,
            agent_log_dir=os.path.join(self.output_dir, f"{agent_instance_name}_logs"),
            user_input=self.user_input,
            root_goal_summary=self.user_input[:800],
            llm_overrides=llm_overrides,
            agent_tree_enabled=agent_tree_query,
            agent_tree_path=agent_tree_path,
            knowledge_mode=knowledge_mode,
            tree_aware_retrieval=tree_aware_retrieval,
            max_parallel_tasks_per_delegation=max_parallel_tasks_per_delegation,
            max_shell_output_chars=max_shell_output_chars,
            history_tool_keep_chars=history_tool_keep_chars,
            history_keep_last_n=history_keep_last_n,
            max_format_errors=max_format_errors,
            max_tool_usage_errors=max_tool_usage_errors,
            kb_query_top_k=kb_query_top_k,
            kb_query_token_budget=kb_query_token_budget,
            tool_cache_enabled=tool_cache_enabled,
            hypothesis_verification=hypothesis_verification,
            runtime_inventory_summary=self.runtime_inventory_summary,
            runtime_exploration_index=self.runtime_exploration_index,
            runtime_exploration_summary=self.runtime_exploration_summary,
        )
        master_agent_config = create_firmware_analysis_blueprint(
            max_levels=max_levels_for_blueprint,
            max_iterations_per_agent=max_iterations_per_agent,
            subagent_max_iterations=self.subagent_max_iterations,
            extra_worker_tools=extra_worker_tools or [],
            include_agent_tree=agent_tree_query,
            include_kb=True,
            knowledge_mode=knowledge_mode,
        )
        
        self.master_agent = build_agent(master_agent_config, context=self.context)

    def run(self) -> str:
        initial_task = (
            f"Please analyze the firmware comprehensively, combining it with the user's core requirements. Currently located in firmware directory: {os.path.basename(self.firmware_root_path)}, user's core requirement is: {self.user_input} "
            f"Please start from this directory and analyze files and subdirectories layer by layer."
        )
        if self.runtime_inventory_summary:
            initial_task += (
                "\n\n"
                f"{self.runtime_inventory_summary}\n"
                "Use this prescan inventory to choose high-value targets. Do not repeat a broad top-level "
                "directory listing unless the prescan is inconsistent with the current scope."
            )
        if self.runtime_exploration_summary:
            initial_task += (
                "\n\n"
                f"{self.runtime_exploration_summary}\n"
                "Use this exploration budget to start with the cheapest sufficient action for each directory."
            )
        if self.runtime_initial_targets:
            target_list = ", ".join(f"'{target}'" for target in self.runtime_initial_targets)
            if len(self.runtime_initial_targets) == 1:
                delegation_instruction = (
                    "Your first action must use DeepDirectoryAnalysisAssistant in foreground "
                    f"for {target_list}."
                )
            else:
                delegation_instruction = (
                    "Your first action must use ParallelDeepDirectoryAnalysisDelegator once in foreground "
                    f"for exactly these targets: {target_list}."
                )
            initial_task += (
                "\n\n"
                "Deterministic initial delegation plan derived from the runtime prescan.\n"
                f"{delegation_instruction} Do not run another root inventory command before this wave. "
                "After it returns, correlate the strongest evidence and use only targeted follow-up work."
            )
        start_time = time.time()
        analysis_summary = self.master_agent.run(user_input=initial_task)
        end_time = time.time()
        self.analysis_duration = end_time - start_time
        print(f"Initial analysis completed, took {self.analysis_duration:.2f} seconds")
        return analysis_summary
