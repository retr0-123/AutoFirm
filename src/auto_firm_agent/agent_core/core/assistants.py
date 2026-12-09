import json
import traceback
import threading

from typing import Optional, List, Type, Union, Any, Dict

from auto_firm_agent.agent_core.baseagent import BaseAgent
from auto_firm_agent.agent_core.core.builder import AgentConfig, build_agent
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.basetool import ExecutableTool


def _context_positive_int(context: FlexibleContext, key: str, default: int) -> int:
    try:
        value = int(context.get(key, default) or default)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


class _SubAgentRuntimeContextMixin:
    def _configure_sub_agent_executor(
        self,
        *,
        agent_class_to_create: Type[BaseAgent],
        default_sub_agent_tool_classes: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]],
        default_sub_agent_max_iterations: int,
        sub_agent_system_prompt: Optional[str],
        name: Optional[str],
        description: Optional[str],
        timeout: Optional[int],
    ) -> None:
        self.agent_class_to_create = agent_class_to_create
        self.default_sub_agent_tool_classes = default_sub_agent_tool_classes or []
        self.default_sub_agent_max_iterations = default_sub_agent_max_iterations
        self.sub_agent_system_prompt = sub_agent_system_prompt
        if name is not None:
            self.name = name
        if description is not None:
            self.description = description
        if timeout is not None:
            self.timeout = timeout

    def _sub_agent_context(self, **task_details: Any) -> FlexibleContext:
        overrides: Dict[str, Any] = {
            "root_goal_summary": self._root_goal_summary(),
            "task_summary": self._task_summary(**task_details),
        }
        task_index = task_details.get("task_index")
        if isinstance(task_index, int):
            overrides["task_index"] = task_index
        return self.context.child_context(
            **overrides,
        )

    def _root_goal_summary(self) -> str:
        summary = self.context.get("root_goal_summary")
        if isinstance(summary, str) and summary.strip():
            return summary.strip()
        user_input = self.context.get("user_input")
        if not isinstance(user_input, str) or not user_input.strip():
            return "No root goal provided."
        limit = _context_positive_int(self.context, "root_goal_keep_chars", 800)
        return user_input.strip()[:limit]

    def _task_summary(self, **task_details: Any) -> str:
        task = task_details.get("task")
        if not isinstance(task, str) or not task.strip():
            return "No task provided."
        limit = _context_positive_int(self.context, "task_summary_keep_chars", 400)
        return task.strip()[:limit]

    def _execute_sub_agent(self, task_details: Dict[str, Any], instance_name: str) -> Any:
        prompt = self._build_sub_agent_prompt(self.context.get("user_input"), **task_details)
        base_context = self._sub_agent_context(**task_details)
        try:
            prepared_context = self._prepare_sub_agent_context(base_context, **task_details)
        except Exception as error:
            raise _SubAgentPreparationError(str(error)) from error

        config = AgentConfig(
            agent_class=self.agent_class_to_create,
            tool_configs=self.default_sub_agent_tool_classes,
            system_prompt=self.sub_agent_system_prompt,
            max_iterations=self.default_sub_agent_max_iterations,
            agent_instance_name=instance_name,
        )
        sub_agent = build_agent(agent_config=config, context=prepared_context)
        return sub_agent.run(prompt)


class _SubAgentPreparationError(Exception):
    pass


class BaseAssistant(_SubAgentRuntimeContextMixin, ExecutableTool):
    name = "TaskDelegator"
    description = """
    Task delegator - used to delegate a subtask to a sub-agent for processing.

    Applicable scenarios:
    Decide the next analysis step only after obtaining the result of a single-step task.
    """
    parameters = {
        "type": "object",
        "properties": {
            "task": {
                "type": "string",
                "description": "Detailed description of the subtask to be executed. Please specify the analysis object."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["task"]
    }

    timeout = 9600
    def __init__(
        self,
        context: FlexibleContext,
        agent_class_to_create: Type[BaseAgent] = BaseAgent,
        default_sub_agent_tool_classes: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
        default_sub_agent_max_iterations: int = 10,
        sub_agent_system_prompt: Optional[str] = None,
        name: Optional[str] = None,
        description: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        super().__init__(context)
        self._configure_sub_agent_executor(
            agent_class_to_create=agent_class_to_create,
            default_sub_agent_tool_classes=default_sub_agent_tool_classes,
            default_sub_agent_max_iterations=default_sub_agent_max_iterations,
            sub_agent_system_prompt=sub_agent_system_prompt,
            name=name,
            description=description,
            timeout=timeout,
        )

    def _get_sub_agent_task_details(self, **kwargs: Any) -> Dict[str, Any]:
        """
        Extract and process the details of a single task from **kwargs of the execute method.
        Subclasses should override this method to extract task details from their specific parameters.
        The returned dict will be passed to _prepare_sub_agent_context and _build_sub_agent_prompt.
        It must contain at least a 'task' key.
        """
        task = kwargs.get("task", "")
        if not isinstance(task, str):
            return {"task": ""}
        return {"task": task}

    def _prepare_sub_agent_context(self, sub_agent_context: FlexibleContext, **task_details: Any) -> FlexibleContext:
        """
        Prepare the context for the sub-agent before creation.
        **task_details contains processed task parameters returned from _get_sub_agent_task_details.
        Subclasses can override this method to add task-specific information to the context.
        """
        return sub_agent_context

    def _build_sub_agent_prompt(self, usr_init_msg: Optional[str], **task_details: Any) -> str:
        """
        Build the full task prompt for the sub-agent.
        It uses the processed task details returned from _get_sub_agent_task_details.
        """
        task = task_details.get("task")

        usr_init_msg_content = self._root_goal_summary()
        task_content = task if task else "No task provided"

        return (
            f"Root goal summary:\n{usr_init_msg_content}\n"
            f"Current specific task:\n{task_content}"
        )

    def _delegation_skip_payload(self, **task_details: Any) -> Optional[Dict[str, Any]]:
        return None

    def execute(self, **kwargs: Any) -> str:
        # Check if this should run in background
        run_in_background = kwargs.get("run_in_background", False)
        if run_in_background:
            self.is_background_task = True
        
        task_for_error_log: Optional[str] = "Unknown task"

        try:
            task_details = self._get_sub_agent_task_details(**kwargs)
            task = task_details.get("task")
            task_for_error_log = str(task) if task else "Not extracted"

            if not task:
                return "Error: Failed to extract 'task' for sub-agent from task input."

            skip_payload = self._delegation_skip_payload(**task_details)
            if skip_payload:
                return json.dumps(skip_payload, ensure_ascii=False, indent=2)

            try:
                return self._execute_sub_agent(task_details, f"{self.name}_sub_agent")
            except _SubAgentPreparationError as error:
                return f"Error: {error}"

        except Exception as e:
            error_snippet = task_for_error_log[:70]
            error_message_for_return = f"Error: {self.name} failed to execute subtask (task snippet: '{error_snippet}'): {type(e).__name__} - {str(e)}"

            log_error_message = f"Error in {self.name} during sub-task preparation or delegation (task snippet: '{error_snippet}...'): {type(e).__name__} - {str(e)}"
            logger = getattr(self, 'logger', None)
            if logger:
                logger.error(log_error_message, exc_info=True)
            else:
                print(f"ERROR in {self.name}: {log_error_message}")
                print(traceback.format_exc())
            return f"An error occurred while executing the subtask: {error_message_for_return}"


class ParallelBaseAssistant(_SubAgentRuntimeContextMixin, ExecutableTool):
    name = "ParallelTaskDelegator"
    description = """
    Task delegator - used to distribute multiple subtasks to sub-agents for parallel execution.

    Applicable scenarios:
    1. Need to break down a complex task into multiple independent subtasks for processing.
    2. No strict execution order dependencies between subtasks.
    3. Recommended for large-scale and complex tasks, can execute multiple subtasks in parallel to improve efficiency.
    """
    parameters = {
        "type": "object",
        "properties": {
            "tasks": {
                "type": "array",
                "items": {
                    "type": "string",
                    "description": "Detailed description of the subtask to be executed. Each task description is independent and should specify the analysis object."
                },
                "description": "A list of independent task descriptions to be distributed to sub-agents for parallel execution."
            },
            "run_in_background": {
                "type": "boolean",
                "description": "Whether to run this task in the background.",
                "default": False
            }
        },
        "required": ["tasks"]
    }
    def __init__(
        self,
        context: FlexibleContext,
        agent_class_to_create: Type[BaseAgent] = BaseAgent,
        default_sub_agent_tool_classes: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
        default_sub_agent_max_iterations: int = 10,
        sub_agent_system_prompt: Optional[str] = None,
        name: Optional[str] = None,
        description: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        super().__init__(context)
        self._configure_sub_agent_executor(
            agent_class_to_create=agent_class_to_create,
            default_sub_agent_tool_classes=default_sub_agent_tool_classes,
            default_sub_agent_max_iterations=default_sub_agent_max_iterations,
            sub_agent_system_prompt=sub_agent_system_prompt,
            name=name,
            description=description,
            timeout=timeout,
        )

    def _extract_task_list(self, **kwargs: Any) -> List[str]:
        """
        Extract the list of tasks to be processed in parallel from **kwargs of the execute method.
        Subclasses can override this method to handle different input parameter formats (e.g., 'file_paths' instead of 'tasks').
        """
        tasks = kwargs.get("tasks", [])
        if not isinstance(tasks, list):
            return []
        return [str(task) for task in tasks if task]

    def _get_sub_agent_task_details(self, task: str, **extra: Any) -> Dict[str, Any]:
        """
        Process a single parallel task string to create a task details dict to be passed to other methods.
        The default implementation wraps the task string in a dict with 'task' key.
        """
        return {"task": task}

    def _prepare_sub_agent_context(self, sub_agent_context: FlexibleContext, **task_details: Any) -> FlexibleContext:
        """
        Prepare the context for the sub-agent before creation (parallel version).
        **task_details contains the processed parameters for a single parallel task.
        Subclasses can override this method to add task-specific information to the context.
        """
        return sub_agent_context

    def _build_sub_agent_prompt(self, usr_init_msg: Optional[str], **task_details: Any) -> str:
        """
        Build the full task prompt for the sub-agent to be executed in parallel.
        """
        task = task_details.get("task")

        usr_init_msg_content = self._root_goal_summary()
        task_content = task if task else "No task provided"

        return (
            f"Root goal summary:\n{usr_init_msg_content}\n\n"
            f"Current specific task:\n{task_content}"
        )

    def _delegation_skip_payload(self, **task_details: Any) -> Optional[Dict[str, Any]]:
        return None

    def _max_parallel_tasks(self) -> int:
        try:
            return max(1, int(self.context.get("max_parallel_tasks_per_delegation", 3) or 3))
        except (TypeError, ValueError):
            return 3

    def _execute_single_task_in_thread(self, task: Union[str, Dict[str, Any]], task_index: int, results_list: list):
        task_for_error_log: Optional[str] = f"Task #{task_index + 1} unknown"

        try:
            # Handle both string tasks and dict tasks
            if isinstance(task, dict):
                task_details = self._get_sub_agent_task_details(**task)
            else:
                task_details = self._get_sub_agent_task_details(task=task)
            task_str = task_details.get("task")
            task_for_error_log = str(task_str) if task_str else f"Task #{task_index + 1} failed to extract"

            if not task_str:
                error_message = f"Error: Failed to extract 'task' for sub-agent in parallel task list item #{task_index + 1}."
                logger = getattr(self, 'logger', None)
                if logger: logger.error(error_message)
                else: print(error_message)
                results_list[task_index] = error_message
                return

            task_details_with_index = task_details.copy()
            task_details_with_index['task_index'] = task_index

            skip_payload = self._delegation_skip_payload(**task_details_with_index)
            if skip_payload:
                results_list[task_index] = skip_payload
                return

            try:
                results_list[task_index] = self._execute_sub_agent(
                    task_details_with_index,
                    f"{self.name}_task{task_index + 1}",
                )
            except _SubAgentPreparationError as error:
                results_list[task_index] = f"Error: {error}"
                return

        except Exception as e:
            error_snippet = str(task_for_error_log)[:50]
            error_string_for_result = f"Error: Parallel subtask #{task_index + 1} of {self.name} failed ({type(e).__name__}): {str(e)}"
            results_list[task_index] = error_string_for_result

            log_error_message = f"Error in {self.name} during parallel sub-task #{task_index + 1} (snippet: '{error_snippet}...'): {type(e).__name__} - {str(e)}"
            logger = getattr(self, 'logger', None)
            if logger:
                logger.error(log_error_message, exc_info=True)
            else:
                print(f"ERROR in {self.name} (task #{task_index+1}): {log_error_message}")

    def execute(self, **kwargs: Any) -> str:
        # Check if this should run in background
        run_in_background = kwargs.get("run_in_background", False)
        if run_in_background:
            self.is_background_task = True
        
        requested_tasks = self._extract_task_list(**kwargs)
        max_parallel_tasks = self._max_parallel_tasks()
        tasks = requested_tasks[:max_parallel_tasks]
        omitted_tasks = requested_tasks[max_parallel_tasks:]

        if not tasks:
            return json.dumps({
                "results": [],
                "delegation_limit": {
                    "requested_task_count": len(requested_tasks),
                    "accepted_task_count": 0,
                    "omitted_task_count": 0,
                    "max_parallel_tasks": max_parallel_tasks,
                    "omitted_tasks": [],
                },
            }, ensure_ascii=False, indent=2)

        threads = []
        results_list = [None] * len(tasks)

        for i, task in enumerate(tasks):
            thread = threading.Thread(
                target=self._execute_single_task_in_thread,
                args=(task, i, results_list),
                name=f"SubAgent-{self.name}-{i+1}"
            )
            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join()

        final_results_for_json = []
        for i, original_task in enumerate(tasks):
            task_result_or_error = results_list[i]

            task_entry = {
                "task": original_task
            }

            if task_result_or_error is None:
                task_entry["error_details"] = "Failed to get task result (thread may not have returned value correctly)"
            elif isinstance(task_result_or_error, str) and task_result_or_error.startswith("Error:"):
                task_entry["error_message"] = task_result_or_error
            elif isinstance(task_result_or_error, dict) and task_result_or_error.get("not_delegated"):
                task_entry["not_delegated"] = task_result_or_error
            else:
                task_entry["result"] = task_result_or_error

            final_results_for_json.append(task_entry)

        payload = {
            "results": final_results_for_json,
            "delegation_limit": {
                "requested_task_count": len(requested_tasks),
                "accepted_task_count": len(tasks),
                "omitted_task_count": len(omitted_tasks),
                "max_parallel_tasks": max_parallel_tasks,
                "omitted_tasks": omitted_tasks,
                "guidance": "Omitted tasks were not executed. Re-issue a bounded follow-up delegation only if they are still required.",
            },
        }

        return json.dumps(payload, ensure_ascii=False, indent=2)
