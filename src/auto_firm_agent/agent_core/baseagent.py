from typing import List, Dict, Any, Optional, Type, Union

from auto_firm_agent.agent_core.jsonoutputllm import JSONOutputLLM
from auto_firm_agent.agent_core.llmclient import LLMClient
from auto_firm_agent.agent_core.historystrategy import HistoryStrategy
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.agent.entrypoints import (
    run_agent,
    run_agent_async,
    stream_agent,
    stream_agent_async,
)
from auto_firm_agent.agent_core.agent.initialization import initialize_base_agent_state
from auto_firm_agent.agent_core.agent.prompting import (
    append_final_output_schema_prompt,
    record_initial_system_message,
)
from auto_firm_agent.agent_core.context import FlexibleContext


class BaseAgent(JSONOutputLLM):
    def __init__(
        self,
        llm_client: Optional[LLMClient] = None,
        tools: Optional[List[Union[Type[ExecutableTool], ExecutableTool]]] = None,
        system_prompt: str = "You are a helpful AI assistant.",
        output_schema: Optional[Dict[str, Any]] = None,
        max_iterations: int = 25,
        history_strategy: Optional[HistoryStrategy] = None,
        messages_filters: Optional[List[Dict[str, str]]] = None,
        context: Optional[FlexibleContext] = None,
        agent_instance_name: Optional[str] = None
    ):
        initialize_base_agent_state(
            self,
            llm_client=llm_client,
            tools=tools,
            system_prompt=system_prompt,
            output_schema=output_schema,
            max_iterations=max_iterations,
            history_strategy=history_strategy,
            messages_filters=messages_filters,
            context=context,
            agent_instance_name=agent_instance_name,
            owner_name=self.__class__.__name__,
        )
        
        super().__init__(self.llm_client, self.system_prompt, output_schema=self.output_schema)
        
        record_initial_system_message(
            self,
            self.system_prompt,
            self.tools,
            self._get_response_format_prompt(),
        )

    def _get_response_format_prompt(self) -> str:
        base_prompt = super()._get_response_format_prompt()
        return append_final_output_schema_prompt(base_prompt, self.final_output_schema)

    def run(self, user_input: str = None, auto_tools: Optional[List[Dict[str, Any]]] = None) -> Any:
        return run_agent(self, user_input, auto_tools)

    async def arun(self, user_input: str = None, auto_tools: Optional[List[Dict[str, Any]]] = None) -> Any:
        return await run_agent_async(self, user_input, auto_tools)

    def stream(self, user_input: str = None) -> List[Dict[str, Any]]:
        return stream_agent(self, user_input)

    async def astream(self, user_input: str = None) -> List[Dict[str, Any]]:
        return await stream_agent_async(self, user_input)
