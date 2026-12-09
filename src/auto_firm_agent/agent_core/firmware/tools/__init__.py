"""
Firmware analysis tools package.
"""
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext

from auto_firm_agent.agent_core.firmware.tools.registry_action import RegistryActionTool
from auto_firm_agent.agent_core.firmware.tools.context_info import GetContextInfoTool
from auto_firm_agent.agent_core.firmware.tools.shell_executor import ShellExecutorTool
from auto_firm_agent.agent_core.firmware.tools.vulnerability_search import VulnerabilitySearchTool

__all__ = [
    "FlexibleContext",
    "ExecutableTool",
    "RegistryActionTool",
    "GetContextInfoTool",
    "ShellExecutorTool",
    "VulnerabilitySearchTool",
]
