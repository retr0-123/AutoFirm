"""
Firmware analysis delegators package.
"""
from auto_firm_agent.agent_core.firmware.delegator.function_delegator import ParallelFunctionDelegator
from auto_firm_agent.agent_core.firmware.delegator.file_delegator import (
    DeepFileAnalysisAssistant,
    ParallelDeepFileAnalysisDelegator,
    DescriptiveFileAnalysisAssistant
)
from auto_firm_agent.agent_core.firmware.delegator.directory_delegator import (
    DeepDirectoryAnalysisAssistant,
    ParallelDeepDirectoryAnalysisDelegator,
    DescriptiveDirectoryAnalysisAssistant
)

__all__ = [
    # Function delegator
    'ParallelFunctionDelegator',
    # File delegators
    'DeepFileAnalysisAssistant',
    'ParallelDeepFileAnalysisDelegator',
    'DescriptiveFileAnalysisAssistant',
    # Directory delegators
    'DeepDirectoryAnalysisAssistant',
    'ParallelDeepDirectoryAnalysisDelegator',
    'DescriptiveDirectoryAnalysisAssistant',
]
