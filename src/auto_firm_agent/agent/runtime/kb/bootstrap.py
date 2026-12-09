from pathlib import Path
from typing import Any

from auto_firm_agent.agent.knowledge.schema import (
    FirmKnowledgeBase,
)
from auto_firm_agent.agent.runtime.kb.merge import merge_runtime_kb
from auto_firm_agent.agent.runtime.kb.patch import knowledge_patch_has_updates
from auto_firm_agent.agent.runtime.kb.pretool import build_pretool_knowledge_patch
from auto_firm_agent.agent.runtime.kb.prescan import build_prescan_knowledge_patch
from auto_firm_agent.tools.registry import ToolRegistry


def run_pretools(firmware_path: Path, assets: list[Any], registry: ToolRegistry, firm_kb: FirmKnowledgeBase) -> None:
    patch = build_pretool_knowledge_patch(firmware_path, assets, registry.pretools())
    if knowledge_patch_has_updates(patch):
        firm_kb.apply_patch(patch)


def run_prescan_tools(assets: list[Any], registry: ToolRegistry, firm_kb: FirmKnowledgeBase) -> None:
    patch = build_prescan_knowledge_patch(assets, registry.prescan_tools())
    if knowledge_patch_has_updates(patch):
        firm_kb.apply_patch(patch)
