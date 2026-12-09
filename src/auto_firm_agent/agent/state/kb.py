from pathlib import Path

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase


def default_firm_kb(firmware_path: Path) -> FirmKnowledgeBase:
    return FirmKnowledgeBase(firmware_root=firmware_path)


def ensure_firm_kb(firmware_path: Path, firm_kb: FirmKnowledgeBase | None) -> FirmKnowledgeBase:
    return firm_kb if firm_kb is not None else default_firm_kb(firmware_path)
