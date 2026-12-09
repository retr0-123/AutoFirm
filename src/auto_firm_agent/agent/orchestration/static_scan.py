import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.inventory.models import Inventory
from auto_firm_agent.inventory.scanner import InventoryScanner
from auto_firm_agent.agent.orchestration.progress import progress_update

logger = logging.getLogger("auto_firm_agent")


@dataclass(frozen=True)
class StaticScanContext:
    inventory: Inventory
    findings: list[Finding] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


def build_static_scan_context(
    firmware_path: Path,
    config: AppConfig,
    progress: Any | None = None,
) -> StaticScanContext:
    inventory = InventoryScanner(config.scan.max_file_size_mb).scan(firmware_path)
    findings: list[Finding] = []
    limitations: list[str] = []
    progress_update(progress, "inventory", "complete", assets=len(inventory.assets))
    progress_update(progress, "validation", "complete", findings=len(findings))
    logger.info("inventory complete: %d assets", len(inventory.assets))
    logger.info("validation complete: %d findings", len(findings))
    return StaticScanContext(inventory=inventory, findings=findings, limitations=limitations)
