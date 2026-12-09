from pathlib import Path

from pydantic import BaseModel

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.exploration import build_exploration_index
from auto_firm_agent.inventory.models import Inventory
from auto_firm_agent.inventory.scanner import InventoryScanner
from auto_firm_agent.tools.registry import ToolRegistry

_INTERESTING_KINDS = {"web", "script", "startup", "config", "elf", "archive", "binary"}


class FirmHiveRunContext(BaseModel):
    inventory: Inventory
    firm_kb: FirmKnowledgeBase
    exploration_index: dict[str, dict[str, object]]

    model_config = {"arbitrary_types_allowed": True}


def build_firmhive_run_context(
    firmware_path: Path,
    registry: ToolRegistry,
    max_file_size_mb: int,
) -> FirmHiveRunContext:
    inventory = InventoryScanner(max_file_size_mb).scan(firmware_path)
    exploration_index = build_exploration_index(inventory)
    firm_kb = FirmKnowledgeBase(firmware_root=firmware_path)
    attach_inventory_to_kb(inventory, firm_kb)
    firm_kb.layer_0_inventory.exploration_index = exploration_index
    registry.register_kb(firm_kb)
    return FirmHiveRunContext(inventory=inventory, firm_kb=firm_kb, exploration_index=exploration_index)


def attach_inventory_to_kb(inventory: Inventory, firm_kb: FirmKnowledgeBase) -> None:
    top_dirs = sorted({
        asset.relative_path.split("/", 1)[0]
        for asset in inventory.assets
        if "/" in asset.relative_path
    })
    top_files = sorted(
        asset.relative_path
        for asset in inventory.assets
        if "/" not in asset.relative_path
    )
    kind_counts: dict[str, int] = {}
    for asset in inventory.assets:
        kind_counts[asset.kind] = kind_counts.get(asset.kind, 0) + 1

    layout = firm_kb.layer_0_inventory.filesystem_layout
    layout["asset_count"] = str(len(inventory.assets))
    if top_dirs:
        layout["top_level_dirs"] = ", ".join(top_dirs[:30])
    if top_files:
        layout["top_level_files"] = ", ".join(top_files[:30])
    if kind_counts:
        layout["asset_kinds"] = ", ".join(
            f"{kind}:{count}" for kind, count in sorted(kind_counts.items())
        )

    interesting = [
        asset.relative_path
        for asset in inventory.assets
        if asset.kind in _INTERESTING_KINDS or asset.is_symlink
    ]
    firm_kb.layer_0_inventory.interesting_assets = _dedupe(
        firm_kb.layer_0_inventory.interesting_assets + interesting[:80]
    )


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
