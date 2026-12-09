import json
from pathlib import Path

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.inventory.models import Inventory

STATIC_SCAN_ARTIFACTS = [
    "artifacts/inventory.json",
    "artifacts/evidence.json",
]


def write_static_scan_artifacts(artifacts_dir: Path, inventory: Inventory, findings: list[Finding]) -> list[str]:
    _write_artifact(artifacts_dir / "inventory.json", inventory.model_dump(mode="json"))
    _write_artifact(artifacts_dir / "evidence.json", [finding.model_dump(mode="json") for finding in findings])
    return STATIC_SCAN_ARTIFACTS.copy()


def _write_artifact(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
