import json
from pathlib import Path
from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase


class FirmKbRepository:
    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir

    def write(self, kb: FirmKnowledgeBase) -> Path:
        path = self.artifacts_dir / "firm_kb.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(kb.model_dump(mode="json"), indent=2), encoding="utf-8")
        return path
