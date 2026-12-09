import json
import subprocess
from pathlib import Path

from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import StaticAnalysisResult


class ExternalStaticAnalyzer:
    name = "external-static"

    def __init__(self, command: list[str], capability: str, timeout_seconds: int) -> None:
        self.command = command
        self.capabilities = {capability}
        self.timeout_seconds = timeout_seconds

    def supports(self, asset: Asset) -> bool:
        return asset.kind == "elf"

    def analyze(self, asset: Asset) -> StaticAnalysisResult:
        if not self.command:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=["external static analyzer command is not configured"])
        try:
            completed = subprocess.run(
                [*self.command, asset.path.as_posix()],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[f"external static analyzer failed: {exc}"])
        if completed.returncode != 0:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[completed.stderr.strip()[:500] or f"external static analyzer exited with {completed.returncode}"])
        try:
            data = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            return StaticAnalysisResult(tool=self.name, target=asset.path, limitations=[f"external static analyzer returned invalid JSON: {exc}"])
        data.setdefault("tool", self.name)
        data.setdefault("target", asset.path.as_posix())
        return StaticAnalysisResult.model_validate(data)
