import json
import os
import subprocess
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class IdaAnalysisResult(BaseModel):
    binary: str
    functions: list[dict[str, Any]] = Field(default_factory=list)
    imports: list[str] = Field(default_factory=list)
    strings: list[str] = Field(default_factory=list)
    dangerous_xrefs: list[dict[str, Any]] = Field(default_factory=list)
    pseudocode: list[dict[str, str]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    artifact: Path | None = None


class IdaTool:
    def __init__(self, install_dir: Path, timeout_seconds: int = 600) -> None:
        self.install_dir = install_dir
        self.timeout_seconds = timeout_seconds

    def executable(self) -> Path:
        for name in ("idat64", "ida64", "idat"):
            candidate = self.install_dir / name
            if candidate.exists():
                return candidate
        raise FileNotFoundError(f"IDA executable not found under {self.install_dir}")

    def build_command(self, binary: Path, script: Path, output: Path) -> list[str]:
        return [
            self.executable().as_posix(),
            "-A",
            f"-S{script.as_posix()}",
            binary.as_posix(),
        ]

    def run(self, binary: Path, script: Path, output: Path) -> IdaAnalysisResult:
        output.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["AFA_IDA_OUTPUT"] = output.as_posix()
        subprocess.run(self.build_command(binary, script, output), check=True, timeout=self.timeout_seconds, capture_output=True, text=True, env=env)
        return parse_ida_output(output)

    def run_demand(self, binary: Path, script: Path, output: Path, operation: str, params: dict[str, object]) -> IdaAnalysisResult:
        output.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["AFA_IDA_OUTPUT"] = output.as_posix()
        env["AFA_IDA_OPERATION"] = operation
        env["AFA_IDA_PARAMS"] = json.dumps(params)
        subprocess.run(self.build_command(binary, script, output), check=True, timeout=self.timeout_seconds, capture_output=True, text=True, env=env)
        return parse_ida_output(output)


def parse_ida_output(path: Path) -> IdaAnalysisResult:
    raw = json.loads(path.read_text(encoding="utf-8"))
    result = IdaAnalysisResult.model_validate(raw)
    result.artifact = path
    return result
