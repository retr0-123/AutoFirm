from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


EmulationArchitecture = Literal["arm", "aarch64", "mips", "mipsel", "i386", "x86_64"]


class ElfProfile(BaseModel):
    architecture: EmulationArchitecture
    bits: Literal[32, 64]
    endianness: Literal["little", "big"]
    interpreter: str | None = None
    needed_libraries: list[str] = Field(default_factory=list)
    dynamic_metadata: Literal["parsed", "absent", "invalid"] = "absent"


class EmulationPreflight(BaseModel):
    target: Path
    status: Literal[
        "ready",
        "static",
        "missing_interpreter",
        "missing_libraries",
        "unsupported_backend",
        "inconclusive",
        "invalid",
    ]
    interpreter: str | None = None
    interpreter_path: Path | None = None
    needed_libraries: list[str] = Field(default_factory=list)
    missing_libraries: list[str] = Field(default_factory=list)
    library_paths: dict[str, Path] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class EmulationTarget(BaseModel):
    path: Path
    relative_path: str
    architecture: EmulationArchitecture
    sha256: str
    score: int
    reasons: list[str] = Field(default_factory=list)


class EmulationAgentRecord(BaseModel):
    role: Literal["master", "probe"]
    name: str
    status: Literal["completed", "failed", "incomplete"]
    target: str | None = None
    task: str | None = None
    output: str = ""
    error: str | None = None


class EmulationWorkflowResult(BaseModel):
    status: Literal["completed", "partial", "failed", "no_targets", "unsupported_targets"]
    rootfs: Path
    user_input: str = ""
    targets: list[EmulationTarget] = Field(default_factory=list)
    preflight: list[EmulationPreflight] = Field(default_factory=list)
    agents: list[EmulationAgentRecord] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    manifest: Path
