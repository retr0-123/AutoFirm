from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class RunToolActionResult:
    kind: str
    message: str
    task_id: Optional[str] = None


@dataclass
class RunControlActionResult:
    kind: str
    message: Optional[str] = None
    final_answer: Optional[Any] = None


@dataclass
class RunLoopDecision:
    kind: str
    iteration_count: int
    is_waiting: bool = False
    final_answer: Optional[Any] = None
