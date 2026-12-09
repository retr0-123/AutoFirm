import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from typing import Any

from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.emulation.agents import AgentFactory, run_emulation_agent
from auto_firm_agent.emulation.models import EmulationAgentRecord, EmulationTarget
from auto_firm_agent.emulation.tools import EmulationProbeTool


_MAX_DELEGATED_TASK_CHARS = 4000
_MAX_DELEGATION_RESULT_CHARS = 2000


class EmulationTaskRunner:
    def __init__(
        self,
        *,
        rootfs: Path,
        targets: list[EmulationTarget],
        qemu_commands: dict[str, list[str]],
        timeout_seconds: int,
        evidence_dir: Path,
        attempts_dir: Path,
        sandbox_command: list[str],
        context: FlexibleContext,
        agent_factory: AgentFactory,
        max_iterations: int,
        user_input: str,
    ) -> None:
        self.rootfs = rootfs.resolve()
        self.targets = {target.relative_path: target for target in targets}
        self.qemu_commands = qemu_commands
        self.timeout_seconds = timeout_seconds
        self.evidence_dir = evidence_dir
        self.attempts_dir = attempts_dir
        self.sandbox_command = sandbox_command
        self.context = context
        self.agent_factory = agent_factory
        self.max_iterations = max_iterations
        self.user_input = user_input
        self._state_lock = Lock()
        self._target_locks = {relative_path: Lock() for relative_path in self.targets}
        self._next_sequence = 1
        self._records: list[tuple[int, EmulationAgentRecord]] = []

    @property
    def records(self) -> list[EmulationAgentRecord]:
        with self._state_lock:
            return [record for _, record in sorted(self._records, key=lambda item: item[0])]

    def run(self, target_path: Any, task: Any) -> dict[str, Any]:
        if not isinstance(target_path, str) or target_path not in self.targets:
            return {
                "status": "rejected",
                "error": "target must be one runnable relative_path returned by list_emulation_targets",
            }
        if not isinstance(task, str) or not task.strip():
            return {"status": "rejected", "target": target_path, "error": "task must be a non-empty string"}
        task = task.strip()[:_MAX_DELEGATED_TASK_CHARS]
        target = self.targets[target_path]
        with self._state_lock:
            sequence = self._next_sequence
            self._next_sequence += 1
        name = f"EmulationProbeAgent-{target.sha256[:12]}-{sequence:03d}"
        record_path = self.evidence_dir / f"{target.sha256}.json"

        with self._target_locks[target_path]:
            attempts_before = _attempt_count(record_path)
            probe_context = self.context.child_context(
                stage="probing",
                file_path=target.path.as_posix(),
                user_input=self.user_input,
                root_goal_summary=self.user_input[:800],
                task_summary=task[:400],
                delegated_task=task,
                agent_instance_name=name,
            )
            probe_tool = EmulationProbeTool(
                rootfs=self.rootfs,
                target=target,
                command=self.qemu_commands[target.architecture],
                timeout_seconds=self.timeout_seconds,
                evidence_dir=self.evidence_dir,
                attempts_dir=self.attempts_dir,
                sandbox_command=self.sandbox_command,
                context=probe_context,
            )
            record = run_emulation_agent(
                self.agent_factory,
                "probe",
                probe_context,
                [probe_tool],
                self.max_iterations,
                _probe_prompt(self.user_input, target, task),
                name=name,
                target=target.relative_path,
                task=task,
            )
            attempts_after = _attempt_count(record_path)
            if record.status == "completed" and attempts_after <= attempts_before:
                record.status = "incomplete"
                record.error = "probe agent finished without executing emulate_target"

        with self._state_lock:
            self._records.append((sequence, record))
        return {
            "status": record.status,
            "target": target.relative_path,
            "task": task,
            "agent": record.name,
            "new_attempts": max(0, attempts_after - attempts_before),
            "output": _clip(record.output, _MAX_DELEGATION_RESULT_CHARS),
            "error": record.error,
        }


class EmulationTaskDelegatorTool(ExecutableTool):
    name = "delegate_emulation_task"
    description = (
        "Delegate one target-specific runtime question to an independent ReAct probe agent. "
        "Use this when the next task depends on the result of one selected target."
    )
    parameters = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Exact runnable relative_path returned by list_emulation_targets.",
            },
            "task": {
                "type": "string",
                "maxLength": _MAX_DELEGATED_TASK_CHARS,
                "description": "Concrete runtime observation required from the target-scoped probe agent.",
            },
        },
        "required": ["target", "task"],
        "additionalProperties": False,
    }

    def __init__(self, runner: EmulationTaskRunner, context: FlexibleContext | None = None) -> None:
        super().__init__(context=context)
        self.runner = runner
        self.timeout = _delegation_timeout_seconds(runner)
        self.used = False

    def execute(self, **kwargs: Any) -> str:
        self.used = True
        unexpected = set(kwargs) - {"target", "task"}
        if unexpected:
            return json.dumps({"status": "rejected", "error": f"unsupported parameters: {sorted(unexpected)}"})
        return json.dumps(
            self.runner.run(kwargs.get("target"), kwargs.get("task")),
            ensure_ascii=False,
        )


class ParallelEmulationTaskDelegatorTool(ExecutableTool):
    name = "delegate_emulation_tasks"
    description = (
        "Delegate independent target-specific runtime questions to separate ReAct probe agents in one bounded "
        "parallel wave. Use the serial delegator when a later task depends on an earlier result."
    )
    parameters = {
        "type": "object",
        "properties": {
            "tasks": {
                "type": "array",
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Exact runnable relative_path returned by list_emulation_targets.",
                        },
                        "task": {
                            "type": "string",
                            "maxLength": _MAX_DELEGATED_TASK_CHARS,
                            "description": "Concrete runtime observation required from this target.",
                        },
                    },
                    "required": ["target", "task"],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["tasks"],
        "additionalProperties": False,
    }

    def __init__(self, runner: EmulationTaskRunner, context: FlexibleContext | None = None) -> None:
        super().__init__(context=context)
        self.runner = runner
        self.timeout = _delegation_timeout_seconds(runner)
        self.used = False

    def execute(self, **kwargs: Any) -> str:
        self.used = True
        unexpected = set(kwargs) - {"tasks"}
        if unexpected:
            return json.dumps({"status": "rejected", "error": f"unsupported parameters: {sorted(unexpected)}"})
        requested = kwargs.get("tasks")
        if not isinstance(requested, list):
            return json.dumps({"status": "rejected", "error": "tasks must be an array"})
        task_limit = _parallel_task_limit(self.context)
        accepted = requested[:task_limit]
        omitted_count = max(0, len(requested) - len(accepted))
        if not accepted:
            return json.dumps({
                "results": [],
                "delegation_limit": {
                    "requested_task_count": len(requested),
                    "accepted_task_count": 0,
                    "omitted_task_count": omitted_count,
                    "max_parallel_tasks": task_limit,
                },
            })

        def run_task(item: Any) -> dict[str, Any]:
            if not isinstance(item, dict):
                return {"status": "rejected", "error": "each task must be an object"}
            return self.runner.run(item.get("target"), item.get("task"))

        with ThreadPoolExecutor(max_workers=min(task_limit, len(accepted))) as executor:
            results = list(executor.map(run_task, accepted))
        return json.dumps({
            "results": results,
            "delegation_limit": {
                "requested_task_count": len(requested),
                "accepted_task_count": len(accepted),
                "omitted_task_count": omitted_count,
                "max_parallel_tasks": task_limit,
            },
        }, ensure_ascii=False)


def _probe_prompt(user_input: str, target: EmulationTarget, task: str) -> str:
    return (
        f"Root emulation goal:\n{user_input[:_MAX_DELEGATED_TASK_CHARS]}\n\n"
        f"Fixed target: {target.relative_path}\n"
        f"Delegated task:\n{task}\n\n"
        "Treat the delegated task as an observation objective, not an argv contract. Independently choose the "
        "smallest sufficient argv subset, and use earlier results to adapt later attempts. Suggested arguments "
        "do not require exhaustive execution unless the root goal explicitly names exact arguments. "
        "Use emulate_target to collect the requested bounded runtime evidence. argv contains only arguments "
        "after the executable. Report observations and limitations when the task is resolved."
    )


def _attempt_count(path: Path) -> int:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(value, dict):
        return 0
    attempts = value.get("attempts")
    if isinstance(attempts, list):
        return len(attempts)
    return 1 if isinstance(value.get("result"), dict) else 0


def _parallel_task_limit(context: FlexibleContext | None) -> int:
    try:
        configured = int(context.get("max_parallel_tasks_per_delegation", 3) or 3) if context else 3
    except (TypeError, ValueError):
        configured = 3
    return max(1, min(32, configured))


def _delegation_timeout_seconds(runner: EmulationTaskRunner) -> int:
    overrides = runner.context.get("llm_overrides", {})
    try:
        llm_timeout = int(overrides.get("timeout_seconds", 120)) if isinstance(overrides, dict) else 120
    except (TypeError, ValueError):
        llm_timeout = 120
    per_iteration_budget = max(1, llm_timeout) + runner.timeout_seconds + 1
    return max(30, runner.max_iterations * per_iteration_budget)


def _clip(value: str, limit: int) -> str:
    return value if len(value) <= limit else f"{value[:limit]}..."
