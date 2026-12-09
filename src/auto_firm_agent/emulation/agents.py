import json
from collections.abc import Callable, Sequence
from typing import Any, Literal, Protocol

from auto_firm_agent.agent_core.baseagent import BaseAgent
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.emulation.models import EmulationAgentRecord


EmulationAgentRole = Literal["master", "probe"]


class ReActAgent(Protocol):
    def run(self, user_input: str) -> Any:
        ...


AgentFactory = Callable[[EmulationAgentRole, FlexibleContext, Sequence[ExecutableTool], int], ReActAgent]


_ROLE_PROMPTS: dict[EmulationAgentRole, str] = {
    "master": (
        "You are AFA's emulation master agent. Interpret the user's natural-language runtime goal, "
        "inspect the bounded target inventory, and choose the smallest sufficient Tools and tasks. "
        "Use delegate_emulation_task for dependent single-target work and delegate_emulation_tasks "
        "for independent parallel work. Each delegated task must name one inventory relative_path, "
        "describe the observation objective and constraints, and leave argv selection to the target-scoped "
        "probe agent; do not prescribe a fixed argv sequence unless the user explicitly requested it. "
        "Read accumulated evidence before finishing, account for delegated tasks and unsupported targets, "
        "and separate observations, inferences, failures, and limitations. Process construction remains "
        "inside Tools; use delegation instead of composing shell commands."
    ),
    "probe": (
        "You are a target-scoped emulation probe agent. Analyze the delegated task, choose bounded "
        "post-executable argv, and use emulate_target to collect the required runtime evidence for exactly "
        "one fixed target. Prefer help, version, or harmless self-tests before service startup. You may make "
        "additional bounded attempts when the first result leaves the delegated observation unresolved. "
        "Treat a nonzero or timed-out attempt as unresolved unless it conclusively answers the delegated "
        "objective; use the observed output to choose a bounded alternative and seek a successful observation. "
        "Finish with observed facts, attempt differences, and limitations."
    ),
}


def build_emulation_agent(
    role: EmulationAgentRole,
    context: FlexibleContext,
    tools: Sequence[ExecutableTool],
    *,
    max_iterations: int,
    llm_client: object | None = None,
) -> BaseAgent:
    agent_instance_name = context.get("agent_instance_name") or f"Emulation{role.title()}Agent"
    return BaseAgent(
        llm_client=llm_client,
        tools=list(tools),
        system_prompt=_ROLE_PROMPTS[role],
        max_iterations=max_iterations,
        context=context,
        agent_instance_name=str(agent_instance_name),
    )


def default_agent_factory(
    role: EmulationAgentRole,
    context: FlexibleContext,
    tools: Sequence[ExecutableTool],
    max_iterations: int,
) -> ReActAgent:
    return build_emulation_agent(role, context, tools, max_iterations=max_iterations)


def run_emulation_agent(
    factory: AgentFactory,
    role: EmulationAgentRole,
    context: FlexibleContext,
    tools: Sequence[ExecutableTool],
    max_iterations: int,
    prompt: str,
    *,
    name: str,
    target: str | None = None,
    task: str | None = None,
) -> EmulationAgentRecord:
    try:
        context.set("agent_instance_name", name)
        output = factory(role, context, tools, max_iterations).run(prompt)
        return EmulationAgentRecord(
            role=role,
            name=name,
            status="completed",
            target=target,
            task=task,
            output=_output_text(output),
        )
    except Exception as exc:
        return EmulationAgentRecord(
            role=role,
            name=name,
            status="failed",
            target=target,
            task=task,
            error=f"{type(exc).__name__}: {exc}",
        )


def _output_text(output: Any) -> str:
    if isinstance(output, str):
        return output
    return json.dumps(output, ensure_ascii=False, default=str)
