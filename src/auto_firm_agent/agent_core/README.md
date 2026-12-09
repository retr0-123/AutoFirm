# AFA Agent Core

`auto_firm_agent.agent_core` is the embedded agent runtime used by Auto Firm Agent's FirmHive pipeline. It provides the LLM decision loop, tool execution, context inheritance, history compaction, background work, hierarchical delegation, and firmware-specific agent roles.

This package is an internal subsystem of AFA. It is not installed or configured as a standalone HiveMind repository, and its APIs are not a stable public compatibility surface.

System boundaries and normative constraints are defined in [System Architecture](../../../docs/design/architecture.md) and [Design Rules](../../../docs/design/design-rules.md). This file owns only package-local orientation.

## Architecture

| Path | Responsibility |
|---|---|
| `baseagent.py` | Public `BaseAgent` facade for sync, async, and stream entry points. |
| `agent/` | Decision-loop actions, parsing, completion, error budgets, background handling, and stream events. |
| `basetool.py`, `tools/` | Tool abstraction, construction, execution, and result formatting. |
| `context.py` | `FlexibleContext` and inherited runtime keys for child agents. |
| `core/builder.py` | `AgentConfig`, `AssistantToolConfig`, and isolated agent/tool construction. |
| `core/assistants.py` | Serial and parallel child-agent delegation. |
| `background/` | Background job state and result collection. |
| `llmclient.py`, `llm/` | OpenAI-compatible sync/async clients, configuration, callbacks, and token logging. |
| `firmware/` | FirmHive blueprint, master/planner/executor agents, delegators, prompts, and agent-facing tools. |

## Runtime Model

`BaseAgent.run()` and `BaseAgent.arun()` execute a bounded loop:

1. Build the system prompt and compacted history.
2. Request a structured LLM response.
3. Parse and validate the requested action.
4. Execute a tool, wait for background work, recover from a bounded error, or finish.
5. Append the result to history and continue until completion or a configured limit.

`stream()` and `astream()` expose the corresponding event history for observation. Sync and async paths are maintained separately and should both be tested when shared behavior changes.

## Agent Construction

`AgentConfig` declares an agent class, its tool or assistant configurations, prompt, iteration limit, and instance name. `build_agent()` creates isolated tool instances for a `FlexibleContext`. `AssistantToolConfig` defers construction of a child blueprint until a serial or parallel assistant delegates work.

Production construction starts in:

- `auto_firm_agent.agent.runtime.master_config`
- `auto_firm_agent.agent.runtime.master_factory`
- `auto_firm_agent.agent.runtime.master_factory`
- `auto_firm_agent.agent_core.firmware.blueprint`

These modules inject YAML-derived LLM overrides and runtime limits. Do not document `config.ini` as the AFA configuration interface; AFA uses `config.example.yaml` and `AppConfig`.

## Context and Delegation

`FlexibleContext` carries scoped runtime state. Child contexts inherit selected keys such as firmware root, output directory, knowledge mode, inventory/exploration summaries, and runtime limits.

Firmware delegators must:

- resolve targets within firmware root and current scope;
- create an isolated child context and agent instance;
- preserve task metadata and bounded history;
- report delegation limits and policy downgrades as structured results;
- avoid delegating the directory or file already assigned to the current agent.

## Knowledge and Findings

Agent-facing knowledge tools use `knowledge_base.jsonl` during a run. Structured findings are stored directly when possible. AFA runtime finalization converts records into `FirmKnowledgeBase`, normalized findings, traces, and report artifacts.

Supported shared-knowledge modes are `none`, `flat`, and `layered`; tree-aware retrieval is an independent option.

## Verification

Applicable focused, full-regression, and external-smoke requirements are owned by [Test Gates](../../../docs/verification/test-gates.md). Raw agent messages and token records follow [Logging Rules](../../../docs/verification/logging.md).
