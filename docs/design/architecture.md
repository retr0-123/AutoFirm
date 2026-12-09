# System Architecture

## System Context

Auto Firm Agent (AFA) analyzes raw firmware images and extracted filesystems. The LLM-driven FirmHive path combines input preparation, deterministic inventory, registry-backed tools, hierarchical agents, shared knowledge, independent verification, and normalized reporting. The no-LLM path validates inventory and output plumbing only.

Firmware emulation is a peer natural-language workflow with a separate CLI, state, agents, artifacts, and result contract. It reuses input preparation, inventory, the generic ReAct loop, serial/parallel task delegation, and the QEMU Tool implementation without entering static or FirmHive scan routing.

Current capability is owned by [Feature Status](../status/feature-status.md). Normative structural constraints are owned by [Design Rules](design-rules.md).

## Execution Paths

### Common Entry

1. `auto_firm_agent.cli.scan()` loads YAML configuration, applies CLI overrides, and prepares a `Workspace`.
2. `agent.orchestration.scan.run_scan()` initializes the tool registry and prepares a raw file through an `input` tool when needed.
3. `agent.orchestration.routing.run_configured_scan()` selects no-LLM or FirmHive mode.
4. `agent.orchestration.result.build_scan_result()` normalizes the selected mode into common Markdown and JSON reports.

### No-LLM Path

`agent.orchestration.static_scan` inventories the firmware and returns an empty finding set. `static_artifacts` writes deterministic inventory/evidence artifacts. This path does not invoke the registry's vulnerability-analysis tools.

### FirmHive Path

1. `agent.orchestration.scan_modes.run_llm_scan()` constructs the canonical `agent.runtime.runtime.FirmHiveRuntime` entry directly.
2. `agent.runtime.runtime.FirmHiveRuntime` prepares the FirmHive output directory and run context.
3. `agent.runtime.run_context` builds inventory, shared knowledge, tool adapters, and runtime state.
4. `agent.runtime.master_factory` composes the analysis-only `FirmwareMasterAgent`, `FirmwareVerificationRunner`, and `FirmHiveLegacyReporter`; `master_config` maps analysis inputs only.
5. `agent.runtime.phases` runs analysis and optional verification through their direct owners and the orchestration progress adapter.
6. `agent.runtime.runtime` invokes legacy reporting once after all enabled phases.
7. `agent.runtime.state`, `run_context`, and `finalize` normalize records, merge knowledge, attach inventory, and write artifacts into `FirmwareGraphState`.
8. `agent.orchestration.llm_result` converts that state into the common `ScanResult` report path.

### Emulation Path

1. `auto_firm_agent.emulation.cli.emulate()` loads configuration, applies the optional `--task` natural-language override, and prepares an isolated workspace.
2. `emulation.workflow.run_emulation_workflow()` prepares a raw image when needed and inventories the selected rootfs.
3. `emulation.discovery` profiles bounded ELF program headers, excludes libraries and duplicate hashes, scores service/startup targets, and applies `max_targets`.
4. Preflight resolves PT_INTERP and DT_NEEDED through rootfs-contained loader/library paths. Missing prerequisites, malformed dynamic metadata, and missing QEMU backends remain structured non-launch outcomes.
5. One Emulation Master ReAct agent receives the natural-language goal and the inventory, serial delegation, parallel delegation, and evidence Tools.
6. The Master chooses the smallest sufficient task decomposition. Each accepted delegation creates an independent target-scoped Probe ReAct agent with exactly one fixed `emulate_target` Tool.
7. Each Probe selects bounded post-executable arguments; the Tool selects the configured architecture-specific QEMU backend and persists append-only evidence. The Master reads accumulated evidence and synthesizes observations, failures, inferences, and limitations.
8. The deterministic workflow coordinator evaluates Master/Probe records and evidence, then writes `EmulationWorkflowResult` to `artifacts/emulation/runs/<run-id>/manifest.json`.

## Ownership Boundaries

| Package | Owns | Does not own |
|---|---|---|
| `cli.py` | User arguments, overrides, workspace selection, progress shell | Runtime analysis policy |
| `config/` | YAML loading and typed schemas for consumed runtime/tool controls | Workspace selection, log-level selection, or inactive compatibility fields |
| `workspace/` | Run directory creation | Artifact semantics |
| `inventory/` | Filesystem inventory and asset classification | Vulnerability findings |
| `emulation/` | Standalone emulation workflow, target discovery, ReAct role composition, evidence and manifest | Scan routing or vulnerability verdicts |
| `agent/orchestration/` | Mode routing, setup, progress, result assembly | Agent-loop mechanics |
| `agent/runtime/` | FirmHive preparation, owner composition, phase dispatch, reporting timing, finalization | Generic agent execution or verification mechanics |
| `agent/knowledge/` | Shared-knowledge schema, repository, query, patching | Raw agent conversation logs |
| `agent/state/` | Active normalized firmware state and KB projections | Workspace lifecycle or legacy planning queues |
| `agent_core/` | Generic agent loop, tools, context, history, delegation, firmware roles | CLI and AFA report ownership |
| `tools/` | Registry, input preparation, deterministic analysis adapters, and bounded worker actions | Orchestration decisions |
| `analysis/` | Finding, entry, sink, route, and evidence models | Report serialization |
| `reporting/` | Markdown and JSON report serialization | Finding discovery |
| `benchmark/` | Run matrices, metrics, token aggregation, paper statistics | Runtime correctness |

## FirmHive Internal Structure

| Concern | Modules |
|---|---|
| Runtime composition | `agent/runtime/master_config.py`, `master_factory.py`, `runtime.py` |
| Analysis | `agent_core/firmware/master_agent.py` |
| Verification | `agent_core/firmware/verification_runner.py` |
| Legacy FirmHive reporting | `agent/runtime/legacy_reporter.py` |
| Phase dispatch | `agent/runtime/phases.py` |
| Runtime snapshots and normalization | `agent/runtime/kb/`, `state.py`, `run_context.py`, `finalize.py` |
| Generic decision loop | `agent_core/baseagent.py`, `agent_core/agent/` |
| Tool execution and background work | `agent_core/tools/`, `agent_core/background/` |
| Agent construction and assistants | `agent_core/core/builder.py`, `core/assistants.py` |
| Firmware roles and blueprint | `agent_core/firmware/blueprint.py`, `master_agent.py`, `planner_agent.py`, `executor_agent.py` |
| Delegation and scope | `agent_core/firmware/delegator/` |
| Agent-facing knowledge/inspection tools | `agent_core/firmware/tools/` |

## State and Data Flow

Inventory becomes `FirmKnowledgeBase.layer_0_inventory` and runtime context. Agents write raw records under `artifacts/firmhive/`. Finalization reads knowledge, verification, tree, and message-derived findings, then writes normalized AFA state and reports.

Progressive exploration in the current working tree adds an inventory-derived directory index. `agent/runtime/exploration.py` builds records; `agent_core/firmware/exploration_policy.py` interprets them for context output and delegation decisions. The index controls exploration budget and is not a vulnerability score.

## Current Contracts

- `run_scan()` returns `ScanResult` in both modes.
- `FirmHiveRuntime.run()` returns `FirmwareGraphState`.
- `FirmwareGraphState` contains only firmware path, inventory, findings, FirmKB, agent/FirmHive traces, verification results, limitations, and artifacts.
- Deterministic and FirmHive paths use the same normalized finding/report model.
- Delegated targets remain within firmware root and the current agent scope.
- Shared knowledge modes are `none`, `flat`, and `layered`; tree-aware retrieval is independent.
- CLI `--output` owns workspace selection and CLI `--log-level` owns logging verbosity; neither is duplicated in YAML configuration.
- Scan configuration exposes the consumed file-size limit; FirmHive iteration budgets and benchmark resume remain owned by their active runtime and scheduler paths.
- Structured findings use direct storage; suitable unstructured output may use KB-agent triage.
- A raw file is accepted only when an enabled `ToolPluginSpec` with `registry_kind="input"` returns a validated directory through `InputPreparationResult`.
- `firmware-unpack` owns extraction artifacts and rootfs candidate selection; inventory receives only its prepared directory.
- `run_emulation_workflow()` returns `EmulationWorkflowResult` and never modifies `FirmwareGraphState` or scan findings.
- The Emulation Master and every delegated Probe are fresh `BaseAgent` instances using the shared `thought/action/action_input/status` ReAct contract.
- The Master owns intent analysis, Tool selection, and serial/parallel task decomposition. The workflow coordinator owns target discovery, target containment, bounds, records, and final status.
- Delegation requires an exact runnable inventory `relative_path` and a concrete observation objective. Probe agents receive that objective, a fixed target, the post-executable `argv` boundary, and an `emulate_target` tool-use requirement; each Probe independently selects the smallest sufficient adaptive argument sequence.
- Serial and parallel delegation Tool timeouts cover the configured child ReAct iteration budget plus guest-process timeouts, preventing an outer Tool timeout from leaving active child agents behind while the Master retries work.
- A probe agent is authorized for exactly one rootfs-contained target. QEMU execution retains command, exit state, timeout state, target hash, bounded excerpts, log paths, isolation state, and limitations.
- Probe evidence is append-only per target hash with per-attempt requested/effective `argv`; Master history receives compact summaries while complete records stay in the run artifact directory.
- Probe Agent creation requires a runnable preflight status. Unsupported targets never invoke a backend and remain visible to the Master and manifest consumers.
- QEMU actions are not registered as FirmHive worker actions.
- Internal contracts are subject to deliberate refactoring and do not imply backward compatibility.

## Workspace and Outputs

```text
<run>/
  logs/run.log
  reports/report.md
  reports/report.json
  artifacts/
    unpacking/
      manifest.json
      unblob-report.json
      stdout.log
      stderr.log
    emulation/runs/<run-id>/
      manifest.json
      evidence/*.json
      attempts/qemu-user-*/
      agent-logs/
    inventory.json
    evidence.json
    firm_kb.json
    agent_trace.json
    firmhive_trace.json
    firmhive/
      knowledge_base.jsonl
      verification_results.jsonl
      agent_tree.jsonl
      token_usage.jsonl
      *_logs/**/message.jsonl
```

Files are conditional on scan mode and enabled behavior. Classification, retention, and canonical token sources are defined in [Logging Rules](../verification/logging.md).

## Reading Order

1. `src/auto_firm_agent/cli.py`
2. `src/auto_firm_agent/agent/orchestration/scan.py`
3. `src/auto_firm_agent/agent/orchestration/routing.py`
4. `src/auto_firm_agent/agent/runtime/runtime.py`
5. `src/auto_firm_agent/agent_core/firmware/master_agent.py`
6. `src/auto_firm_agent/agent/runtime/finalize.py`
7. `src/auto_firm_agent/reporting/writer.py`

Executable behavior references: `tests/test_scan_e2e.py`, `tests/test_firmhive_orchestrator.py`, and `tests/test_firmhive_runtime.py`.
