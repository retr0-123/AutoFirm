# Structural Refactor Execution Plan

Date: 2026-07-24

Status: implementation complete; acceptance evidence incomplete

Implementation progress: Phases 0 through 5 are present in the current working tree. Corrective token-source gate `SR-2.11` passed with one configured writer/aggregator source, row-level benchmark run identity, and required-evidence failure behavior. Phase 3 focused tests and the final cumulative workflow pass, but the required per-step `SR-W1` runs were omitted and cannot be recovered after the intermediate states were overwritten. Phase 4 consolidated serial/parallel subagent execution and file/directory/function delegator mechanics. Phase 5 gives analysis, verification, and legacy reporting distinct owners, removes all MasterAgent forwarding, and reports once after enabled phases. The final focused audit and matched DeepSeek `SR-W3` pass. Acceptance remains incomplete because the work was not recorded as one commit per atomic step and Phase 3 lacks its required intermediate workflow evidence; the plan intentionally did not run the full deterministic gate.

## Purpose

Remove obsolete execution paths, ineffective interfaces, forwarding-only layers, and repeated agent-runtime logic. The work changes structure in small, independently reversible steps while preserving the active FirmHive scan behavior.

This record owns the refactor sequence, scope, and structural postconditions. Current capability remains owned by [Feature Status](../../status/feature-status.md), structural rules by the [Architecture](../../design/architecture.md) and [Design Rules](../../design/design-rules.md), and executable validation by [Structural Refactor Focused Gates](../../verification/records/2026-07-24-structural-refactor-gates.md) under the general [Test Gates](../../verification/test-gates.md).

## Scope

The planned work covers:

1. Characterization tests for runtime order, assistant contracts, and MasterAgent behavior.
2. Removal of the obsolete tasking, legacy LLM client, role, work-item, event, and unused graph-state design.
3. Removal of independently confirmed dead helpers and ineffective CLI/configuration contracts.
4. Flattening of the FirmHive runtime forwarding chain.
5. Consolidation of assistant and delegator execution logic.
6. Separation of analysis, verification, and legacy reporting responsibilities.

The work does not redesign vulnerability-analysis behavior, scoring policy, output schemas, or experiment methodology. ToolRegistry APIs and graph-only dead-code candidates remain outside scope until separately proven unused.

The same dirty working tree also contains progressive-exploration changes governed by the [Progressive FirmHive Exploration Plan](2026-06-23-progressive-firmhive-exploration-plan.md). Those behavior changes are a separate workstream. Because no atomic commits separate the workstreams, cumulative structural-refactor diff hashes include both and cannot independently prove behavior-preserving structural equivalence.

## Execution Rules

- One atomic structural change per step and commit.
- Run the step's focused test before and after its implementation.
- Stop immediately when a baseline is already failing or a post-change gate fails.
- Do not stack later refactors over a failed step.
- Update CodeGraph after every step and inspect the exact changed files and affected flows.
- Preserve unrelated working-tree changes and record the starting commit plus diff hash.
- Do not add compatibility wrappers for removed internal designs.
- The full deterministic suite is waived only for this plan. Every atomic step still requires its focused deterministic test.

## Per-Step Gate

Every numbered step maps to one `SR-*` gate in the [focused gate matrix](../../verification/records/2026-07-24-structural-refactor-gates.md#focused-test-matrix). That record owns the exact commands, before/after protocol, workflow triggers, pass criteria, and evidence schema.

A step cannot start until its focused baseline passes. It cannot finish until the same focused test passes after implementation and the structural postcondition below is confirmed by CodeGraph and repository search.

## Phase 0: Characterization

### Step 0.1: Runtime Lifecycle Order

Add a spy-based test for the complete runtime call order and single-call counts:

```text
output directory
-> inventory and initial knowledge
-> pretools
-> prescan
-> master construction
-> phase execution
-> state normalization
-> knowledge merge
-> artifact write
-> inventory attachment
-> completion progress
```

Gate: `SR-0.1`.

### Step 0.2: Assistant Contract Equivalence

Add parameterized characterization for serial and parallel prompt construction, child context, skip behavior, error representation, truncation, and result ordering.

Gate: `SR-0.2`.

### Step 0.3: MasterAgent Boundaries

Characterize KB-present and no-memory finding sources, verification batch order, concurrent result writes, token deltas, and final report timing.

Gate: `SR-0.3`.

Phase exit: all new tests pass against the pre-refactor implementation.

## Phase 1: Remove the Obsolete Execution Design

### Step 1.1: Remove Legacy Tasking

Delete `agent/tasking/analysis.py`, its package export, and its dedicated tests.

Gate: `SR-1.1`.

Postcondition: CodeGraph and repository search show no production or test reference to the legacy task blueprint or queue.

### Step 1.2: Remove the Legacy LLM Client

Delete `auto_firm_agent.llm`, obsolete parser tests, and inert E2E monkeypatches that assert the old client is not called.

Gate: `SR-1.2`.

Postcondition: production scan imports only the active `agent_core` LLM path.

### Step 1.3: Remove Legacy Roles

Delete `AgentRole` and its obsolete re-exports after confirming no active importer.

Gate: `SR-1.3`.

### Step 1.4: Remove Legacy Queue and Event Models

Delete `WorkItem` and `GraphEvent` and their obsolete tests and re-exports.

Gate: `SR-1.4`.

### Step 1.5: Remove Inactive Graph-State Fields

Remove graph-state fields that have no active runtime reader or writer. Retain FirmKB, findings, verification results, artifacts, inventory, and active traces.

Gate: `SR-1.5`.

Postcondition: graph state contains only active FirmHive and normalized-result contracts.

## Phase 2: Remove Dead Leaves and Ineffective Interfaces

Each item below is a separate step and test run.

| Step | Change | Gate |
|---|---|---|
| 2.1 | Delete `firmware/utils/finder.py` | `SR-2.1` |
| 2.2 | Delete unused parse-feedback builder | `SR-2.2` |
| 2.3 | Delete `FirmKbRepository.relevant_context` | `SR-2.3` |
| 2.4 | Delete `KeepLatestTool` | `SR-2.4` |
| 2.5 | Delete `TokenLimit` | `SR-2.5` |
| 2.6 | Delete `RepeatSystemMessage` | `SR-2.6` |
| 2.7 | Delete scan `max_steps` and `--max-steps` | `SR-2.7` |
| 2.8 | Delete scan `--resume` | `SR-2.8` |
| 2.9 | Delete ineffective output, logging, and focus fields | `SR-2.9` |
| 2.10 | Delete ineffective delegation and blueprint ablations | `SR-2.10` |
| 2.11 | Restore configured token-source ownership after legacy LLM-client removal | `SR-2.11` |

The benchmark resume mechanism, active `firmhive.max_iterations` budget, `llm.token_usage_path`, and `llm.token_run_id` remain. Removed interfaces must also disappear from examples, status, roadmap, and benchmark variants in the same step.

### Step 2.11: Preserve Configured Token Accounting

The legacy `auto_firm_agent.llm` client was one consumer of token configuration, but deleting that client does not delete the token-accounting contract. Make `llm.token_usage_path` the authoritative configured per-run token source and keep `llm.token_run_id` as the record identity supplied by CLI/benchmark runs.

Required behavior:

- do not unconditionally overwrite an explicit `llm.token_usage_path` from configuration;
- when the field is unset, resolve the default to `<run>/artifacts/firmhive/token_usage.jsonl` for the active FirmHive runtime;
- make the active FirmHive token writer and benchmark aggregation use the same resolved source;
- include the configured run ID in token evidence, or retain an equally explicit run-to-file mapping when the selected schema has no per-row run ID;
- record the selected path, schema, missing-file behavior, and deduplication rule in gate/experiment evidence;
- remove stale claims that `<run>/tokens.jsonl` is always written or always selected. That path remains valid only when explicitly configured and actually written.

Gate: `SR-2.11`.

Phase exit: one configured token source owns writing and aggregation for each run, and missing required token evidence fails rather than silently producing a valid zero/unknown metric.

## Phase 3: Flatten the Runtime Lifecycle

### Step 3.1: Remove the Orchestration Bridge

Delete `orchestration/llm_runtime.py`; make `scan_modes.run_llm_scan` call the canonical runtime entry directly.

Gate: `SR-3.1`.

### Step 3.2: Consolidate Output Preparation

Move the output-directory responsibility to the runtime composition root and delete its forwarding module.

Gate: `SR-3.2`.

### Step 3.3: Consolidate Master Construction

Keep configuration mapping in `master_config.py` and construction in `master_factory.py`; remove the forwarding-only runtime agent module.

Gate: `SR-3.3`.

### Step 3.4: Consolidate Phase Dispatch

Delete `runtime_phases.py`; use one progress adapter around `phases.run_firmhive_agent_phases`.

Gate: `SR-3.4`.

### Step 3.5: Consolidate Finalization

Remove `runtime_state.py` forwarding and accidental runtime re-exports. Keep state deserialization/normalization, knowledge merge, artifact writing, and inventory attachment under explicit owners.

Gate: `SR-3.5`.

Phase exit: the `scan` flow has one runtime composition root, no wrapper chain, unchanged lifecycle order, and unchanged state/artifact contracts.

Execution note: the five focused gates passed before and after their respective code changes. The required `SR-W1` workflow was omitted at each atomic boundary and later passed once against the cumulative `SR-3.1` through `SR-3.5` state. This proves the final bounded workflow but does not retroactively prove each intermediate workflow state. Phase 3 implementation is present, but its phase exit and the overall plan acceptance remain unverified under this plan's mandatory protocol.

## Phase 4: Consolidate Assistant and Delegator Execution

### Step 4.1: Extract the Shared Assistant Executor

Create an internal executor for task validation, skip decisions, prompt/context construction, agent construction, execution, and error normalization. Keep serial input handling and parallel fan-out/aggregation separate.

Gate: `SR-4.1`.

### Steps 4.2-4.4: Consolidate Delegators by Target Type

Refactor file, directory, and function delegators in separate steps. Keep path confinement in `scope.py` and exploration skip policy in `exploration_policy.py`.

Gates: file `SR-4.2`, directory `SR-4.3`, and function `SR-4.4`.

Phase exit: serial and parallel tools share execution mechanics while preserving schemas, names, timeouts, child-context fields, skip envelopes, counts, stable result order, error text, and thread completion.

## Phase 5: Split FirmwareMasterAgent

### Step 5.1: Extract Verification

Create `FirmwareVerificationRunner` for finding selection, batch construction, sequential/concurrent execution, JSONL writes, and verification duration. Keep temporary delegation from MasterAgent during this step.

Gate: `SR-5.1`.

### Step 5.2: Extract Legacy Reporting

Create runtime-owned `FirmHiveLegacyReporter` for raw Markdown, token aggregation, and `summary.txt`. Normalized AFA reports remain owned by top-level reporting.

Gate: `SR-5.2`.

### Step 5.3: Make Runtime Composition Explicit

Make runtime compose analysis, verification, and reporting directly; delete obsolete MasterAgent forwarding methods.

Gate: `SR-5.3`.

Phase exit: MasterAgent owns analysis only, verification and reporting have single owners, and runtime invokes reporting once after all phases.

## Bounded Workflow Acceptance

Run workflow gates `SR-W1` through `SR-W3` under the triggers and acceptance criteria defined by the [focused gate record](../../verification/records/2026-07-24-structural-refactor-gates.md#workflow-gates).

After the cumulative runtime and MasterAgent refactor, the conditional real-LLM smoke must pass or remain explicitly blocked; it cannot be silently omitted.

Use `.afa-smoke-limited-config.yaml` as the default bounded analysis profile for `SR-W3`. It routes the project analysis runtime to DeepSeek through the existing OpenAI-compatible client. Resolve the credential from the selected profile; profiles intended for sharing should declare `api_key: "${AFA_LLM_API_KEY}"`, which the configuration loader expands at runtime. Do not copy a literal API key into gate records, logs, commands, or documentation. The control and candidate runs must use the same firmware, prompt, model, limits, and configuration hash. `configs/firmware20-paper.yaml` is reserved for the paper experiment runner and is not the default structural-refactor smoke profile.

## Post-Review Corrections

The 2026-07-25 review corrections serialize concurrent token-log writes, count unique direct child directories, move `FirmHiveLegacyReporter` from `agent_core` to the runtime owner, and replace literal credentials in tracked DeepSeek profiles with environment substitution. Each correction has a focused regression test, and the cumulative impacted scope passes. These corrections improve the final working tree but do not repair the missing historical Phase 3 workflow runs or create the omitted atomic commit history.

## Completion Criteria

- Every atomic step has its own passing focused-test record.
- All planned obsolete modules and ineffective interfaces are absent from source, tests, examples, and current documentation.
- CodeGraph shows no stale importers, unexpected affected flows, or new reverse dependencies.
- Runtime lifecycle, state schemas, progress order, artifact paths, and result normalization remain stable.
- The required fake/no-LLM smokes and final conditional real-LLM smoke pass.
- Feature Status, Architecture, Development Roadmap, and Test Gates reflect the implemented result.
