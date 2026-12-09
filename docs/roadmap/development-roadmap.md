# Development Roadmap

Last reviewed: 2026-07-29

## Objective

Increase evidence quality and runtime observability while reducing fixed LLM overhead, repeated enumeration, and low-value delegation. Plans become current capability only after the relevant [verification gates](../verification/test-gates.md) pass and [Feature Status](../status/feature-status.md) is updated.

## Completed Baseline

### Runtime Guardrails

- Child contexts carry root/task summaries and task indexes.
- Agent depth, iterations, parallel work, shell output, history, and recoverable errors are bounded.
- Delegators enforce firmware-root and current-scope boundaries.
- Delegation-limit results avoid invalid wait cycles.

### Knowledge Storage Overhead

- Structured findings are stored directly.
- Empty/no-finding and unsupported partial results skip KB-storage LLM work.
- Schema-rich unstructured output retains a KB-agent fallback.
- KB-query cache entries account for record-store changes.

## Structural Simplification Implemented

Goal: remove obsolete execution paths, ineffective interfaces, forwarding-only runtime layers, and repeated agent execution logic through the [dated structural refactor plan](records/2026-07-24-structural-refactor-plan.md).

Execution rules:

- one atomic change and one focused test at every step;
- stop on the first failed local gate or unexpected CodeGraph impact;
- preserve active FirmHive lifecycle, state, progress, and artifact contracts;
- apply the plan-specific bounded-gate exception documented in [Test Gates](../verification/test-gates.md), with no full deterministic gate for this sequence.

Exit criteria: every planned step has a passing focused-test record, obsolete references are absent, bounded workflow smokes pass, and the status/design/verification owners reflect the implemented structure.

Available evidence:

- characterization gates `SR-0.1` through `SR-0.3` pass;
- obsolete tasking, legacy LLM client, roles, queue/event models, and inactive graph-state fields are removed;
- Phase 1 gates `SR-1.1` through `SR-1.5` pass;
- dead helpers/history strategies and ineffective CLI/config/benchmark interfaces are removed;
- Phase 2 gates `SR-2.1` through `SR-2.11` and their required bounded no-LLM workflow smokes pass;
- runtime lifecycle flattening, assistant/delegator consolidation, and MasterAgent responsibility splitting are complete;
- the matched DeepSeek control/candidate smoke retains one normalized candidate finding with explicit token, knowledge, and verification evidence;
- the final focused cross-phase and documentation audits pass without invoking the plan-waived full deterministic gate.

Acceptance exceptions:

- Phase 3 lacks the required `SR-W1` run at each atomic lifecycle boundary;
- the dirty-tree implementation has no one-step/one-commit history;
- progressive-exploration behavior changes share the same dirty tree and require their own acceptance plan.

## Now

### Standalone Emulation Workflow

Goal: mature the implemented natural-language [standalone ReAct emulation workflow](records/2026-07-29-standalone-emulation-workflow.md) from bounded user-mode task decomposition and probes to reproducible service-level runtime evidence.

The focused handoff/evidence/log optimization is recorded in [Emulation Workflow Optimization](records/2026-08-01-emulation-optimization.md).
The active Master/delegation design is recorded in [Natural-Language Emulation Orchestration](records/2026-08-01-natural-language-emulation-orchestration.md).

Exit criteria:

- interpreter and shared-library prerequisites are classified before launch;
- natural-language goals produce observable Master Tool choices and target-scoped serial/parallel task records;
- readiness and protocol probe Tools cover supported HTTP, CLI, and daemon targets;
- CPU, memory, process, output, and total-run budgets are enforced and recorded;
- immutable attempts and cleanup state support safe resume;
- a conditional real `bwrap + qemu-*-static` smoke retains backend versions and evidence.

### Progressive Exploration Acceptance

Goal: finish the current working-tree implementation as a measured runtime change.

Exit criteria:

- focused and full deterministic gates pass;
- matched control/candidate real-LLM smokes record calls, tokens, agents, knowledge records, and findings;
- low-budget scopes avoid child calls while high-budget scopes retain delegation;
- no fixture- or firmware-family-specific scoring branches;
- status, architecture, and verification records are updated before commit.

### Interface Integrity

Goal: remove or implement exposed configuration and CLI interfaces with no downstream effect.

Exit criteria: each retained interface has one documented owner, a production consumer, focused tests, and observable output; removed interfaces disappear from CLI/config examples and benchmark matrices.

## Next

### Structured Result Envelopes

Standardize tool and assistant results around status, useful payload, metadata, and recoverable errors. Branch exhaustion, already-inspected scope, no supported finding, limits, timing, and truncation should become machine-readable runtime inputs.

### Budget-Aware Runtime Policy

- Add soft and hard budgets for LLM calls, tokens, tools, and delegation.
- Make retry policy depend on error class.
- Prefer completion when the next action cannot materially improve evidence.
- Expose bounded probes for token, tree, knowledge, tool, and prompt behavior.

## Later

### Runtime Event Layer

Record stable events for agent creation, delegation, tools, exhaustion, evidence storage, knowledge queries, and verification. Event records should support execution reconstruction without parsing full message logs.

### Central Scheduling

Move global parallelism, task deduplication, cancellation, timeout policy, and task routing under a runtime scheduler. Assistant tools currently construct and run child agents directly.

### Reproducible Evaluation

Complete the firmware experiment matrix with immutable run manifests, normalized outputs, manual-audit decisions, and versioned aggregation. Paper claims must pass the experiment gate before being promoted from draft evidence.

## Historical Records

- [Progressive FirmHive Exploration Implementation Plan](records/2026-06-23-progressive-firmhive-exploration-plan.md)
- [Structural Refactor Execution Plan](records/2026-07-24-structural-refactor-plan.md)
- [Standalone Emulation Workflow](records/2026-07-29-standalone-emulation-workflow.md)
- [Natural-Language Emulation Orchestration](records/2026-08-01-natural-language-emulation-orchestration.md)

Historical checkboxes record work performed at that time. Current acceptance is determined by this roadmap, Feature Status, and the verification group.
