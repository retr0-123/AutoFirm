# Design Rules

These rules are normative for new work and refactoring. Current exceptions belong in [Feature Status](../status/feature-status.md); planned repairs belong in the [Development Roadmap](../roadmap/development-roadmap.md).

## 1. Terminology

- **Auto Firm Agent (AFA):** product, repository, Python package, and CLI.
- **FirmHive runtime:** AFA's LLM-driven firmware analysis and verification path.
- **Emulation workflow:** AFA's independent natural-language intent analysis, target classification, task decomposition, runtime probing, and evidence-review path.
- **`auto_firm_agent.agent_core`:** embedded internal agent runtime.
- **FirmKB / `FirmKnowledgeBase`:** structured shared-knowledge model.
- **KTA-Firm:** research method/configuration used by the manuscript, not the product name.
- **FirmHive baseline:** external comparison system used by experiments.

Do not call `agent_core` a standalone HiveMind package or use deleted `firmhive_runtime/` module names.

## 2. Dependency and Ownership

- CLI code translates user intent into typed configuration and invokes orchestration.
- Orchestration selects modes and assembles results; it does not implement agent loops.
- `agent/runtime` adapts AFA state and tools to `agent_core` and owns FirmHive lifecycle.
- `agent_core` remains independent of CLI, reporting, and benchmark policy.
- Tool implementations return evidence or structured outcomes; they do not choose global scan strategy.
- Input tools prepare raw firmware before inventory and return a validated directory plus provenance; they do not mutate scan policy.
- Emulation orchestration remains separate from scan routing and vulnerability verdicts.
- The Emulation Master uses the shared ReAct loop to choose inventory, serial delegation, parallel delegation, and evidence Tools; each delegated Probe receives exactly one fixed target and one runtime Tool.
- Emulator process construction, isolation, timeouts, and cleanup remain deterministic Tool responsibilities; agents never compose shell commands.
- Reporting serializes normalized models and does not infer new findings.
- Benchmark code consumes completed run outputs and must not redefine runtime success.

Cross-boundary logic must live with the layer that owns the resulting contract. Avoid forwarding modules and compatibility wrappers when a design is replaced.

## 3. Configuration Integrity

- Every exposed CLI/config field must have one production consumer and focused tests.
- Defaults must be portable and must not contain machine-specific absolute paths or credentials.
- Unsupported interfaces are removed from CLI, schema, examples, and benchmark variants together.
- CLI overrides take precedence over YAML only where that precedence is explicit and tested.
- Secrets enter through environment substitution or ignored local configuration and never appear in logs or durable docs.

## 4. Runtime State and Results

- Cross-layer state uses typed models or explicit dictionaries with documented schemas.
- JSON/JSONL serialization boundaries are deterministic and UTF-8.
- Tool/assistant outcomes should separate status, useful payload, metadata, and recoverable errors.
- Exhausted, already-inspected, no-finding, limited, and failed states must be distinguishable without parsing prose.
- Normalization happens once at the runtime/state boundary; reports consume normalized findings.
- Input preparation, extraction, emulation, probing, cleanup, and failure states remain separate structured outcomes.

## 5. Scope and Delegation

- Resolve filesystem targets before agent construction.
- Enforce firmware root and current-scope containment in code.
- Do not delegate a directory or file already assigned as the current focus.
- Unknown exploration state may permit bounded inspection; low scores alone must not silently discard evidence.
- Delegation requires a concrete target or unresolved evidence question.
- Scoring and policy remain firmware-family-independent and cannot contain fixture-specific branches.
- Parallel fan-out respects configured caps and returns explicit limit metadata.
- Emulation delegation names one runnable inventory `relative_path`, carries a concrete observation objective into child context and manifest records, and serializes concurrent attempts per target. The Probe treats parent text as task provenance and independently chooses the smallest sufficient adaptive argv sequence.
- Emulation delegation Tools derive their outer timeout from the complete configured child-agent iteration and guest-process budgets; an active child wave must finish before control returns to the Master.

## 6. Knowledge and Evidence

- Inventory, raw agent records, normalized knowledge, verification, and reports are separate layers.
- Structured findings are stored directly; LLM triage is reserved for genuinely unstructured candidate evidence.
- Knowledge modes `none`, `flat`, and `layered` remain explicit experiment factors.
- Tree-aware retrieval adds provenance/ranking and must not be described as learned or symbolic tree reasoning.
- Cache validity includes the underlying knowledge-record fingerprint.

## 7. Observability

- Operational logs, raw model/agent evidence, normalized artifacts, and final reports remain separate.
- New runtime decisions must be observable through a structured result, artifact, or event.
- Log paths, sensitivity, retention, token-source selection, and gate records follow [Logging Rules](../verification/logging.md).
- Long output is written to ignored files; user-facing summaries contain counts, paths, exit state, and bounded evidence only.
- External tool stdout/stderr, backend reports, and emulation logs are artifacts; result payloads contain bounded excerpts and stable paths.

## 8. Testing and Change Completion

- Use code-review-graph before cross-file impact analysis and verify concrete source/tests before editing.
- Behavior changes add or update focused tests without fixture-specific production branches.
- Sync and async agent-loop behavior receive paired verification when shared semantics change.
- A change is complete only after its applicable [Test Gates](../verification/test-gates.md) pass.
- Status, roadmap, architecture, and verification docs are updated only in their owning group.

## 9. Documentation

- Current facts use dated status labels.
- Plans state exit criteria and never claim implementation.
- Architecture describes current boundaries; historical rationale lives under `design/records/`.
- Commands and pass criteria appear only in the verification group.
- Experimental or paper numbers require linked, reproducible evidence before being stated as results.
