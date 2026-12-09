# Feature Status

Status date: 2026-08-01

## Project Maturity

Auto Firm Agent (AFA) is a functional `0.1.0` research prototype. Its implemented vulnerability-analysis path is the LLM-driven FirmHive runtime. The no-LLM path validates inventory, workspace, artifact, and report plumbing and always begins with an empty findings list.

The package and internal APIs are under active development. They are not a stable compatibility surface or a production security product.

## Verified Baseline (2026-07-29)

- Release baseline: initial public snapshot.
- Code graph: 1,637 nodes and 12,619 edges across 213 Python/Bash files.
- Deterministic suite: 422 tests passed for the documented working tree.
- CLI and paper build load successfully.

Commands, evidence requirements, and the distinction between deterministic tests and external effectiveness are owned by [Test Gates](../verification/test-gates.md).

## Implemented and Verified

| Capability | Current behavior |
|---|---|
| CLI and workspace | Accepts an extracted directory or raw firmware file and writes logs, artifacts, and reports under a selected run directory. |
| No-LLM mode | Builds inventory and empty evidence/findings outputs to validate the deterministic pipeline. |
| FirmHive analysis | Runs hierarchical LLM agents for evidence collection, finding construction, and optional verification. |
| Shared knowledge | Supports `none`, `flat`, and `layered` modes plus optional tree-aware retrieval. |
| Finding storage | Stores structured findings directly and uses KB-agent triage only for suitable unstructured output. |
| Runtime controls | Bounds levels, iterations, parallel delegation, retained history, shell output, and recoverable format/tool errors. |
| Tool registry | Provides ELF strings, configurable Lua/external static-analysis/IDA tools, and raw-image input preparation. |
| Standalone emulation | Accepts a natural-language goal, runs an Emulation Master that selects serial/parallel delegation Tools, creates target-scoped Probe ReAct agents, executes sandboxed architecture-specific QEMU Tools, and writes a separate evidence manifest. |
| Normalized output | Writes Markdown/JSON reports plus normalized knowledge, evidence, trace, and agent artifacts. |
| Benchmark support | Builds run matrices, executes variants, and writes JSONL/CSV summaries. |

## Implemented in This Release

Firmware input and standalone emulation are implemented in this release:

- `firmware-unpack` invokes configured `unblob`, stores logs/reports, scores extracted rootfs candidates, and returns an `InputPreparationResult` before inventory;
- `auto-firm-emulate` accepts `--task` or `emulation.user_input`, then runs one Master and its task-selected target-scoped Probe agents on the shared ReAct loop;
- target discovery profiles ELF architecture, excludes libraries and duplicate hashes, applies deterministic priority, and obeys `emulation.max_targets`;
- bounded program-header preflight resolves PT_INTERP and DT_NEEDED without section tables, rejects truncated targets, and records missing loader/library/backend outcomes before Agent creation;
- each probe Tool fixes one authorized target, selects `emulation.qemu_commands[architecture]`, uses the configured sandbox, bounds runtime, cleans the process group, and stores target hashes and logs;
- the Master selects inventory, serial delegation, parallel delegation, and evidence Tools; delegated observation objectives are retained in agent records, each Probe chooses a minimal adaptive post-executable argv sequence, delegation waits cover the complete child loop, retries are retained per target hash, evidence context is compacted to its history budget, and probe logs are task-specific;
- the old FirmHive `qemu_run_binary` worker registration has been removed;
- focused deterministic tool/CLI/config tests pass; the full deterministic suite was not run for this change.

Progressive exploration is present in this release:

- deterministic directory exploration records and budget classes;
- inventory-layer persistence and runtime-context propagation;
- bounded policy hints in agent context;
- directory/file self-delegation guards;
- low-budget directory downgrade to local probes.

The structural-refactor acceptance used focused and bounded workflow gates; its plan-specific exception intentionally waived a new full deterministic run. Reproducible matched real-LLM evidence is now recorded for the refactored runtime.

## Structural Refactor Implemented With Evidence Exceptions

This release implements the [Structural Refactor Execution Plan](../roadmap/records/2026-07-24-structural-refactor-plan.md), but the plan's acceptance protocol is incomplete. Phase 0 added runtime, assistant, and MasterAgent characterization. Phase 1 removed the legacy tasking and LLM-client packages, role/tool-scope model, queue/event models, and inactive graph-state fields. Phase 2 removed dead helper/history APIs and ineffective scan resume, step-limit, output/logging/focus, delegation, and blueprint configuration surfaces. `SR-2.11` closed Phase 2 by making `llm.token_usage_path` the shared active writer/aggregator source, retaining `llm.token_run_id` for benchmark row identity, and failing successful benchmark aggregation when required token evidence is absent.

The active `FirmwareGraphState` contract now contains firmware path, inventory, findings, FirmKB, agent/FirmHive traces, verification results, limitations, and artifacts. CLI output selection and log level remain active CLI-owned controls; FirmHive `max_iterations`, benchmark resume, configured token-source/run identity, and consumed ablations remain. Phase 3 forwarding layers have been removed; its focused tests, current-state selectors, and cumulative bounded fake-LLM workflow pass. The required per-step `SR-W1` runs were omitted, so Phase 3 intermediate-state acceptance remains unproven. The work also lacks the plan-required atomic commits. These historical gaps cannot be repaired by relabeling final-state tests as intermediate evidence.

Phase 4 is complete. Serial and parallel assistant shells share one subagent executor for prompt/context preparation, agent configuration, construction, and invocation while retaining their distinct input, error, concurrency, truncation, and result-envelope contracts. File and directory delegators share their target-specific guards, scope preparation, prompt framing, and deep-task text; the function delegator inherits the shared parallel executor directly. All four focused gates and a cumulative bounded fake-LLM workflow pass.

Phase 5 is complete. `FirmwareMasterAgent` owns analysis only. `FirmwareVerificationRunner` owns finding selection, batching, verification context and agent execution, sequential/concurrent scheduling, locked JSONL writes, token deltas, and duration accumulation. `FirmHiveLegacyReporter` owns raw and verification Markdown generation, configured token aggregation, and `summary.txt`. The runtime composition root constructs the three owners, dispatches enabled phases, and invokes legacy reporting once after phase completion. The Phase 5 focused selectors, boundary characterization, bounded fake-LLM workflow, and 168-test adjacent scope pass.

The matched `SR-W3` DeepSeek gate uses one fixed subject, prompt, model, and bounded effective configuration for control and candidate. Both runs exit successfully with token evidence and zero parser failures; the candidate produces four KB records, one verification record, and one normalized finding where the control produces none. Detailed counts, hashes, timings, and protected artifact roots are owned by the structural-refactor ledger.

Its executable one-step/one-test matrix is owned by [Structural Refactor Focused Gates](../verification/records/2026-07-24-structural-refactor-gates.md). Available evidence and explicit limitations are recorded in the structural-refactor ledger in that directory.

## Known Limitations

- LLM runs can still spend substantial calls and tokens on enumeration and delegation.
- Exploration scoring is an early execution-budget heuristic, not a vulnerability score.
- Global task deduplication, cancellation, and budget ownership remain decentralized.
- Runtime behavior is reconstructed from several logs and artifacts; there is no unified event layer.
- Optional integrations require local installations and are outside the default deterministic suite.
- Standalone QEMU user-mode defaults to `bwrap` filesystem/network isolation. Library resolution currently covers rootfs-contained standard library directories and one-level ABI subdirectories; RPATH, RUNPATH, and `ld.so.cache` interpretation remain planned. Readiness protocols, system-mode QEMU, FirmAE adapters, resource cgroups, and real-firmware external acceptance also remain planned.
- Raw-image input currently depends on the configured `unblob` executable; format-specific fallback backends are planned.
- Real firmware effectiveness, recall, and cost require controlled benchmark evidence.
