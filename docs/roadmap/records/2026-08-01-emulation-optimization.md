# Emulation Workflow Optimization

Status date: 2026-08-01

Current orchestration: superseded by [Natural-Language Emulation Orchestration](2026-08-01-natural-language-emulation-orchestration.md). The argv, append-only evidence, bounded history, log identity, timeout, token, and QEMU smoke results remain active evidence from this checkpoint.

## Scope

This record documents the focused optimization completed after the first real-firmware SAMPLE run. The workflow remains a bounded user-mode QEMU flow; this checkpoint improved the then-active handoff, retry evidence, evidence-review context, and run diagnostics.

## Confirmed Problems

- Planner output could describe static-only inspection and that wording could suppress downstream runtime probes.
- Probe models could repeat the target path in `argv`, shifting the guest argument contract.
- A retry replaced the previous evidence record, so the reviewer could not compare attempts.
- All probe agents could write to the same generic message-log directory.
- The configured LLM request timeout was not forwarded to the OpenAI-compatible client.

## Implemented Contract

1. The planner must inspect inventory and finish with a downstream runtime handoff. The handoff is bounded to 4,000 characters, and known runnable targets are ordered by their first appearance while preserving deterministic fallback order.
2. Probe `argv` is defined as arguments after the executable. Exact duplicate target-path tokens are normalized once and both requested/effective values are retained in the record.
3. Evidence files are append-only per target hash. Each attempt stores its result and metadata; the top-level latest `result` remains available to existing readers.
4. The reviewer receives compact preflight and attempt summaries within the configured tool-history budget. Long excerpts are clipped, attempts beyond the first and last four are counted as omitted, and complete records remain on disk.
5. Probe log identities include the target hash prefix. Planner, every probe, and reviewer therefore have independent message-log directories.
6. `llm.timeout_seconds` is propagated to synchronous and asynchronous completion requests. Configured token usage path/run identity remain the canonical logging controls; when standalone emulation has no explicit path, the client writes to that run's output directory instead of the shared FirmHive tree.

## Focused Verification

| Step | Gate | Result |
|---|---|---|
| 1 | Probe argv normalization and append-only retry records | PASS: emulation workflow tests |
| 2 | Evidence compaction stays below history budget and preserves omitted-attempt count | PASS: emulation workflow tests |
| 3 | Planner handoff, target ordering, runtime-stage override, and unique log identity | PASS: emulation workflow tests |
| 4 | Firmware tool and emulation integration | PASS: 28 tests |
| 5 | Runtime/config/client regression scope | PASS: 205 tests |
| 6 | Source compilation and whitespace checks | PASS: `compileall`, `git diff --check` |
| 7 | Real SAMPLE bounded run with QEMU and scripted ReAct adapter | PASS: two ready targets, two exit-0 isolated probes, reviewer evidence read, workflow `completed` |

The final combined focused selection passed 310 tests.

The full deterministic gate is intentionally outside this record. Raw prompts, QEMU logs, message logs, manifests, and complete evidence remain in the protected `.afa-runs/` trial directory; this document records only bounded conclusions.

## Residual Work

- Add target-aware readiness/protocol Tools for HTTP, CLI, and daemon behavior.
- Add CPU, memory, process-count, output-byte, and total-run budgets.
- Add resumable cleanup state and immutable run manifests.
- Extend loader resolution for RPATH, RUNPATH, and `ld.so.cache`.
- Repeat the external-provider smoke when a configured provider endpoint is available; the SAMPLE gate above validates the workflow and QEMU boundary with a deterministic adapter.
