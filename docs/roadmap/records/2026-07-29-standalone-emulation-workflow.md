# Standalone Emulation Workflow

Status date: 2026-07-29

Current orchestration: superseded by [Natural-Language Emulation Orchestration](2026-08-01-natural-language-emulation-orchestration.md). This record retains the original standalone boundary, target discovery, preflight, QEMU, sandbox, and artifact decisions.

## Decision

Emulation is a peer AFA workflow rather than a FirmHive worker action. `run_scan()` remains unchanged. The separate `auto-firm-emulate` entry calls `run_emulation_workflow()` and writes an independent result manifest.

## Implemented Structure

- Deterministic ELF profiling maps ARM, AArch64, MIPS, MIPSEL, i386, and x86-64 targets to configured QEMU commands.
- Program-header preflight parses PT_INTERP and PT_DYNAMIC/DT_NEEDED without section tables, validates loader containment, resolves standard rootfs library paths, and blocks unsupported targets before Probe Agent construction.
- Candidate selection excludes libraries, symlinks, non-executables, unsupported ELF files, and duplicate hashes before applying a deterministic score and `max_targets`.
- A planner, each per-target probe, and a final reviewer are fresh `BaseAgent` instances on the shared ReAct loop.
- The coordinator is deterministic and owns ordering, bounds, exception isolation, evidence collection, and final status.
- Each probe agent receives one fixed `emulate_target` Tool and cannot select a different rootfs or binary.
- QEMU execution defaults to a `bwrap` read-only rootfs with PID, IPC, UTS, user, and network isolation, capability removal, timeout, process-group cleanup, logs, hashes, and bounded excerpts.
- FirmHive no longer receives a QEMU worker action.

## Next Gates

1. Add RPATH, RUNPATH, `ld.so.cache`, and broader ABI-aware library resolution.
2. Add explicit readiness and protocol probe Tools for HTTP, CLI, and daemon targets.
3. Add per-run CPU, memory, output-byte, and process-count resource limits.
4. Add resumable workflow state with immutable attempts and cleanup records.
5. Add QEMU system-mode and optional FirmAE backend adapters behind the same evidence contract.

Each capability requires a focused deterministic test followed by a conditional real-backend smoke where applicable.
