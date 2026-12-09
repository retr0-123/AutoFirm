# Firmware Tool Expansion

Status date: 2026-07-27

## Objective

Move raw-image preparation and bounded runtime probing into AFA's existing Tool registry. FirmHive workers should receive named, evidence-producing actions with the same authorization and artifact rules as current IDA actions.

## Current Design

- `ToolPluginSpec.registry_kind="input"` identifies tools that run before inventory.
- `InputPreparationResult` carries source, prepared directory, status, evidence, limitations, and manifest path.
- `firmware-unpack` is the first input tool. It invokes configured `unblob`, persists stdout/stderr/report/log files, scores rootfs candidates, and hands one validated directory to inventory.
- `ToolPluginSpec.registry_kind="agent_action"` plus `worker_tool=true` exposes worker actions through `RegistryActionTool`.
- `firmware-emulation` currently implements one action, `qemu_run_binary`, with rootfs containment, bounded argv, timeout, process-group cleanup, target hash, logs, and explicit user-mode isolation limitations.
- The shipped config enables unpacking and disables emulation until an architecture-specific QEMU command is selected.

## Implemented Gates

1. Registry input kind and discovery.
2. Raw-file preparation before inventory.
3. Unblob extraction and rootfs selection.
4. Typed unpack configuration and raw-file CLI acceptance.
5. QEMU user action and evidence envelope.
6. Typed emulation configuration and worker registration.
7. Missing-backend failure handling.

Each gate has a focused test and stops the sequence on failure. Detailed commands and evidence are recorded in [Firmware Tool Expansion Gates](../../verification/records/2026-07-27-firmware-tool-gates.md).

## Next Implementation Steps

### P1: Extraction Backend Completeness

- Add a fallback backend interface for `binwalk` and format-specific extractors.
- Preserve per-layer provenance when a fallback produces the selected rootfs.
- Add resource-limit checks for output bytes, file count, symlink escapes, and recursion depth.

Exit criteria: each backend emits the same `InputPreparationResult` and manifest schema, and fallback tests cover unsupported, partial, and successful layers.

### P2: Emulation Isolation And Lifecycle

- Add a sandbox launcher contract using a configured container, PID namespace, or equivalent.
- Separate launch, readiness, probe, stop, cleanup, and residual-resource records.
- Add network namespace and explicit port-map controls.

Exit criteria: the result distinguishes boot failure, readiness timeout, probe inconclusive, process exit, cleanup failure, and completed evidence; no run-owned process or namespace remains after cleanup.

### P3: System Emulation Backends

- Add QEMU system mode for targets with a known kernel, machine, rootfs, and boot command.
- Add FirmAE as an optional backend adapter for supported firmware families.
- Keep backend selection evidence-driven and retain all backend versions and commands.

Exit criteria: system-mode and FirmAE actions satisfy the same evidence envelope and conditional external smoke gate.

## Acceptance Boundary

The current working tree has focused deterministic evidence only. Full deterministic regression and real external backend acceptance remain pending.
