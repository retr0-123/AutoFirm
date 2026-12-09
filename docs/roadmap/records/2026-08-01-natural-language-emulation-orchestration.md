# Natural-Language Emulation Orchestration

Status date: 2026-08-01

## Goal

Make standalone emulation follow AFA's agentic interaction model: the user supplies one natural-language runtime goal, a root ReAct agent analyzes the goal and available targets, chooses Tools, decomposes concrete tasks, and delegates target-scoped work to child ReAct agents.

## Implemented Structure

1. `auto-firm-emulate --task` overrides `emulation.user_input`; the resulting text is preserved in `EmulationWorkflowResult.user_input` and the Master/child contexts.
2. Deterministic inventory and preflight remain coordinator responsibilities. They define the bounded target catalog and runnable `relative_path` set before model-driven work begins.
3. `EmulationMasterAgent` receives four Tools: target inventory, serial task delegation, bounded parallel task delegation, and evidence reading.
4. Each delegation names one runnable inventory target and one concrete observation objective. The delegation Tool creates a fresh target-scoped Probe ReAct agent whose only execution Tool is `emulate_target`.
5. Delegated text is retained as provenance, not treated as an argv contract. Probe agents independently choose the smallest sufficient post-executable argument subset, adapt later attempts from observed output, and may perform bounded follow-up attempts. QEMU command construction, rootfs containment, sandboxing, timeout, cleanup, and evidence persistence stay deterministic.
6. Serial delegation supports dependent work. Parallel delegation supports one capped wave of independent work and reports requested, accepted, and omitted task counts. Both delegation Tools derive an outer wait budget from the complete child ReAct iteration and guest-process timeout budget so active child agents are not abandoned and duplicated by an early Tool timeout.
7. Agent records retain root role, target, delegated task, status, output, and error. Per-target evidence remains append-only and concurrent work on the same target is serialized.
8. The Master reads accumulated evidence and writes the user-facing synthesis. The coordinator derives the workflow status from Master/Probe records plus successful evidence.

## Removed Routing

The coordinator-owned planner-to-all-targets-to-reviewer sequence has been removed. Target fan-out now occurs only when the Master selects a delegation Tool, and the Master owns final evidence review.

## Boundaries

- Natural-language reasoning chooses goals, target tasks, delegation mode, and Probe arguments.
- Typed code owns target discovery, runnable classification, target authorization, parallel caps, process execution, evidence writes, and status evaluation.
- Standalone emulation remains separate from FirmHive scan routing and vulnerability verdicts.
- The current backend is bounded QEMU user mode. Service readiness, protocol interaction, system mode, and backend adapters remain later capabilities exposed through additional Tools.

## Verification

Focused commands, pass criteria, and recorded results are owned by [Natural-Language Emulation Gates](../../verification/records/2026-08-01-natural-language-emulation-gates.md).
