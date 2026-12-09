# Test Gates

This document owns all project verification gates. A gate is defined by its trigger, required evidence, and pass criteria. Current feature state is recorded separately in [Feature Status](../status/feature-status.md).

## Gate Status

Allowed statuses: `PASS`, `FAIL`, `SKIP`, and `BLOCKED`.

- A triggered mandatory gate cannot be `SKIP`.
- `BLOCKED` requires the missing dependency or external condition to be recorded.
- A full deterministic pass does not prove real-LLM, IDA, benchmark, or vulnerability-detection effectiveness.

## G0: Change Hygiene

Trigger: every change.

Required checks:

```bash
git diff --check
```

Also verify modified documentation links, referenced paths, and affected generated documents. For the PRICAI manuscript, run its local `make` target and record page count and build-log path.

Pass criteria: zero whitespace/patch errors, no broken local references, and successful affected-document builds.

## G1: Focused Deterministic Tests

Trigger: every source, configuration, or script behavior change.

Use code-review-graph impact and `tests_for` queries, then read the relevant implementation and tests. Run the smallest test set that directly covers the changed contract.

Common slices:

| Change area | Required starting set |
|---|---|
| CLI/config/workspace | `tests/test_cli.py tests/test_config.py tests/test_workspace.py` |
| Orchestration/task routing | `tests/test_firmhive_orchestrator.py tests/test_analysis_tasks.py tests/test_scan_e2e.py` |
| FirmHive runtime/state | `tests/test_firmhive_runtime.py tests/test_graph_state.py tests/test_firm_kb_layers.py` |
| Agent loop/delegation | `tests/test_firmhive_baseagent.py tests/test_firmhive_hivemind.py tests/test_firmhive_guardrails.py` |
| Shell/tool boundaries | `tests/test_firmhive_shell_executor.py tests/test_precise_binary_analysis.py` plus tool-specific tests |
| Reports/artifacts | `tests/test_reporting.py tests/test_graph_state.py tests/test_firmhive_runtime.py` |
| Token/benchmark aggregation | `tests/test_token_usage.py tests/test_benchmark_scheduler.py tests/test_benchmark_evaluation.py tests/test_benchmark_preflight.py` |
| Firmware input tools | `tests/test_firmware_tools.py tests/test_cli.py tests/test_config.py tests/test_scan_e2e.py` |
| Natural-language emulation orchestration | `tests/test_emulation_workflow.py tests/test_firmware_tools.py tests/test_config.py` |

Pass criteria: all selected tests pass and every changed behavior has a positive or negative assertion. Shared sync/async agent semantics require both paths to be covered.

## G2: Full Deterministic Regression

Trigger: before merge/commit handoff of source, configuration, or experiment-runner changes; before updating the verified status baseline.

```bash
poetry run python -m pytest -q
```

Pass criteria: zero failures and zero errors. Record the exact collected/pass count. The 2026-07-23 working-tree baseline is 422 passed.

The `integration` and `ida` markers are declared in `pyproject.toml`, but the current suite has no tests using them. Do not claim marker-specific gates until such tests exist.

### Approved Bounded Exception: 2026-07-24 Structural Refactor

The [Structural Refactor Execution Plan](../roadmap/records/2026-07-24-structural-refactor-plan.md) is explicitly exempt from G2. This exception applies only to the atomic steps listed in that record and does not change the default gate for other source, configuration, or experiment-runner changes.

The exact one-step/one-test matrix, workflow triggers, and record fields are owned by the [Structural Refactor Focused Gates](records/2026-07-24-structural-refactor-gates.md). The roadmap record owns sequence and structural postconditions; this verification record owns commands and pass criteria.

Every atomic refactor step must instead:

1. run its focused deterministic test before and after implementation;
2. pass G0 change hygiene and targeted package compilation;
3. update CodeGraph and inspect changed files, affected flows, importers, and tests;
4. stop before the next step on any failure or unexpected impact;
5. run the plan-required fake-LLM, no-LLM, or conditional real-LLM smoke when triggered.

Gate records for this exception use `G2: SKIP` with reason `full deterministic gate waived by the 2026-07-24 structural refactor plan` and include the passing focused-test and smoke records. This scoped waiver cannot be reused by unrelated changes.

## G3: Workflow Contract Smoke

Trigger: CLI, workspace, no-LLM path, reporting, artifact, or mode-routing changes.

Required checks:

1. `poetry run auto-firm-agent --help` exits successfully.
2. Run a bounded no-LLM scan on a synthetic extracted filesystem.
3. Confirm `<run>/logs/run.log`, both reports, inventory artifact, and evidence artifact exist and parse.
4. Confirm the report represents zero findings unless the no-LLM implementation has deliberately gained a tested detector.

Pass criteria: exit code 0, required outputs exist, JSON parses, and paths stay under the selected output directory.

This gate validates inventory/report plumbing only. It is not evidence of vulnerability-analysis effectiveness.

## G4: Conditional External Smoke

Trigger conditions:

- Real-LLM smoke: prompts, parsing, agent loop, delegation, exploration policy, knowledge storage, verification, token logging, or LLM configuration changes.
- IDA smoke: IDA discovery, command construction, demand actions, or output parsing changes.
- External baseline smoke: FirmHive runner or experiment-orchestration changes.
- Firmware tool smoke: configured `unblob`, QEMU, sandbox launcher, or FirmAE backend changes.

Real-LLM runtime changes require a matched control/candidate input and configuration. Record calls, prompt/completion/total tokens, agent count, knowledge/finding/verification records, normalized findings, exit state, and artifact roots. Never print credentials or full message logs.

Pass criteria: triggered external path exits successfully; expected evidence is present; failures and missing usage are explicit; candidate behavior meets the change-specific acceptance criteria without finding loss hidden by normalization.

An unavailable external dependency may produce `BLOCKED`, but the feature cannot be promoted to implemented-and-verified until the gate passes.

## Firmware Tool Focused Gate

The [Firmware Tool Expansion Gates](records/2026-07-27-firmware-tool-gates.md) own the per-step commands and evidence for raw-image preparation and emulation. They are required for this working-tree change. The full deterministic gate remains unrun by explicit task instruction and does not receive a passing status from these focused results.

The historical [Standalone Emulation Workflow Gates](records/2026-07-29-standalone-emulation-gates.md) verify the separate workflow, target bounds, sandbox classification, CLI isolation, and removal of FirmHive QEMU registration.

The active orchestration gates are [Natural-Language Emulation Gates](records/2026-08-01-natural-language-emulation-gates.md). They cover CLI goal injection, Master Tool selection, serial/parallel task decomposition, target-scoped Probe agents, adaptive argv ownership, child-loop timeout budgeting, task provenance, evidence review, and partial outcomes. The earlier [Emulation Workflow Optimization](../roadmap/records/2026-08-01-emulation-optimization.md) remains the evidence owner for post-executable argv, append-only attempts, bounded evidence context, unique probe logs, and configured LLM timeout propagation. The full deterministic gate remains outside this change.

## G5: Experiment and Paper Acceptance

Trigger: benchmark results, effectiveness claims, paper tables, or comparative conclusions.

Required evidence:

- every planned subject/variant row accounted for;
- exit code 0 per accepted run;
- required reports, raw artifacts, and non-empty selected token source;
- exact subject, AFA/FirmHive commit, dirty-state/diff hash, config hash, model/provider, runtime limits, tool versions, and run date;
- normalized per-run table and versioned aggregation command/revision;
- manual-audit ledger with criteria and decisions;
- hashes or immutable paths for raw run trees.

Pass criteria: all published table cells reproduce from retained evidence and every claim has a traceable aggregation/audit source.

Benchmark resume state is not acceptance evidence. The current scheduler can treat `stdout.log` existence as completion, so acceptance independently checks exit status, reports, artifacts, and token evidence.

## Gate Record

Each recorded gate contains:

```json
{
  "gate": "G2",
  "status": "PASS",
  "timestamp_utc": "2026-07-23T00:00:00Z",
  "commit": "26ee6ad",
  "dirty": true,
  "diff_hash": "...",
  "command": "poetry run python -m pytest -q",
  "environment": "python/platform/tool versions",
  "inputs": ["config or subject hashes"],
  "exit_code": 0,
  "summary": "422 passed",
  "logs": ["ignored/or/versioned/path"],
  "artifacts": [],
  "reason": ""
}
```

Durable gate records contain concise results and evidence references. Raw output follows [Logging Rules](logging.md).
