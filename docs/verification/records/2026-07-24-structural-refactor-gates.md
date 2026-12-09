# Structural Refactor Focused Gates

Date: 2026-07-24

Status: final-state implementation gates and matched `SR-W3` pass; plan acceptance incomplete because Phase 3 lacks per-step `SR-W1` evidence and the work lacks atomic commits

This record is the executable verification authority for the [Structural Refactor Execution Plan](../../roadmap/records/2026-07-24-structural-refactor-plan.md). It applies only to that plan. General gate policy remains owned by [Test Gates](../test-gates.md), and evidence storage remains owned by [Logging Rules](../logging.md).

## Step Protocol

Every atomic step runs exactly one focused pytest invocation before the change and the same invocation after the change. A step may not start when its baseline invocation fails. After implementation, run:

```bash
git diff --check
poetry run python -m compileall -q <changed-package-paths>
<focused pytest invocation from the matrix>
code-review-graph update
```

Then use CodeGraph to inspect only the step's changed files, affected flows, importers, and tests. Search for stale imports, exports, configuration names, examples, and documentation references. Documentation-only steps use the link and hygiene checks in [Documentation Gates](#documentation-gates) instead of pytest.

A step passes only when its focused test passes before and after the change, compilation and hygiene pass, CodeGraph shows no unexpected flow or reverse dependency, and its postcondition is satisfied. Stop immediately on failure. Do not combine a failed step with a later repair.

## Focused Test Matrix

Each row is one independently recorded step and one pytest invocation.

| Gate | Atomic change | Focused pytest invocation | Required postcondition |
|---|---|---|---|
| `SR-0.1` | Add runtime lifecycle characterization | `poetry run python -m pytest -q tests/test_firmhive_runtime.py::test_firmhive_runtime_lifecycle_order_and_single_call_counts` | The new test passes against the pre-refactor lifecycle. |
| `SR-0.2` | Add serial/parallel assistant contract characterization | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'assistant_contract_equivalence'` | Prompt, child context, skip, error, truncation, and ordering behavior are fixed by assertions. |
| `SR-0.3` | Add MasterAgent boundary characterization | `poetry run python -m pytest -q tests/test_firmhive_runtime.py -k 'master_agent_characterization'` | Finding sources, verification order, token deltas, and report timing are fixed by assertions. |
| `SR-1.1` | Delete legacy tasking implementation and its dedicated tests | `poetry run python -m pytest -q tests/test_firmhive_orchestrator.py -k 'run_scan or run_llm_scan'` | No production or test importer references the legacy task blueprint or queue. |
| `SR-1.2` | Delete the legacy `auto_firm_agent.llm` client and inert E2E patches | `poetry run python -m pytest -q tests/test_scan_e2e.py` | Production scan imports only the active `agent_core` LLM path. |
| `SR-1.3` | Delete `AgentRole` | `poetry run python -m pytest -q tests/test_graph_state.py -k 'import_paths or reexports'` | No importer or re-export references `AgentRole`. |
| `SR-1.4` | Delete `WorkItem` and `GraphEvent` | `poetry run python -m pytest -q tests/test_graph_state.py` | State tests no longer assert the obsolete queue/event model. |
| `SR-1.5` | Remove inactive `FirmwareGraphState` fields | `poetry run python -m pytest -q tests/test_graph_state.py tests/test_firmhive_runtime.py -k 'graph_state or build_firmhive_state or finalize_firmhive_state or merge_runtime_kb'` | State retains only fields read or written by the active FirmHive/normalized result path. |
| `SR-2.1` | Delete `firmware/utils/finder.py` | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'contains_all_source_modules or core_modules_import_cleanly'` | Module inventory and imports contain no finder reference. |
| `SR-2.2` | Delete the unused parse-feedback builder | `poetry run python -m pytest -q tests/test_firmhive_baseagent.py -k 'parse_error_feedback or stream_parse'` | Active parse feedback and sync/async recovery remain covered. |
| `SR-2.3` | Delete `FirmKbRepository.relevant_context` | `poetry run python -m pytest -q tests/test_firm_kb_layers.py` | Repository/query APIs used by production remain intact. |
| `SR-2.4` | Delete `KeepLatestTool` | `poetry run python -m pytest -q tests/test_firmhive_baseagent.py -k 'history'` | Active history strategy behavior is unchanged. |
| `SR-2.5` | Delete `TokenLimit` | `poetry run python -m pytest -q tests/test_firmhive_baseagent.py -k 'history'` | Active history strategy behavior is unchanged. |
| `SR-2.6` | Delete `RepeatSystemMessage` | `poetry run python -m pytest -q tests/test_firmhive_baseagent.py -k 'history'` | Active history strategy behavior is unchanged. |
| `SR-2.7` | Delete scan `max_steps` and `--max-steps` | `poetry run python -m pytest -q tests/test_cli.py tests/test_config.py -k 'max_steps or long_scan or scan'` | FirmHive `max_iterations` and `--long-scan` remain active; the ineffective field is absent. |
| `SR-2.8` | Delete scan `--resume` | `poetry run python -m pytest -q tests/test_cli.py -k 'scan or benchmark'` | Scan resume is absent; benchmark resume remains. |
| `SR-2.9` | Delete ineffective output, logging, and focus fields | `poetry run python -m pytest -q tests/test_cli.py tests/test_config.py` | CLI/config/examples contain no unconsumed fields from this set. |
| `SR-2.10` | Delete ineffective delegation and blueprint ablations | `poetry run python -m pytest -q tests/test_cli.py tests/test_config.py tests/test_benchmark_scheduler.py` | CLI/config/benchmark variants contain no inert ablation fields. |
| `SR-2.11` | Preserve configured token-source ownership after legacy client removal | `poetry run python -m pytest -q tests/test_cli.py::test_cli_applies_verification_ablation_override tests/test_benchmark_scheduler.py::test_collect_auto_metrics_reads_report_and_tokens tests/test_firmhive_hivemind.py::test_firmhive_llm_client_writes_token_usage_log tests/test_firmhive_hivemind.py::test_firmhive_llm_token_usage_helper_appends_jsonl` | Explicit `llm.token_usage_path` is preserved; the default resolves to the active FirmHive token log; writer and aggregator use the same selected source; run identity and missing-source behavior are explicit. |
| `SR-3.1` | Delete the orchestration LLM bridge | `poetry run python -m pytest -q tests/test_firmhive_orchestrator.py -k 'run_scan or run_configured_scan or run_llm_scan or run_firmhive_scan'` | `scan_modes` calls the canonical runtime directly. |
| `SR-3.2` | Consolidate output preparation | `poetry run python -m pytest -q tests/test_firmhive_runtime.py -k 'prepare_firmhive_output_dir or run_firmhive_runtime'` | The composition root owns output preparation with unchanged paths. |
| `SR-3.3` | Consolidate MasterAgent construction | `poetry run python -m pytest -q tests/test_firmhive_runtime.py -k 'build_runtime_master_agent or injects_registry_action_tool or passes_app_llm_config or build_master_agent_kwargs'` | Configuration mapping, registry injection, and LLM configuration are unchanged. |
| `SR-3.4` | Consolidate phase dispatch | `poetry run python -m pytest -q tests/test_firmhive_runtime.py -k 'run_firmhive_agent_phases or runtime_agent_phases or caps_verification or honors_disable_verification or progress_callback'` | Analysis/verification order, caps, disable switch, and progress remain stable. |
| `SR-3.5` | Consolidate state finalization | `poetry run python -m pytest -q tests/test_graph_state.py tests/test_firm_kb_layers.py tests/test_firmhive_runtime.py -k 'graph_state or firm_kb or attach_runtime_inventory or finalize_runtime_state or finalize_firmhive_state or merge_and_write_firmhive_state or build_firmhive_state'` | State normalization, KB merge, artifacts, and inventory attachment retain explicit owners and schemas. |
| `SR-4.1` | Extract the shared assistant executor | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'assistant or child_context'` | Serial and parallel paths share mechanics while preserving their contracts. |
| `SR-4.2` | Consolidate file delegators | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'file_delegator or scope_helper or exploration_policy'` | File schemas, scopes, names, limits, and result order remain stable. |
| `SR-4.3` | Consolidate directory delegators | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'directory_delegator or scope_helper or exploration_policy'` | Directory schemas, scopes, names, limits, and result order remain stable. |
| `SR-4.4` | Consolidate function delegators | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py -k 'function_delegator or scope_helper'` | Function schemas, targets, names, limits, and result order remain stable. |
| `SR-5.1` | Extract `FirmwareVerificationRunner` | `poetry run python -m pytest -q tests/test_firmhive_guardrails.py tests/test_firmhive_runtime.py -k 'verification or verify or caps_verification or honors_disable_verification'` | Selection, batching, concurrency, JSONL, and duration behavior are unchanged. |
| `SR-5.2` | Extract `FirmHiveLegacyReporter` | `poetry run python -m pytest -q tests/test_firmhive_runtime.py tests/test_firmhive_verification_report.py -k 'generate_report or summary or token or verification_report'` | Raw reporting, token aggregation, and summary timing are unchanged. |
| `SR-5.3` | Make runtime composition explicit and delete MasterAgent forwarding | `poetry run python -m pytest -q tests/test_firmhive_runtime.py tests/test_firmhive_hivemind.py -k 'firmware_master_agent or run_firmhive_agent_phases or run_firmhive_runtime or verification_context or blueprint'` | Runtime invokes analysis, verification, and reporting once under their final owners. |

Selectors for characterization tests in `SR-0.1` through `SR-0.3` name tests that the corresponding step creates. Before implementing later steps, verify selector collection with `--collect-only`; a zero-test selection fails the gate.

## Workflow Gates

| Gate | Trigger | Check |
|---|---|---|
| `SR-W1` | Every orchestration or lifecycle step | Run the bounded fake-LLM workflow and verify exit, terminal progress, parsable state/report output, and paths under the run root. |
| `SR-W2` | Every CLI, output, or routing step | Run one bounded no-LLM scan on a synthetic extracted filesystem and verify the G3 outputs and zero-finding contract. |
| `SR-W3` | Completion of cumulative runtime/MasterAgent restructuring | Run one matched DeepSeek-backed real-LLM control/candidate smoke with `.afa-smoke-limited-config.yaml`, its resolved credential, fixed firmware/prompt/model/configuration hash, and bounded iterations/verification. Record provider/model, configuration hash, calls, tokens, agents, KB records, verification records, findings, exit state, and artifact roots without recording credentials. |

`SR-W3` may be `BLOCKED` only for a recorded unavailable external condition. It cannot pass with missing token evidence, finding loss hidden by normalization, parser failure, timeout, or tool failure.

The DeepSeek endpoint is an analysis dependency of the project under test; it does not select or replace the Codex model executing this plan. Before the matched run, perform a bounded connectivity/model probe using the same profile. A failed probe records the sanitized endpoint, model, exception class, and exit code, never the API key or full request headers.

## Post-Review Correction Gates

| Gate | Check | Pass criterion |
|---|---|---|
| `SR-R1` | `poetry run python -m pytest -q tests/test_firmhive_hivemind.py::test_firmhive_llm_token_usage_helper_serializes_concurrent_writers` | Concurrent completion paths enter the token JSONL writer one at a time. |
| `SR-R2` | `poetry run python -m pytest -q tests/test_firmhive_runtime.py::test_exploration_index_counts_each_direct_child_directory` | Every unique direct child directory is counted once. |
| `SR-R3` | `poetry run python -m pytest -q tests/test_firmhive_runtime.py::test_legacy_reporter_is_owned_by_runtime_layer` | Legacy reporting is owned by `agent/runtime`, with no old `agent_core` reporter module. |
| `SR-R4` | `poetry run python -m pytest -q tests/test_config.py::test_tracked_llm_profiles_resolve_api_key_from_environment` | Every tracked DeepSeek profile resolves its credential through `AFA_LLM_API_KEY`. |

Cumulative correction scope:

```bash
poetry run python -m pytest -q tests/test_config.py tests/test_firmhive_runtime.py tests/test_firmhive_hivemind.py tests/test_firmhive_verification_report.py
```

The retained output is `.afa-runs/structural-refactor-gates/SR-REVIEW-CORRECTIONS.log`. Post-review gates validate the corrected final state; they do not replace missing historical gate evidence.

Adjacent scan, orchestration, and benchmark consumers pass with:

```bash
poetry run python -m pytest -q tests/test_scan_e2e.py tests/test_firmhive_orchestrator.py tests/test_benchmark_scheduler.py
```

The retained adjacent output is `.afa-runs/structural-refactor-gates/SR-REVIEW-CORRECTIONS-ADJACENT.log`.

## Documentation Gates

Documentation changes made alongside each atomic step must pass:

```bash
git diff --check -- docs README.md
```

Also validate every relative Markdown link under `docs/`, search the status, roadmap, design, verification, root README, example configuration, and benchmark variants for removed names, and verify that only the owning canonical document states each current fact or rule.

## Gate Record

Store one concise record per gate using the schema in [Test Gates](../test-gates.md#gate-record), with `gate` set to the `SR-*` identifier. Include the exact pytest selector, collected/pass count, exit code, commit, dirty state, diff hash, CodeGraph update time, expected/observed flows, and evidence paths.

For every step in this plan, also record:

```json
{
  "g2_status": "SKIP",
  "g2_reason": "full deterministic gate waived by the 2026-07-24 structural refactor plan"
}
```

Raw output follows [Logging Rules](../logging.md). A concise ledger may be versioned; long pytest, smoke, and CodeGraph output stays in an ignored evidence directory.
