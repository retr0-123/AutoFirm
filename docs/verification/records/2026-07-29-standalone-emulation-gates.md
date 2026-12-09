# Standalone Emulation Workflow Gates

Status date: 2026-07-29

Current orchestration gates: superseded by [Natural-Language Emulation Gates](2026-08-01-natural-language-emulation-gates.md). The target-discovery, preflight, QEMU, sandbox, and standalone-boundary evidence in this record remains historical evidence.

## Focused Gate Matrix

| Gate | Contract | Test evidence |
|---|---|---|
| AE-1 | Top-level bounded configuration and deterministic ELF profiling/selection | `tests/test_emulation_workflow.py` config and discovery tests |
| AE-2 | Planner and reviewer are independent `BaseAgent` ReAct instances with role-specific Tools | `test_each_emulation_role_is_an_independent_react_agent` |
| AE-2b | A ReAct role that finishes without its required Tool is recorded as incomplete | `test_emulation_workflow_marks_react_role_incomplete_without_required_tool_use` |
| AE-3 | Planner, one probe per target, reviewer, evidence, and manifest form one independent workflow | `test_standalone_emulation_workflow_runs_react_agents_and_writes_manifest` |
| AE-3b | Nonzero or timed-out guest probes cannot produce an overall completed workflow | `test_emulation_workflow_is_partial_when_probe_process_fails` |
| AE-4 | Sandboxed missing backend is a Tool error rather than a guest failure | `test_sandboxed_probe_reports_missing_qemu_backend_as_tool_error` |
| AE-4b | Immutable `/firmware` mount supports controlled runtime directories without mutating rootfs | `test_sandboxed_probe_uses_immutable_firmware_mount_and_controlled_runtime_dirs` |
| AE-5 | Separate CLI dispatches only the emulation workflow | `test_emulation_cli_dispatches_only_standalone_workflow` |
| AE-6 | FirmHive registry cannot expose the removed QEMU worker action | `test_legacy_tool_emulation_config_does_not_register_worker_action` |
| AE-7 | PT_INTERP is parsed and its rootfs-contained loader is classified before launch | `test_elf_preflight_classifies_required_interpreter_inside_rootfs` |
| AE-8 | Missing loader prevents Probe Agent construction and remains visible to reviewer/manifest | `test_workflow_records_missing_interpreter_without_creating_probe_agent` |
| AE-9 | DT_NEEDED is parsed through PT_DYNAMIC/PT_LOAD without section headers and standard rootfs libraries are resolved | `test_elf_preflight_resolves_dt_needed_without_section_headers` |
| AE-10 | ELF headers without a loadable segment are rejected | `test_profile_elf_rejects_header_without_loadable_segment` |
| AE-11 | Discovered architectures without a configured QEMU command remain `unsupported_backend` evidence | `test_workflow_records_discovered_target_without_configured_backend` |

## Acceptance Boundary

Focused deterministic tests, targeted compilation, patch checks, and CodeGraph refresh are required. A real `bwrap + qemu-*-static` firmware smoke remains a conditional external gate. Full deterministic regression is not claimed by this record.

## Recorded Result

```bash
pytest -q tests/test_emulation_workflow.py tests/test_firmware_tools.py tests/test_config.py tests/test_cli.py tests/test_scan_e2e.py tests/test_firmhive_runtime.py
```

Result: PASS, `158 passed`.

- Targeted `compileall`: PASS.
- `git diff --check` and staged diff check: PASS.
- CodeGraph incremental refresh: PASS, FTS indexed 1,770 nodes.
- Conditional real preflight/backend smoke: PASS with a real x86-64 `/bin/true`; PT_INTERP and `libc.so.6` resolved inside the rootfs, followed by `bwrap + qemu-x86_64-static`, exit code 0, filesystem/network isolation enabled, artifacts under `/tmp/afa-emulation-smoke.GSmIEq`.
- Full deterministic regression: not run.
