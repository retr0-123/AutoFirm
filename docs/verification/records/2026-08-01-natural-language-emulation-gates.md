# Natural-Language Emulation Gates

Status date: 2026-08-01

These gates own acceptance for the Emulation Master and delegated Probe routing described by [Natural-Language Emulation Orchestration](../../roadmap/records/2026-08-01-natural-language-emulation-orchestration.md).

## Focused Gate Matrix

| Gate | Contract | Test evidence |
|---|---|---|
| `NLE-1` | `auto-firm-emulate --task` passes the natural-language goal into `emulation.user_input` | `test_emulation_cli_accepts_natural_language_task` |
| `NLE-2` | The Master receives the goal and chooses inventory, serial delegation, parallel delegation, and evidence Tools | `test_natural_language_master_selects_tools_and_delegates_target_probe` |
| `NLE-3` | Serial delegation creates one target-scoped Probe with only `emulate_target` and retains task provenance | `test_natural_language_master_selects_tools_and_delegates_target_probe` |
| `NLE-4` | Parallel delegation creates independent target-scoped Probe tasks and reports delegation-limit metadata | `test_master_parallel_delegation_creates_independent_target_tasks` |
| `NLE-5` | Missing required Master Tool use produces an incomplete record and `partial` workflow | `test_emulation_workflow_marks_react_role_incomplete_without_required_tool_use` |
| `NLE-6` | Guest failure remains evidence and produces a `partial` workflow | `test_emulation_workflow_is_partial_when_probe_process_fails` |
| `NLE-7` | Unsupported loader/backend states remain structured and create no Probe agent | missing-interpreter and configured-backend workflow tests |
| `NLE-8` | Probe argv, retries, history bounds, sandboxing, and cleanup retain their existing Tool contracts | emulation Tool tests in `tests/test_emulation_workflow.py` and `tests/test_firmware_tools.py` |
| `NLE-9` | Delegation Tool timeouts cover the full configured child loop and Probe prompts preserve adaptive argv ownership | `test_master_parallel_delegation_creates_independent_target_tasks` |

## Commands

```bash
poetry run pytest -q tests/test_emulation_workflow.py
poetry run pytest -q tests/test_emulation_workflow.py tests/test_firmware_tools.py tests/test_config.py
poetry run pytest -q tests/test_emulation_workflow.py tests/test_firmware_tools.py tests/test_firmhive_hivemind.py tests/test_firmhive_runtime.py tests/test_firmhive_baseagent.py tests/test_config.py
python -m compileall -q src/auto_firm_agent/emulation
git diff --check
```

Run the conditional real backend smoke with an extracted SAMPLE, the configured architecture QEMU static binary, and `bwrap`. Retain the natural-language goal, Master/Probe records, exact backend command, target hashes, exit/timeout/isolation state, evidence paths, and bounded summary.

## Recorded Result

- Focused orchestration suite: PASS, `22 passed`.
- Adjacent emulation/tool/config suite: PASS, `55 passed`.
- Bounded shared-agent regression: PASS, `312 passed` across emulation, firmware Tools, shared BaseAgent, FirmHive runtime/hivemind, and configuration tests.
- Targeted compilation and patch hygiene: PASS; emulation compilation and `git diff --check` completed with zero errors. Markdown validation covered 22 files with zero missing local links.
- Conditional real QEMU smoke: PASS for orchestration. The public CLI accepted one natural-language goal, the Master selected one two-target parallel delegation, exactly two target-scoped Probe agents produced six isolated QEMU attempts, the Master read evidence, and no delegation timeout or duplicate target agent occurred. The manifest status is `partial`: TARGET_A ended with exit 127 while TARGET_B reached exit 0. Evidence: local run manifest `.afa-runs/emulation-natural-master-deepseek-v3/artifacts/emulation/runs/run-8fc2s1h1/manifest.json` and bounded console log `.afa-runs/emulation-natural-master-deepseek-v3.console.log` (not published; `.afa-runs/` holds local output).
- Full deterministic regression: retained outside this focused change by the current task instruction.
