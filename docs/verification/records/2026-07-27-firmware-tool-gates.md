# Firmware Tool Expansion Gates

Status date: 2026-07-27

This record owns commands and pass criteria for the firmware input and emulation tool expansion. The roadmap record owns sequence and design intent.

## Gate Matrix

| Gate | Trigger | Focused command | Pass evidence |
|---|---|---|---|
| FT-1 | Add `input` registry kind | `pytest -q tests/test_firmware_tools.py -k registry_exposes` | Input specs are discoverable and static specs are excluded. |
| FT-2 | Raw-file routing | `pytest -q tests/test_firmware_tools.py -k prepare_scan_input` | Registered input tool receives source and workspace unpack path; directory inventory handoff is asserted. |
| FT-3 | Unblob adapter | `pytest -q tests/test_firmware_tools.py -k unblob` | Success and missing-backend cases produce status, hash, rootfs, logs, and manifest evidence. |
| FT-4 | CLI/config wiring | `pytest -q tests/test_firmware_tools.py tests/test_config.py tests/test_cli.py -k 'unpack or raw_firmware or example_config'` | Typed bounds load, registry contains `firmware-unpack`, and CLI accepts a regular image file. |
| FT-5 | QEMU worker action | `pytest -q tests/test_firmware_tools.py -k qemu_user_action` | Authorized target runs through registry action and returns bounded evidence; missing backend is structured. |
| FT-6 | Emulation config | `pytest -q tests/test_firmware_tools.py -k emulation_config` | Explicit backend discriminator loads and registers one worker action. |
| FT-7 | Adjacent workflow | `pytest -q tests/test_firmware_tools.py tests/test_config.py tests/test_cli.py tests/test_scan_e2e.py tests/test_firmhive_runtime.py` | All focused and adjacent tests pass. |

## Recorded Result

- FT-1 through FT-6: PASS during implementation.
- FT-7: PASS, `144 passed`.
- `git diff --check`: PASS.
- Targeted package compilation: PASS (`python -m compileall -q ...`).
- Full deterministic regression: SKIP by explicit task instruction; no full-gate acceptance claim is made.
- Real `unblob`, QEMU system-mode, sandbox, and FirmAE smoke: pending external-backend gates.

## Required Evidence

Every future backend change retains the exact command, backend version, input hash, output root, logs, status, exit code, timeout state, cleanup state, and limitations. Raw output stays in run artifacts; gate records retain paths and bounded summaries.
