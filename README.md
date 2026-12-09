# Auto Firm Agent

Auto Firm Agent (AFA) is a research-stage firmware analysis system. Its LLM-driven FirmHive runtime coordinates inventory, evidence collection, shared knowledge, delegated analysis, verification, and report generation. Input tools can prepare raw firmware images before inventory; a separate no-LLM mode provides deterministic inventory and report-pipeline validation only.

The project is functional but remains a `0.1.0` research prototype. See [Feature Status](docs/status/feature-status.md) for the verified baseline, active work, and known limitations.

## Install

Requirements: Python 3.10 or later and Poetry.

```bash
poetry install
```

## Run

Inventory-only run without LLM calls:

```bash
poetry run auto-firm-agent /path/to/firmware-or-image \
  --config config.example.yaml \
  --output .afa-runs/default \
  --no-llm
```

FirmHive scan with the LLM settings from the YAML configuration:

```bash
export AFA_LLM_API_KEY="..."
poetry run auto-firm-agent /path/to/firmware-or-image \
  --config config.example.yaml \
  --output .afa-runs/default
```

Every scan writes Markdown and JSON reports under `<output>/reports/` and supporting artifacts under `<output>/artifacts/`. A raw image requires an enabled `tools.unpack` input tool and produces an unpacking manifest under `<output>/artifacts/unpacking/`. Use `poetry run auto-firm-agent --help` to inspect the scan CLI.

Run the independent emulation workflow with:

```bash
poetry run auto-firm-emulate /path/to/firmware-or-rootfs \
  --config config.example.yaml \
  --output .afa-runs/emulation \
  --task "Inspect high-value service targets and collect bounded startup evidence."
```

The workflow gives the natural-language task to an Emulation Master ReAct agent. The Master inventories bounded executable ELF targets, chooses serial or parallel delegation Tools, creates target-scoped Probe ReAct agents, reads accumulated evidence, and synthesizes the result. Each Probe selects bounded arguments while the deterministic Tool owns architecture-specific QEMU construction, sandboxing, timeout, cleanup, and evidence persistence. Unsupported targets remain in the manifest without launching QEMU. Artifacts are stored under `<output>/artifacts/emulation/runs/` and do not modify scan findings.

## IDA

IDA integration is optional. Set `ida.install_dir` in the YAML configuration to a directory containing an IDA executable such as `idat64`, then enable it in configuration or with `--with-ida`.

## Documentation

- [Documentation index](docs/README.md)
- [Feature status](docs/status/feature-status.md)
- [Development roadmap](docs/roadmap/development-roadmap.md)
- [Architecture and design rules](docs/design/architecture.md)
- [Test gates and logging rules](docs/verification/test-gates.md)
- [Internal agent runtime](src/auto_firm_agent/agent_core/README.md)
