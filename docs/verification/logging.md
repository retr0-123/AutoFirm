# Logging and Evidence Rules

This document owns run-output layout, log classification, token-source selection, retention, and concise reporting rules.

## Output Classes

### Operational Log

`<run>/logs/run.log` is the AFA operational log. Its current format is timestamp, level, logger name, and message. Console output may be suppressed by the progress TUI or enabled by `--silent`; the file log remains the diagnostic authority.

### Normalized Products

These are bounded, consumer-facing outputs:

- `<run>/reports/report.md`
- `<run>/reports/report.json`
- `<run>/reports/deferred_candidates.jsonl`
- `<run>/reports/technical_errors.jsonl`
- `<run>/artifacts/inventory.json`
- `<run>/artifacts/evidence.json`
- `<run>/artifacts/firm_kb.json`
- `<run>/artifacts/agent_trace.json`
- `<run>/artifacts/firmhive_trace.json`
- `<run>/artifacts/evidence_fragments.jsonl`
- `<run>/artifacts/evidence_edges.jsonl`
- `<run>/artifacts/hypotheses.jsonl`
- `<run>/artifacts/gap_queue.jsonl`
- `<run>/artifacts/evidence_pipeline_summary.json`

Availability depends on scan mode. Normalized products may be used by reports and aggregation after schema validation.
Final report findings contain only decided FirmHive grades (`confirmed`, `probable`, and `rejected`). Legacy `potential` is exported as `probable`. Partial evidence chains remain in `deferred_candidates.jsonl`; verifier/API failures remain in `technical_errors.jsonl` and do not consume the report's `triage` grade.
Evidence fragments and edges preserve cross-agent observations for query and later correlation. Hypotheses merge candidates by artifact, vulnerability type, and impact class; the gap queue uses stable structural identities so duplicate evidence requests are represented once.

### Raw FirmHive Evidence

Raw runtime material lives under `<run>/artifacts/firmhive/`:

- `knowledge_base.jsonl`
- `verification_results.jsonl`
- `agent_tree.jsonl`
- `token_usage.jsonl`
- nested `*_logs/**/message.jsonl`
- generated FirmHive summaries and tool artifacts

Message logs can contain full prompts, model responses, tool evidence, firmware contents, paths, and rejected hypotheses. Treat the whole raw tree as sensitive and potentially large.

### Raw Emulation Evidence

Each standalone emulation invocation owns `<run>/artifacts/emulation/runs/<run-id>/`:

- `manifest.json` retains the natural-language `user_input`, target/preflight catalog, Master and Probe records, delegated tasks, final status, and limitations;
- `evidence/<target-sha256>.json` retains append-only attempts with requested/effective argv and QEMU result metadata;
- `attempts/qemu-user-*/stdout.log` and `stderr.log` retain complete backend output;
- `agent-logs/**/message.jsonl` retains the Master and uniquely named target/task Probe ReAct traces;
- `token_usage.jsonl` is the default per-run model-usage source when no explicit path is configured.

Parallel delegation results record requested, accepted, omitted, and configured task counts. Complete delegated task text remains in the manifest and agent logs; bounded Tool results returned to model history contain summaries.

Delegation Tool traces must make outer timeout failures visible. The configured outer wait covers the complete child ReAct and guest-process budget, so a returned timeout must not leave an unrecorded active Probe wave that the Master can duplicate.

### Experiment Logs

Batch runners store bounded progress plus captured stdout/stderr under the ignored experiment root. Current conventions include:

- `<experiment>/logs/progress.log`
- `<experiment>/logs/afa.log`
- `<experiment>/logs/firmhive.log`
- per-run `stdout.log` and `stderr.log`
- normalized `summary.jsonl` and `summary.csv`

Captured stdout/stderr diagnoses execution; it does not establish run acceptance.

## Token Sources

`llm.token_usage_path` is the authoritative per-run token-source configuration. `llm.token_run_id` identifies the run in schemas that carry row-level identity. The resolved source, schema, and run-to-file mapping must be recorded with every gate or experiment result.

Resolution rules:

- An explicit configured path is preserved and used by both the active token writer and the matching aggregator.
- When unset, an AFA FirmHive scan defaults to `<run>/artifacts/firmhive/token_usage.jsonl`.
- When unset, a standalone emulation run defaults to `<run>/artifacts/emulation/runs/<run-id>/token_usage.jsonl` through the agent output directory.
- `<run>/tokens.jsonl` is a valid source only when explicitly configured and actually written; it is not an unconditional generic-client output after removal of the legacy client.
- External FirmHive baseline runs use their configured `<run>/token_usage.jsonl` output and record that schema separately.

Never combine sources silently. Every metric states the selected path/schema, deduplication rule, run identity or run-to-file mapping, and treatment of missing usage. A missing or empty required token file fails an experiment gate.

The active AFA schema is append-only JSONL with one API response per row. Rows contain the provider usage fields and include `run_id` when `llm.token_run_id` is configured. Writers do not deduplicate rows. Benchmark aggregation selects only rows whose `run_id` matches the scheduled run; for a successful run, a missing file or a file with no matching token row raises a gate error.

The benchmark scheduler and paper statistics must resolve the configured source for their run layout. A hard-coded fallback that differs from the active writer is a gate failure.

## Write Rules

- Text and JSON/JSONL use UTF-8.
- JSONL contains one complete object per line and is append-only during a run.
- New structured records include UTC timestamps, stable run/agent/task identifiers, event/status type, and schema version where practical.
- Concurrent appenders use locking or an equivalent single-writer boundary.
- Recoverable logging failures may warn, but missing required gate evidence must fail the gate.
- Runtime limits, truncation, retry counts, and omitted-item counts are explicit metadata.
- Credentials, authorization headers, API keys, and secret configuration values are never logged.
- Machine-specific absolute paths stay in ignored local configuration; durable records use subject IDs, relative artifact paths, or redacted roots.

## Retention

### Versioned Evidence

Keep these in the repository when they support a durable result:

- protocols and subject manifests;
- runner and aggregation code;
- normalized aggregate tables;
- manual-audit criteria and decisions;
- gate records;
- commit, dirty-state/diff, config, subject, tool, and command hashes;
- concise conclusions linked to evidence.

### Ignored or Protected Evidence

Keep these under `.afa-runs/`, `/tmp`, or another protected experiment store:

- full stdout/stderr;
- prompts, messages, and model responses;
- token JSONL;
- firmware contents and extracted evidence;
- complete tool outputs and generated runtime trees;
- local configs and credentials.

Accepted experiment raw trees must remain immutable and addressable by path plus hash even when they are not committed.

## Reporting Long Runs

- Redirect long tests, QEMU/service output, batch scans, and external tools to a log file.
- Return only exit status, counts, artifact/log paths, a bounded failure tail, and necessary evidence lines.
- Use `wc`, summaries, sampling, and explicit `head`/`tail` limits instead of printing complete logs.
- Do not repeat unchanged raw output across updates.
- Preserve the first causal error and final summary for failures.

## Smoke and Experiment Metadata

Every external smoke or experiment records:

- UTC start/end time and elapsed duration;
- subject ID and input hash;
- AFA/FirmHive commit, dirty flag, and diff hash;
- redacted configuration hash and active variant;
- model/provider identifiers, temperature/seed support, and runtime limits;
- enabled tool names and versions;
- command, exit code, retry count, and failure reason;
- selected token source and call/token totals;
- agent, knowledge, verification, and finding counts;
- raw and normalized artifact roots plus hashes.

## Documentation Use

Durable documentation never embeds raw logs, credentials, or unverifiable result totals. It records concise gate outcomes and links to immutable evidence. Paper and benchmark claims additionally follow [G5](test-gates.md#g5-experiment-and-paper-acceptance).
