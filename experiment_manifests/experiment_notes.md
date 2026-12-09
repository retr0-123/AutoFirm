# Experiment configuration notes

## Status

This file defines a planned experiment protocol and subject selection. It does not record run completion or validate numerical claims in the paper draft. Experiment acceptance follows [G5](../docs/verification/test-gates.md#g5-experiment-and-paper-acceptance), and raw/normalized evidence follows [Logging Rules](../docs/verification/logging.md).

## Dataset location

Provide the extracted dataset root to the experiment runner. Local relative paths are machine-specific and are not part of the protocol.

## Selected firmware set

The selected 20 cases are listed in `experiment_manifests/firmware20_selection.csv`.
The selection covers all nine vendor/language groups in the dataset:

- dlink_cn_new: 2 cases
- netgear_new: 3 cases
- ruijie_cn_new: 2 cases
- ruijie_en_new: 2 cases
- tenda_cn_new: 2 cases
- tenda_en_new: 2 cases
- tp-link_en: 2 cases
- tp-link_zh-cn: 2 cases
- xiaomi_new: 3 cases

The groups with 10 available firmware images receive 2--3 cases, while groups with 5 images receive 2 cases. Within each group, the selection mixes small, medium, and large extracted firmware trees when available.

## Canonical contract

`firmware20_experiment.json` is the executable experiment manifest. It binds each subject, variant, trial, and seed to one immutable run ID and directory. `AFA_FIRMWARE_ROOT` supplies the machine-local extracted dataset root; paths inside the manifest are relative to it.

The five repetitions use prespecified seeds 42--46, paired by trial across every controlled variant. The scheduler executes trial -> subject -> variant and cyclically rotates the five controlled variants across trials. A completed run has `run_manifest.json`, `metrics.json`, `findings.jsonl`, and a hash-bearing `complete.json`. Existing incomplete directories are never resumed or appended.

`model_prices.json` is the versioned cost input. The current `deepseek-v4-flash` entry records its source, retrieval date, effective time, and weekday UTC peak bands. Cost is calculated per call from its recorded timestamp; missing prices or timestamps needed by a time-banded entry yield `null` cost.

Codex manual-review decisions use `manual_audit.schema.json`. Codex checks the cited firmware artifacts with a fixed checklist; the review queue contains the finding evidence without run-configuration or automated-status fields. One complete checklist and decision resolves one strict duplicate cluster through `candidate_ids`, and valid decisions record the confirmed `validated_artifacts`. `uncertain` remains unresolved. The evaluation reports manual-audit precision and unique validated findings; it makes no recall or F1 claim because the firmware set has no complete vulnerability census.

Run `scripts/preflight_paper_experiments.py` before a pilot or formal batch. It writes secret-free `preflight.json` and `environment.json` records and checks dataset paths, metadata, pricing, credentials, IDA, and the per-run timeout command. During a batch, `scripts/monitor_paper_experiments.py` reports pending/running/complete/failed counts, current usage, stale runs, and short failure summaries without changing run artifacts.

A formal batch additionally requires a successful one-run canary, a live provider balance check, a persistent shared request cache, and `llm.budget_usd`. The budget ledger is cross-process and reserves conservatively before an uncached request; `402 Insufficient Balance` opens a persistent circuit that must be reset only after funding recovery. Create the canary with `scripts/run_firmware20_canary.sh`; formal preflight reads `canary/canary.json` from the output root and refuses to schedule the full matrix without it. Inspect reserved and spent dollars with `scripts/show_llm_budget.py --cache-dir <shared-request-cache>`.

After the batch, `scripts/summarize_paper_experiments.py` joins the manifest, completed-run ledgers, cost metrics, knowledge-store/query lineage, and manual-audit decisions. It produces one compact artifact group for each paper question: overall audited yield and cost (RQ1), adjacent component contributions plus repeated-run stability (RQ2), and measurable multi-stage case candidates with weaker-setting status (RQ3).

## Planned run groups

For each selected firmware image:

1. Full KTA-Firm: `--knowledge-mode layered --tree-aware-retrieval`
2. No shared memory: `--knowledge-mode none`
3. Flat memory: `--knowledge-mode flat`
4. FirmHive PKH-compatible memory: `--knowledge-mode pkh`
5. Layered KB only: `--knowledge-mode layered`
6. FirmHive baseline: `<firmhive-checkout>/main.py --mode all`

Five trials produce 600 run identities for 20 firmware images. Use a smaller copied manifest for pilot validation; do not alter accepted raw run directories.

The executable pilot is split into `firmware20_pilot_stage1.json` and `firmware20_pilot.json`. Stage 1 runs PKH, layered-only, and full on the smallest subject. Run the 18-run pilot manifest against the same output root with resume enabled; the three completed identities are reused and only the remaining 15 are scheduled. The pilot spans small, medium, and large firmware trees.

## External Baseline Requirements

The FirmHive baseline requires a separate FirmHive checkout and virtual environment, plus its configured binary-analysis dependencies. Resolve these through runner parameters or environment variables rather than fixed paths in durable documentation.

Record the following for each executed batch:

- dataset revision and extracted-image identifiers;
- AFA and FirmHive commit IDs;
- exact model identifier, endpoint provider, temperature, seed support, and run date;
- runtime limits, prompts/configuration hashes, and enabled tool versions;
- credential source by environment-variable name only;
- raw output root, normalized result table, Codex manual-audit ledger, and aggregation revision.

`scripts/run_firmhive_subject.sh` is the per-subject baseline adapter used by the canonical scheduler. Local credentials and absolute tool paths remain outside versioned experiment notes.
