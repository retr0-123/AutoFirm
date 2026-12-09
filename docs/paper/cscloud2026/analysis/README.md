# RQ3 ablation aggregation

The manuscript reports aggregate totals only. The source is the original
`.afa-runs/firmware20-autofirm-formal-v3/runs` directory, which retains ablation
runs that are absent from the exported 40-run Full/FirmHive comparison package.

## Selection

Compare `pkh_memory`, `layered_kb_only`, and `full`. Require a completion marker,
zero process exit status, and no recorded run error. A paired set must have the
same firmware hash, base-configuration hash, pricing hash, code commit,
working-tree hash, trial, seed, and command after removing run-specific output
identifiers and the intended memory/ordering switches. Check those switches
against both the manifest and the executed command.

There are 20 completed Full runs and 16 completed runs in each of the other two
settings. Four firmware images lack a complete configuration set, and four
additional sets have different recorded code states. The retained subset has
12 firmware images and 36 runs, all at trial 1 and seed 42. No outcome metric
is used to select the subset.

The table also includes `flat_memory` and `no_shared_memory`, whose source
directories each contain 16 completed runs. Their numeric cells are pending
and shown as dashes. The current script reproduces the three populated rows;
adding the two configuration rows does not change the existing paired subset
or its counts. Five-setting aggregation is deferred.

## Measurements

- Findings counts every row in each run's `findings.jsonl`, including
  confirmed, potential, and rejected reports. The count must agree with the
  run's recorded `metrics.json` finding count. This uses the same report-count
  definition as RQ1.
- Reported full-chain vulnerabilities counts records whose nested
  `finding.full_chain` field is `true`, deduplicated by
  `canonical_vulnerability_id` within each run, then summed across runs.
  These are automated report labels, with the same rule for all three settings.
  All retained runs use the same report normalization and full-chain decision
  rules. The verification context inherits each setting's memory and retrieval
  configuration, so this comparison measures the output of the entire workflow.
- RQ1's full-chain count comes from a separate artifact audit and manual
  canonical issue grouping. That audit covers Full reports only; its decisions
  are not transferred to unaudited ablation reports. RQ3 therefore reports
  automated full-chain counts explicitly, without treating them as additional
  independently audited vulnerabilities.
- The table shows aggregate totals and absolute changes from PKH-schema.
  PKH-schema produces 25 findings and one reported full-chain vulnerability;
  Layered and Full each produce 33 findings and two reported full-chain
  vulnerabilities. Both increase by eight findings (32%) and one reported
  full-chain vulnerability over PKH-schema. Full adds zero to either aggregate
  count relative to Layered.
- Ratio is the aggregate reported full-chain vulnerability count divided by
  the aggregate finding count, displayed as a percentage with one decimal
  place. It is computed after aggregation, without averaging per-run ratios.
  PKH-schema is 1/25 = 4.0%; Layered and Full are each 2/33 = 6.1%.
  A setting with no findings has an undefined ratio (`null` in the summary).

## Reproduction

Run from the paper repository, with the source run directory available:

```bash
python analysis/rq3_ablation.py /path/to/firmware20-autofirm-formal-v3/runs \
  --output analysis/rq3_ablation_summary.json
```

The output contains counts and an input digest, with no subject identifiers.
The digest covers the selected run manifests, completion markers, metrics,
and normalized finding files. This is a single-trial paired ablation of output
counts; the aggregate differences do not establish repeated-run stability or
identify which cross-agent evidence links contributed to a final finding.
