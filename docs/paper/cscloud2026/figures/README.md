# CSCloud 2026 Figure Assets

This directory contains the figure assets used by the manuscript.

## Motivation figure

- Current vector figure: `hnap_cross_file_evidence.drawio.pdf`, updated on Overleaf on 2026-09-10.
- Manuscript placement: a single-column figure in `sections/02_background.tex`, scaled to `\columnwidth`.

The figure illustrates the flow from an HTTP upload through `/tmp/upgrade.bin` to an updater that extracts the image's `model` field and inserts it into a shell command. Orange marks checks, purple marks the file transfer, and red marks the attacker-controlled input and command sink. The accompanying text and evidence-role table follow this data path.

The earlier motivation specification and layout-report files describe the previous controller-route diagram. The current PDF is the source used for typesetting this revision.

## KTA-Firm overview

- Semantic specification: `kta_firm_overview_spec.yaml`
- Geometry specification: `kta_firm_overview_layout.json`
- Editable source: `kta_firm_overview.drawio`
- Vector outputs: `kta_firm_overview.drawio.pdf`, `kta_firm_overview.pdf`, and `kta_firm_overview.svg`
- Preview: `kta_firm_overview.png`
- Layout report: `kta_firm_overview_layout_check.json`

The overview follows this reading order:

`inputs -> agent delegation tree <-> candidate evidence chain -> evidence checks -> agent-confirmed findings`

The evidence chain is the visual center. Its blocks show the observations needed to assess a candidate attack path: entry point, security checks, component transfer, data flow, security impact, and chain state. Evidence updates and targeted queries connect these records to the agent tree. FirmKB is the underlying representation described in the method and Table II.

The output label denotes internal agent confirmation. The separate evaluation audit assesses correctness and whether the vulnerability involves distinct components. Other verification statuses remain in the manuscript's verifier description.

The terminology review also widened the entry-point chip and lower knowledge-base-agent box to fit their labels, and adjusted the incoming connector. The editable sources, layout specifications, and exports include these changes.

The overview SVG uses native text and vector shapes. Keep its specifications, draw.io source, SVG, PNG, and PDF exports synchronized after edits. Run its layout checker with:

```bash
python <skill-dir>/progressive-editable-figure/scripts/check_layout.py \
  kta_firm_overview_layout.json \
  --output kta_firm_overview_layout_check.json
```
