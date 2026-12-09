# Firmware20 one-run-per-firmware results

This directory stores the final 40-run dataset for 20 firmware subjects:

- AutoFirm `full`: one run per subject
- FirmHive baseline: one run per subject
- Trial: `trial-001`
- Seed: `42`

## Files

- `aggregate.json`: overall and per-variant aggregates
- `comparison_per_firmware.csv`: per-firmware AutoFirm/FirmHive comparison

Raw per-run findings are not published: they contain vendor-specific
vulnerability details and device credentials. The aggregate files above contain
the summarized results used in the paper.
