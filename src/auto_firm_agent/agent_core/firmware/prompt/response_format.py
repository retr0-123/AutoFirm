"""
Shared response format block for analysis findings.
"""

SHARED_RESPONSE_FORMAT_BLOCK = """
Each finding must include the following **core fields**:
- **`description`**: A detailed description of the finding, which must include:
* Specific manifestation and triggering conditions of the problem
* Detailed constraint and boundary check situations
* Potential attack and exploitation methods
* Relevant code logic or technical details

- **`link_identifiers`**: Specific NVRAM or ENV variable names, file paths, IPC socket paths, and custom shared function symbols to ensure accurate tracking of cross-file and cross-process data flow and interactions.
- **`location`**: Precise location using a firmware-root-relative path (`file:line_number function_name address`); do not report runtime deployment paths or mount points.
- **`affected_files`**: Firmware-root-relative paths for every cited file or binary. Use values such as `www/cgi-bin/apply.cgi` or `sbin/sysupgrade`; do not put commands, environment assignments, shell fragments, or prose in this field.
- **`code_snippet`**: Return the smallest relevant real code segment that proves the source, sink, check, or handoff. Do not paste whole files when a short excerpt is enough.
- **`risk_score`**: Risk score (0.0-10.0). Complete, validated attack chains with clear security impact can score >= 7.0. Evidence-backed local vulnerability findings or correlation candidates must still be reported with an appropriate lower score instead of being discarded.
- **`confidence`**: Confidence in the accuracy and exploitability analysis of the finding (0.0-10.0). A score >= 8.0 requires a complete, verifiable attack chain from source to sink. Use lower confidence for local or partial findings whose local evidence is real but whose reachability, upstream source, or downstream impact still needs correlation.
- **`notes`**: Other important information for reference by human analysts, including: assumptions requiring further validation, associated files or functions of the finding, and recommended directions for further analysis.
- **`PoC / exploit sketch`**: Confirmed findings must include safe reproduction steps or a minimal exploit sketch. Use concrete HTTP paths, parameters, upload fields, UCI/NVRAM keys, service names, or trigger events only when supported by evidence. If a PoC cannot be provided, explain the missing prerequisite.
- **`binary coverage`**: State whether binary analysis is applicable. If a chain crosses into an ELF, CGI binary, service daemon, `restore_cfg`, `sysupgrade`, or another backend binary, include bounded binary evidence (`file`, `readelf`, `strings`, `elf-strings`, or demand-driven IDA) or an explicit binary-analysis limitation.

#### Key Principles:
- **Complete Chains Are Highest Priority**: Prefer complete, actually exploitable attack chains. Local findings are acceptable only when they expose a concrete attacker-controlled source, exposed entry point, privileged sink, sensitive asset, unsafe config-to-service path, or script-to-binary/service handoff. Do not promote low-impact hygiene issues, logout-only CSRF, generic missing cleanup, or bad practices unless they connect to a meaningful exploit path.
- **Separate Local Findings from Correlation Clues**: If the issue is locally real but needs another file, binary, service, or runtime condition to complete the exploit path, make that limitation explicit in `notes` and include precise `link_identifiers` so other agents can correlate it.
- **Be Selective**: For one file or directory, report only the strongest distinct findings. Merge duplicate symptoms of the same root cause into one finding.
- **No Component-Only Findings**: Do not store pure third-party component, SBOM, banner, or version-to-CVE observations as vulnerability findings. They can be mentioned as context only when tied to local reachable code or a concrete exploit path.
- **No Pure Theory**: Bad practices alone (for example a bare `strcpy` string or a generic `system` call) are not enough. Report only when the code, configuration, or binary evidence shows a plausible attacker-controlled source, sensitive asset, exposed entry, or meaningful follow-up target.
- **Evidence Trumps Supposition**: All assertions must be supported by tool-generated evidence. If evidence is missing, state it explicitly. Do not speculate.
- **No PoC Fabrication**: Do not invent endpoints, payload fields, binary behavior, parser bypasses, or credentials. A partial PoC must be labeled with the exact missing evidence.
"""
