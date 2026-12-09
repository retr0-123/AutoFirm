# AFA Documentation

Project documentation is organized into four authoritative groups. Each fact has one owner; other documents link to that owner instead of restating it.

| Group | Owns | Canonical documents |
|---|---|---|
| [Status](status/) | Current features, maturity, active work, limitations, ineffective interfaces | [Feature Status](status/feature-status.md) |
| [Roadmap](roadmap/) | Completed work, Now/Next/Later priorities, dependencies, exit criteria | [Development Roadmap](roadmap/development-roadmap.md) |
| [Design](design/) | System structure, runtime flow, contracts, and normative engineering rules | [Architecture](design/architecture.md), [Design Rules](design/design-rules.md) |
| [Verification](verification/) | Test gates, smoke/experiment acceptance, log layout, evidence and retention rules | [Test Gates](verification/test-gates.md), [Logging Rules](verification/logging.md), [Structural Refactor Focused Gates](verification/records/2026-07-24-structural-refactor-gates.md) |

## Document Rules

- `status/` uses dated facts and may change whenever implementation state changes.
- `roadmap/` describes intended work and must not present plans as implemented capability.
- `design/` describes current structural boundaries and normative rules without volatile test counts.
- `verification/` owns commands, pass criteria, gate records, log paths, and evidence policy.
- Dated records live under the owning group's `records/` directory and are historical, non-authoritative inputs.
- The root `README.md` is the user entry point. Package-level READMEs are scoped references and link back here.
- Paper material under `docs/paper/` is a separate manuscript workspace.

When implementation and documentation disagree, verify the code and tests, then update the owning canonical document and its inbound links in the same change.
