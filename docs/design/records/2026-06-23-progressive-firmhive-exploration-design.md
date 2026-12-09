# Progressive FirmHive Exploration Design

## Document Status

Design record dated 2026-06-23. The implementation exists in the 2026-07-23 working tree and passes the full test suite. The implementation plan marks real-LLM smokes complete, but no durable measurements were found and this documentation pass did not rerun them. Current status and roadmap authority live in `docs/status/feature-status.md` and `docs/roadmap/development-roadmap.md`.

## Goal

Reduce blind FirmHive delegation and enumeration cost without making the runtime skip directories merely because their value is unclear. The runtime should start with cheap deterministic triage, expose that triage to agents, and only escalate to expensive subagents when the directory has concrete evidence or unresolved uncertainty that justifies the cost.

## Current Shape

The natural integration path is already present:

- `InventoryScanner` classifies files as `web`, `script`, `startup`, `config`, `elf`, `archive`, `binary`, or `file`.
- `attach_inventory_to_kb()` stores inventory summary data in `FirmKnowledgeBase.layer_0_inventory`.
- `build_master_agent_kwargs()` passes `runtime_inventory_summary` into `FirmwareMasterAgent`.
- `FlexibleContext.child_context()` inherits runtime context to subagents.
- `GetContextInfoTool` shows bounded scoped context to the agent.
- Delegator tools already resolve scoped targets before creating subagents.

The progressive exploration layer should extend this path instead of adding a separate scheduler in the first implementation.

## Core Model

Add a runtime-only directory index:

```python
DirectoryExplorationRecord(
    path="www",
    asset_count=3,
    direct_file_count=1,
    direct_dir_count=1,
    recursive_file_count=2,
    kind_counts={"web": 1, "script": 1},
    interesting_assets=["www/cgi-bin/status"],
    risk_score=70,
    budget_class="llm_triage",
    reasons=["web surface", "script asset"],
    probe_commands=["file cgi-bin/status", "head -80 cgi-bin/status"],
)
```

Budget classes:

- `inventory_only`: deterministic summary is enough for now; do not create a child agent.
- `cheap_probe`: inspect a bounded set of representative files locally before delegating.
- `llm_triage`: a short LLM triage is justified, but full child delegation still needs a concrete follow-up.
- `full_delegate`: the directory contains enough attacker-entry, sink, binary, startup, or handoff evidence to justify a child agent.

The score is not a vulnerability score. It is an exploration budget score.

## Scoring Rules

The first implementation uses deterministic scoring only:

- Web-facing path or asset (`www`, `htdocs`, `cgi-bin`, `web`, `html`): strong signal.
- Script or startup asset: strong signal.
- ELF, binary, or archive asset: strong signal.
- Config asset: medium signal because it can be a handoff source or service input.
- Symlink: medium signal.
- Large directory or many unknown file assets: uncertainty signal, not direct risk.
- Only plain files with no recognized path hints: low signal.

Budget mapping:

- `full_delegate`: score >= 80 or multiple strong signal families.
- `llm_triage`: score >= 55.
- `cheap_probe`: score >= 20 or uncertainty exists.
- `inventory_only`: score < 20 and no uncertainty.

The rules must be generic and firmware-family-independent. No fixture-specific path checks.

## Data Flow

1. `build_firmhive_run_context()` scans assets as it does today.
2. A new `build_exploration_index(inventory)` builds directory records.
3. `FirmKnowledgeBase.layer_0_inventory.exploration_index` stores the structured index. Do not place it in `filesystem_layout`; that field remains a string-only summary map.
4. `FirmHiveRunContext` may expose the same index as a runtime convenience, but the KB inventory layer is the authoritative persistence boundary.
5. `build_master_agent_kwargs()` passes:
   - `runtime_inventory_summary`
   - `runtime_exploration_index`
   - `runtime_exploration_summary`
6. `FirmwareMasterAgent.context` stores those values.
7. `FlexibleContext.child_context()` inherits those values to subagents.
8. A small `agent_core.firmware.exploration_policy` adapter is the only code that interprets runtime exploration records for agent tools.
9. `GetContextInfoTool` asks that adapter to format the current directory's exploration record.
10. Directory delegators ask that adapter whether the resolved target should be downgraded before creating a subagent.

The adapter is intentionally separate from the inventory builder and from scope resolution. Inventory code scores directories; scope code resolves and bounds paths; the adapter translates a runtime record into user-visible policy text or a structured delegation decision. This keeps the policy contract in one place and avoids stringly-typed record parsing in multiple tools.

## Delegation Behavior

Directory delegation is not forbidden. It becomes staged.

When a delegator receives a target directory:

- Resolve the target using the existing scoped resolver.
- Look up the target relative path in `runtime_exploration_index`.
- If no record exists, allow delegation. Unknown should not silently block analysis.
- If `budget_class` is `full_delegate`, allow delegation.
- If `budget_class` is `llm_triage`, allow single-directory delegation but return structured guidance for broad parallel waves unless the caller provides a small target list.
- If `budget_class` is `cheap_probe` or `inventory_only`, return structured `not_delegated` with:
  - `reason`
  - `target`
  - `budget_class`
  - `risk_score`
  - `recommended_probe`
  - `remaining_unknowns`

This does not delete analysis. It downgrades the next action to a cheaper local probe.

## Agent Context

`GetContextInfoTool` should include a compact section:

```text
Exploration policy for current directory:
- path: www
- budget_class: llm_triage
- score: 65
- reasons: web surface; script asset
- recommended probes:
  - file cgi-bin/status
  - head -80 cgi-bin/status
```

The output must stay bounded and deterministic.

## Observability

The first implementation should not introduce a full event layer. It should make decisions inspectable through existing artifacts:

- Delegator `not_delegated` result payloads.
- `agent_tree.jsonl` can later include exploration policy in the focus block.
- `runtime_exploration_summary` is visible in prompts and context snapshots.

Full runtime event logging remains future work.

## Testing

Use TDD for every behavior change.

Required unit tests:

- Build exploration records from a synthetic inventory.
- Config-only directories become `cheap_probe` or `llm_triage`, not blind `full_delegate`.
- Web/script/startup/binary directories escalate higher.
- Low-signal plain-file directories become `inventory_only` or `cheap_probe`.
- `build_master_agent_kwargs()` passes the exploration index and summary.
- `FlexibleContext.child_context()` inherits the exploration index.
- `GetContextInfoTool` emits the current directory policy.
- Directory delegator returns `not_delegated` for low-budget directories and still allows `full_delegate`.

Required real LLM smoke checks with the local test config:

- Deterministic exploration-index construction: no LLM calls expected.
- `GetContextInfoTool` policy exposure: no LLM calls expected.
- Low-budget directory delegation: no child LLM calls expected.
- Full-delegate directory: child LLM call expected.
- Tiny CLI run: track LLM calls/tokens and ensure no findings are lost on `/tmp/afa-tiny-fw`.

Secrets must not be printed. Report only call counts, token totals, and artifact paths.

## Non-Goals

- No central scheduler in the first implementation.
- No model-based directory scoring in the first implementation.
- No firmware-family-specific exceptions.
- No compatibility path for the old prompt-only design.
- No broad raw log dumps in user-facing output.
