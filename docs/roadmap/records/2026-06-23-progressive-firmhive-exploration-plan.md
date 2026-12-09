# Progressive FirmHive Exploration Implementation Plan

## Document Status

Implementation plan dated 2026-06-23. Tasks 1-6 are marked complete and the implementation is represented in the 2026-07-23 working tree. The full test suite passes. Real-LLM smoke measurements are not preserved in durable documentation and were not rerun during this documentation pass, so current status treats reproducible before/after measurement as an open acceptance gate. Current status and roadmap authority live in `docs/status/feature-status.md` and `docs/roadmap/development-roadmap.md`.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deterministic progressive exploration layer that downgrades low-signal directory analysis before expensive FirmHive subagent delegation.

**Architecture:** Build a directory-level exploration index from existing inventory data, pass it through the current FirmHive runtime context, expose it through `GetContextInfoTool`, and enforce it through the existing delegator preflight hook. This avoids a new scheduler while making directory exploration budget explicit and testable.

**Tech Stack:** Python 3.10, pydantic models already in the repo, pytest, existing FirmHive runtime and local OpenAI-compatible LLM config.

---

## File Map

- Create `src/auto_firm_agent/agent/runtime/exploration.py`: deterministic directory exploration records, scoring, and summaries.
- Create `src/auto_firm_agent/agent_core/firmware/exploration_policy.py`: runtime adapter for policy lookup, formatting, and delegation downgrade payloads.
- Modify `src/auto_firm_agent/agent/runtime/context.py`: build and carry `exploration_index`.
- Modify `src/auto_firm_agent/agent/runtime/master_config.py`: pass `runtime_exploration_index` and `runtime_exploration_summary` into master agent kwargs.
- Modify `src/auto_firm_agent/agent_core/context.py`: inherit exploration context to subagents.
- Modify `src/auto_firm_agent/agent_core/firmware/master_agent.py`: store exploration context in root `FlexibleContext`.
- Modify `src/auto_firm_agent/agent_core/firmware/tools/context_info.py`: show current directory exploration policy through the adapter.
- Modify `src/auto_firm_agent/agent_core/firmware/delegator/scope.py`: keep scoped path resolution and self-scope helpers; do not parse exploration records here.
- Modify `src/auto_firm_agent/agent_core/firmware/delegator/directory_delegator.py`: use policy in the existing directory self-delegation guard.
- Test in `tests/test_firmhive_runtime.py` and `tests/test_firmhive_hivemind.py`.

## Task 1: Exploration Index Model

**Files:**
- Create: `src/auto_firm_agent/agent/runtime/exploration.py`
- Test: `tests/test_firmhive_runtime.py`

- [x] **Step 1: Write failing tests**

Add tests that build synthetic `Inventory` objects and assert budget classes:

```python
def test_exploration_index_scores_web_script_directory(tmp_path):
    from auto_firm_agent.agent.runtime.exploration import build_exploration_index
    from auto_firm_agent.inventory.models import Asset, Inventory

    firmware = tmp_path / "fw"
    script = firmware / "www" / "cgi-bin" / "status"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    inventory = Inventory(root=firmware, assets=[
        Asset(path=script, relative_path="www/cgi-bin/status", kind="script", size=18, sha256="x", mode="0o755")
    ])

    index = build_exploration_index(inventory)

    assert index["www"]["budget_class"] in {"llm_triage", "full_delegate"}
    assert index["www"]["risk_score"] >= 55
    assert "script asset" in index["www"]["reasons"]
```

Add similar tests for config-only and low-signal plain directories.

- [x] **Step 2: Run tests to verify RED**

Run:

```bash
python -m pytest -q tests/test_firmhive_runtime.py -k "exploration_index"
```

Expected: fail because `auto_firm_agent.agent.runtime.exploration` does not exist.

- [x] **Step 3: Implement minimal exploration index**

Create `exploration.py` with:

```python
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from auto_firm_agent.inventory.models import Inventory

STRONG_KINDS = {"web", "script", "startup", "elf", "archive", "binary"}
MEDIUM_KINDS = {"config"}
WEB_HINTS = {"www", "htdocs", "cgi-bin", "web", "html", "hnap", "HNAP1", "luci"}
STARTUP_HINTS = {"init.d", "rc.d"}


def build_exploration_index(inventory: Inventory) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for asset in inventory.assets:
        parts = Path(asset.relative_path).parts
        directories = _ancestor_dirs(parts)
        for directory in directories:
            record = records.setdefault(directory, _empty_record(directory))
            record["recursive_file_count"] += 1
            record["kind_counts"][asset.kind] = record["kind_counts"].get(asset.kind, 0) + 1
            if asset.kind in STRONG_KINDS or asset.kind in MEDIUM_KINDS or asset.is_symlink:
                record["interesting_assets"].append(asset.relative_path)
            if len(parts) == len(Path(directory).parts) + 1:
                record["direct_file_count"] += 1

    for record in records.values():
        _finalize_record(record)
    return dict(sorted(records.items()))
```

Complete helper functions in the same file.

- [x] **Step 4: Run tests to verify GREEN**

Run:

```bash
python -m pytest -q tests/test_firmhive_runtime.py -k "exploration_index"
```

Expected: pass.

## Task 2: Runtime Context Propagation

**Files:**
- Modify: `src/auto_firm_agent/agent/runtime/context.py`
- Modify: `src/auto_firm_agent/agent/runtime/master_config.py`
- Modify: `src/auto_firm_agent/agent_core/context.py`
- Modify: `src/auto_firm_agent/agent_core/firmware/master_agent.py`
- Test: `tests/test_firmhive_runtime.py`, `tests/test_firmhive_hivemind.py`

- [x] **Step 1: Write failing tests**

Add tests asserting:

```python
def test_build_firmhive_run_context_includes_exploration_index(tmp_path):
    from auto_firm_agent.agent.runtime.context import build_firmhive_run_context
    from auto_firm_agent.tools.registry import ToolRegistry

    firmware = tmp_path / "fw"
    target = firmware / "www" / "cgi-bin" / "status"
    target.parent.mkdir(parents=True)
    target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    context = build_firmhive_run_context(firmware, ToolRegistry(), max_file_size_mb=1)

    assert "www" in context.exploration_index
```

And child context inheritance:

```python
def test_child_context_inherits_runtime_exploration_index(tmp_path):
    context = FlexibleContext(runtime_exploration_index={"www": {"budget_class": "llm_triage"}})
    child = context.child_context()
    assert child.get("runtime_exploration_index") == {"www": {"budget_class": "llm_triage"}}
```

- [x] **Step 2: Run tests to verify RED**

Run:

```bash
python -m pytest -q tests/test_firmhive_runtime.py tests/test_firmhive_hivemind.py -k "exploration_index or runtime_exploration"
```

Expected: fail because fields are not propagated.

- [x] **Step 3: Implement propagation**

Add `exploration_index: dict[str, dict[str, Any]]` to `FirmHiveRunContext`, build it in `build_firmhive_run_context()`, pass it through `build_master_agent_kwargs()`, add inherited context keys, and store it in `FirmwareMasterAgent.context`.

- [x] **Step 4: Run tests to verify GREEN**

Run the same focused command. Expected: pass.

## Task 3: Context Info Policy Exposure

**Files:**
- Modify: `src/auto_firm_agent/agent_core/firmware/tools/context_info.py`
- Test: `tests/test_firmhive_hivemind.py`

- [x] **Step 1: Write failing test**

Add:

```python
def test_context_info_tool_reports_exploration_policy(tmp_path):
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        runtime_exploration_index={
            "www": {
                "budget_class": "cheap_probe",
                "risk_score": 30,
                "reasons": ["config asset"],
                "probe_commands": ["grep -R \"system\" ."],
            }
        },
    )

    result = GetContextInfoTool(context).execute()

    assert "Exploration policy for current directory" in result
    assert "budget_class: cheap_probe" in result
```

- [x] **Step 2: Run RED**

Run:

```bash
python -m pytest -q tests/test_firmhive_hivemind.py -k "exploration_policy"
```

Expected: fail because context info does not show the policy.

- [x] **Step 3: Implement compact policy output**

Add a `_exploration_policy()` helper to `GetContextInfoTool` that resolves the current directory relative path and reads `runtime_exploration_index`.

- [x] **Step 4: Run GREEN**

Run the same command. Expected: pass.

## Task 4: Directory Delegation Gate

**Files:**
- Modify: `src/auto_firm_agent/agent_core/firmware/delegator/scope.py`
- Modify: `src/auto_firm_agent/agent_core/firmware/delegator/directory_delegator.py`
- Test: `tests/test_firmhive_hivemind.py`

- [x] **Step 1: Write failing tests**

Add tests that monkeypatch `build_agent` to fail if called for low-budget directories:

```python
def test_directory_delegator_skips_inventory_only_directory(monkeypatch, tmp_path):
    firmware = tmp_path / "fw"
    low = firmware / "docs"
    low.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        output=(tmp_path / "out").as_posix(),
        runtime_exploration_index={
            "docs": {
                "budget_class": "inventory_only",
                "risk_score": 5,
                "reasons": ["plain files only"],
                "probe_commands": [],
            }
        },
    )

    monkeypatch.setattr(assistants_module, "build_agent", fail_if_subagent_created)
    result = json.loads(DeepDirectoryAnalysisAssistant(context=context).execute(dir_name="docs"))

    assert result["not_delegated"] is True
    assert result["reason"] == "exploration_budget"
    assert result["budget_class"] == "inventory_only"
```

- [x] **Step 2: Run RED**

Run:

```bash
python -m pytest -q tests/test_firmhive_hivemind.py -k "exploration_budget"
```

Expected: fail because policy is not enforced.

- [x] **Step 3: Implement delegation policy**

Add policy enforcement to the directory delegation preflight. Low-budget directories return structured `not_delegated` payloads, while `full_delegate` targets still create a child agent.

- [x] **Step 4: Run GREEN**

Run the same focused tests. Expected: pass.

## Task 5: Policy Adapter Refactor

**Files:**
- Create: `src/auto_firm_agent/agent_core/firmware/exploration_policy.py`
- Modify: `src/auto_firm_agent/agent_core/firmware/tools/context_info.py`
- Modify: `src/auto_firm_agent/agent_core/firmware/delegator/scope.py`
- Modify: `src/auto_firm_agent/agent_core/firmware/delegator/directory_delegator.py`
- Test: `tests/test_firmhive_hivemind.py`

- [x] **Step 1: Write failing tests**

Add tests proving the adapter is the policy boundary:

```python
def test_exploration_policy_adapter_formats_current_directory_policy(tmp_path):
    from auto_firm_agent.agent_core.firmware.exploration_policy import format_current_directory_policy

    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        runtime_exploration_index={
            "www": {
                "budget_class": "cheap_probe",
                "risk_score": 30,
                "reasons": ["config asset"],
                "probe_commands": ["head -80 config"],
            }
        },
    )

    result = format_current_directory_policy(context)

    assert "Exploration policy for current directory" in result
    assert "budget_class: cheap_probe" in result
```

Add a second test where the current directory is nested under a low-budget parent and the adapter falls back to that parent record.

- [x] **Step 2: Run RED**

Run:

```bash
python -m pytest -q tests/test_firmhive_hivemind.py -k "exploration_policy_adapter"
```

Expected: fail because the adapter module does not exist.

- [x] **Step 3: Implement adapter and move callers**

Create the adapter with:

- `exploration_record_for_relative_path(context, relative_path)`
- `format_current_directory_policy(context)`
- `exploration_budget_delegation_skip(context, dir_name, target)`

Keep `resolve_scoped_target()` in `scope.py`; pass the resolved target into the adapter so policy lookup does not duplicate scope validation.

- [x] **Step 4: Run GREEN**

Run the adapter tests, then the existing context info and delegator tests.

## Task 6: Verification and Real LLM Smokes

**Files:**
- No source files required unless a smoke exposes a bug.

- [x] **Step 1: Run focused tests**

```bash
python -m pytest -q \
  tests/test_firmhive_shell_executor.py \
  tests/test_firmhive_hivemind.py \
  tests/test_firmhive_runtime.py \
  tests/test_firmhive_kb_records.py
```

Expected: pass.

- [x] **Step 2: Run full test suite**

```bash
python -m pytest -q
```

Expected: pass.

- [x] **Step 3: Run real config module smokes**

Use `.afa-smoke-limited-config.yaml` without printing its contents.

Required checks:

- Build exploration index: no LLM calls.
- `GetContextInfoTool` policy output: no LLM calls.
- Low-budget directory delegator skip: no child LLM calls.
- Full-delegate directory delegator: one child LLM path executes.
- Tiny CLI run on `/tmp/afa-progressive-fw`: command exits 0 and token usage is summarized.

Raw logs must go under `/tmp` or `.afa-runs/`; report only counts and paths.

- [x] **Step 4: Update docs if measured behavior differs**

If real LLM smoke shows a mismatch with design assumptions, update the design doc before changing behavior.
