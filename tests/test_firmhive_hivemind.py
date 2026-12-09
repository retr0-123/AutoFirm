import asyncio
import importlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from auto_firm_agent.agent_core.core.assistants import BaseAssistant, ParallelBaseAssistant
from auto_firm_agent.agent_core.core.builder import AssistantToolConfig
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.firmware.delegator import (
    DeepDirectoryAnalysisAssistant,
    DeepFileAnalysisAssistant,
    ParallelDeepDirectoryAnalysisDelegator,
    ParallelDeepFileAnalysisDelegator,
)
from auto_firm_agent.agent_core.firmware.delegator.function_delegator import ParallelFunctionDelegator
from auto_firm_agent.agent_core.firmware.tools.kb_list import ListUniqueValuesTool
from auto_firm_agent.agent_core.firmware.tools.kb_query import QueryFindingsTool
from auto_firm_agent.agent_core.firmware.tools.kb_store import StoreFindingsTool


SOURCE_RUNTIME_FILES = {
    "agent/baseagent.py",
    "agent/basellm.py",
    "agent/basetool.py",
    "agent/common.py",
    "agent/context.py",
    "agent/core/assistants.py",
    "agent/core/builder.py",
    "agent/historystrategy.py",
    "agent/jsonoutputllm.py",
    "agent/llmclient.py",
    "firmware/delegator/directory_delegator.py",
    "firmware/delegator/file_delegator.py",
    "firmware/delegator/function_delegator.py",
    "firmware/delegator/__init__.py",
    "firmware/blueprint.py",
    "firmware/discover.py",
    "firmware/executor_agent.py",
    "firmware/get_task.py",
    "firmware/__init__.py",
    "firmware/kb_schema.py",
    "firmware/knowagent.py",
    "firmware/master_agent.py",
    "firmware/planner_agent.py",
    "firmware/prompt/executor_prompt.py",
    "firmware/prompt/function_prompt.py",
    "firmware/prompt/kb_prompt.py",
    "firmware/prompt/planner_prompt.py",
    "firmware/prompt/response_format.py",
    "firmware/prompt/verification_prompt.py",
    "firmware/tools/context_info.py",
    "firmware/tools/agent_tree.py",
    "firmware/tools/__init__.py",
    "firmware/tools/kb_list.py",
    "firmware/tools/kb_query.py",
    "firmware/tools/kb_store.py",
    "firmware/tools/shell_executor.py",
    "firmware/tools/vulnerability_search.py",
    "firmware/utils/convert2md.py",
    "firmware/utils/__init__.py",
}


CORE_MODULES = [
    "auto_firm_agent.agent_core.baseagent",
    "auto_firm_agent.agent_core.basellm",
    "auto_firm_agent.agent_core.basetool",
    "auto_firm_agent.agent_core.common",
    "auto_firm_agent.agent_core.context",
    "auto_firm_agent.agent_core.core.assistants",
    "auto_firm_agent.agent_core.core.builder",
    "auto_firm_agent.agent_core.historystrategy",
    "auto_firm_agent.agent_core.jsonoutputllm",
    "auto_firm_agent.agent_core.llmclient",
    "auto_firm_agent.agent_core.firmware.delegator.directory_delegator",
    "auto_firm_agent.agent_core.firmware.delegator.file_delegator",
    "auto_firm_agent.agent_core.firmware.delegator.function_delegator",
    "auto_firm_agent.agent_core.firmware.blueprint",
    "auto_firm_agent.agent_core.firmware.executor_agent",
    "auto_firm_agent.agent_core.firmware.knowagent",
    "auto_firm_agent.agent_core.firmware.master_agent",
    "auto_firm_agent.agent_core.firmware.planner_agent",
    "auto_firm_agent.agent_core.firmware.tools.context_info",
    "auto_firm_agent.agent_core.firmware.tools.agent_tree",
    "auto_firm_agent.agent_core.firmware.tools.kb_list",
    "auto_firm_agent.agent_core.firmware.tools.kb_query",
    "auto_firm_agent.agent_core.firmware.tools.kb_store",
    "auto_firm_agent.agent_core.firmware.tools.shell_executor",
    "auto_firm_agent.agent_core.firmware.tools.vulnerability_search",
    "auto_firm_agent.agent_core.firmware.utils.convert2md",
]


def test_vendored_firmhive_runtime_contains_all_source_modules():
    root = Path("src/auto_firm_agent/agent_core")
    expected = {item.replace("agent/", "") if item.startswith("agent/") else item for item in SOURCE_RUNTIME_FILES}
    actual = {path.relative_to(root).as_posix() for path in root.rglob("*.py")}

    assert expected <= actual


def test_vendored_firmhive_core_modules_import_cleanly():
    for module in CORE_MODULES:
        importlib.import_module(module)


def test_vendored_firmhive_blueprint_uses_shell_and_context_tools_without_radare2():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(max_levels=2, max_iterations_per_agent=3)
    tool_names = _blueprint_tool_names(blueprint)

    assert "GetContextInfoTool" in tool_names
    assert "ShellExecutorTool" in tool_names
    assert not any("Radare2" in name for name in tool_names)


def test_firmhive_prompts_use_shared_memory_protocol():
    executor_prompt = importlib.import_module("auto_firm_agent.agent_core.firmware.prompt.executor_prompt")
    planner_prompt = importlib.import_module("auto_firm_agent.agent_core.firmware.prompt.planner_prompt")

    directory_prompt = executor_prompt.DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    file_prompt = planner_prompt.DEFAULT_FILE_SYSTEM_PROMPT

    assert "Shared-memory protocol" in directory_prompt
    assert "Do not change the analysis plan based on an assumed backend type" in directory_prompt
    assert "concrete path, identifier" in directory_prompt
    assert "Shared-memory protocol" in file_prompt
    assert "Do not change the analysis plan based on an assumed backend type" in file_prompt
    assert "concrete path, identifier" in file_prompt


def test_firmhive_prompts_require_broad_attacker_entry_strategy():
    executor_prompt = importlib.import_module("auto_firm_agent.agent_core.firmware.prompt.executor_prompt")
    planner_prompt = importlib.import_module("auto_firm_agent.agent_core.firmware.prompt.planner_prompt")

    combined = executor_prompt.DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT + planner_prompt.DEFAULT_FILE_SYSTEM_PROMPT

    assert "Attacker Entry Strategy" in combined
    assert "web endpoints" in combined
    assert "network service ports" in combined
    assert "LuCI" in combined
    assert "Lua" in combined
    assert "config-to-service" in combined
    assert "backend binaries" in combined


def test_planner_agent_no_memory_mode_keeps_disabled_kb_agent_surface(monkeypatch, tmp_path):
    planner_module = importlib.import_module("auto_firm_agent.agent_core.firmware.planner_agent")
    baseagent_module = importlib.import_module("auto_firm_agent.agent_core.baseagent")
    captured = {}

    class FakeKnowledgeBaseAgent:
        def __init__(self, context, system_prompt=None, **kwargs):
            captured["system_prompt"] = system_prompt

        def run(self, user_input=None):
            raise AssertionError("plain local output must not trigger KB triage")

    monkeypatch.setattr(planner_module, "KnowledgeBaseAgent", FakeKnowledgeBaseAgent)
    monkeypatch.setattr(baseagent_module.BaseAgent, "run", lambda self, user_input=None: "local finding")

    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        output=(tmp_path / "out").as_posix(),
        knowledge_mode="none",
    )
    agent = planner_module.PlannerAgent(context=context)

    assert agent.kb_storage_agent is not None
    assert "Memory mode: no shared memory" in captured["system_prompt"]
    assert agent.run("inspect file") == "local finding"


@pytest.mark.parametrize(
    ("knowledge_mode", "expected_prompt_marker"),
    [
        ("none", "Memory mode: no shared memory."),
        ("flat", "Memory mode: flat memory."),
        ("pkh", "Memory mode: PKH-compatible structured memory."),
        ("layered", "Memory mode: layered KB."),
    ],
)
def test_planner_agent_internal_kb_prompt_follows_memory_mode(
    monkeypatch,
    tmp_path,
    knowledge_mode,
    expected_prompt_marker,
):
    planner_module = importlib.import_module("auto_firm_agent.agent_core.firmware.planner_agent")
    captured = {}

    class FakeKnowledgeBaseAgent:
        def __init__(self, context, system_prompt=None, **kwargs):
            captured["context"] = context
            captured["system_prompt"] = system_prompt
            captured["run_calls"] = []

        def run(self, user_input=None):
            captured["run_calls"].append(user_input)
            return "stored"

    monkeypatch.setattr(planner_module, "KnowledgeBaseAgent", FakeKnowledgeBaseAgent)

    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        output=(tmp_path / "out").as_posix(),
        knowledge_mode=knowledge_mode,
    )
    agent = planner_module.PlannerAgent(context=context)

    assert agent.kb_storage_agent is not None
    assert expected_prompt_marker in captured["system_prompt"]


def test_planner_agent_skips_kb_storage_for_empty_findings(monkeypatch, tmp_path):
    planner_module = importlib.import_module("auto_firm_agent.agent_core.firmware.planner_agent")
    baseagent_module = importlib.import_module("auto_firm_agent.agent_core.baseagent")

    class FakeKnowledgeBaseAgent:
        def __init__(self, context, system_prompt=None, **kwargs):
            pass

        def run(self, user_input=None):
            raise AssertionError("empty file findings must not trigger KB storage triage")

    monkeypatch.setattr(planner_module, "KnowledgeBaseAgent", FakeKnowledgeBaseAgent)
    monkeypatch.setattr(baseagent_module.BaseAgent, "run", lambda self, user_input=None: {
        "summary": "Inspected file; no supported finding.",
        "findings": [],
    })

    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        output=(tmp_path / "out").as_posix(),
        knowledge_mode="layered",
    )
    agent = planner_module.PlannerAgent(context=context)

    assert "findings" in agent.run("inspect file")
    assert not (tmp_path / "out" / "knowledge_base.jsonl").exists()


def test_planner_agent_stores_structured_findings_without_kb_llm(monkeypatch, tmp_path):
    planner_module = importlib.import_module("auto_firm_agent.agent_core.firmware.planner_agent")
    baseagent_module = importlib.import_module("auto_firm_agent.agent_core.baseagent")
    firmware = tmp_path / "fw"
    output = tmp_path / "out"
    firmware.mkdir()
    target = firmware / "www" / "handler.lua"
    target.parent.mkdir()
    target.write_text("os.execute(cmd)\n", encoding="utf-8")

    class FakeKnowledgeBaseAgent:
        def __init__(self, context, system_prompt=None, **kwargs):
            pass

        def run(self, user_input=None):
            raise AssertionError("structured findings should be stored without a KB LLM call")

    finding = {
        "name": "lua-command-handoff",
        "location": "www/handler.lua:1",
        "description": "HTTP parameter reaches os.execute through the Lua handler.",
        "link_identifiers": ["www/handler.lua", "/etc/config/demo"],
        "code_snippet": "os.execute(cmd)",
        "risk_score": 7,
        "confidence": 6,
        "notes": "Local evidence requires route confirmation.",
    }

    monkeypatch.setattr(planner_module, "KnowledgeBaseAgent", FakeKnowledgeBaseAgent)
    monkeypatch.setattr(baseagent_module.BaseAgent, "run", lambda self, user_input=None: {
        "summary": "stored candidate",
        "findings": [finding],
    })

    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=target.parent.as_posix(),
        file_path=target.as_posix(),
        output=output.as_posix(),
        knowledge_mode="layered",
    )
    agent = planner_module.PlannerAgent(context=context)
    agent.run("inspect file")

    records = [json.loads(line) for line in (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()]

    assert any(record["record_type"] == "agent_observation" for record in records)
    assert any(record.get("source_finding_id") == "lua-command-handoff" for record in records)
    assert any(record.get("file_path") == "www/handler.lua" for record in records)


def test_executor_agent_stores_structured_directory_findings(monkeypatch, tmp_path):
    executor_module = importlib.import_module("auto_firm_agent.agent_core.firmware.executor_agent")
    baseagent_module = importlib.import_module("auto_firm_agent.agent_core.baseagent")
    firmware = tmp_path / "fw"
    output = tmp_path / "out"
    current = firmware / "www"
    current.mkdir(parents=True)
    finding = {
        "name": "directory-command-handoff",
        "location": "www/apply.cgi:12",
        "affected_files": ["www/apply.cgi"],
        "description": "HTTP input reaches a privileged command handoff.",
    }
    monkeypatch.setattr(
        baseagent_module.BaseAgent,
        "run",
        lambda self, user_input=None: {"summary": "candidate", "findings": [finding]},
    )
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=output.as_posix(),
        knowledge_mode="pkh",
    )

    result = executor_module.ExecutorAgent(context=context).run("inspect directory")

    assert result["findings"] == [finding]
    records = [
        json.loads(line)
        for line in (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(records) == 1
    assert records[0]["record_type"] == "pkh_finding"
    assert records[0]["finding"]["dir_path"] == "www"


def test_planner_agent_uses_kb_triage_for_schema_rich_unstructured_findings(monkeypatch, tmp_path):
    planner_module = importlib.import_module("auto_firm_agent.agent_core.firmware.planner_agent")
    baseagent_module = importlib.import_module("auto_firm_agent.agent_core.baseagent")
    captured = {"run_calls": []}

    class FakeKnowledgeBaseAgent:
        def __init__(self, context, system_prompt=None, **kwargs):
            pass

        def run(self, user_input=None):
            captured["run_calls"].append(user_input)
            return "stored"

    monkeypatch.setattr(planner_module, "KnowledgeBaseAgent", FakeKnowledgeBaseAgent)
    monkeypatch.setattr(baseagent_module.BaseAgent, "run", lambda self, user_input=None: (
        "Finding: location www/handler.lua:1, description command handoff, "
        "code_snippet os.execute(cmd), risk_score 7, confidence 6."
    ))

    context = FlexibleContext(
        base_path=tmp_path.as_posix(),
        current_dir=tmp_path.as_posix(),
        output=(tmp_path / "out").as_posix(),
        knowledge_mode="layered",
    )
    agent = planner_module.PlannerAgent(context=context)
    agent.run("inspect file")

    assert len(captured["run_calls"]) == 1
    assert "New analysis results are as follows" in captured["run_calls"][0]


def test_firmhive_blueprint_exposes_kb_query_assistant_tools():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(include_kb=True, max_levels=1, max_iterations_per_agent=3)
    tool_names = _blueprint_tool_names(blueprint)

    assert "QueryFindingsTool" in tool_names
    assert "ListUniqueValuesTool" in tool_names
    assert "StoreFindingsTool" in tool_names


def test_firmhive_blueprint_names_kb_assistant_explicitly():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(
        include_kb=True,
        max_levels=2,
        max_iterations_per_agent=3,
    )

    assert any(
        getattr(tool, "name", None) == "FirmKBMemory"
        for tool in blueprint.tool_configs
    )


def test_file_delegator_prepares_child_context_with_file_scope(tmp_path):
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    target = current / "handler.lua"
    target.write_text("print('x')\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    tool = DeepFileAnalysisAssistant(context=context)
    child = tool._prepare_sub_agent_context(tool._sub_agent_context(), file_name="handler.lua")

    assert child.get("file_path") == target.as_posix()
    assert child.get("file_name") == "handler.lua"
    assert child.get("current_dir") == current.as_posix()


def test_directory_delegator_rejects_cross_scope_directory(tmp_path):
    firmware = tmp_path / "fw"
    current = firmware / "www"
    other = firmware / "etc"
    current.mkdir(parents=True)
    other.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    tool = DeepDirectoryAnalysisAssistant(context=context)

    with pytest.raises(ValueError, match="Access denied"):
        tool._prepare_sub_agent_context(tool._sub_agent_context(), dir_name="../etc")


def test_directory_delegator_skips_current_scope_self_delegation(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    def fail_if_subagent_created(*args, **kwargs):
        raise AssertionError("self-delegation must not create a sub-agent")

    monkeypatch.setattr(assistants_module, "build_agent", fail_if_subagent_created)
    result = json.loads(DeepDirectoryAnalysisAssistant(context=context).execute(dir_name="."))

    assert result["not_delegated"] is True
    assert result["reason"] == "current_scope"
    assert result["target"] == "."


def test_directory_delegator_skips_inventory_only_directory(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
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
                "remaining_unknowns": [],
            }
        },
    )

    def fail_if_subagent_created(*args, **kwargs):
        raise AssertionError("inventory-only directory must not create a sub-agent")

    monkeypatch.setattr(assistants_module, "build_agent", fail_if_subagent_created)
    result = json.loads(DeepDirectoryAnalysisAssistant(context=context).execute(dir_name="docs"))

    assert result["not_delegated"] is True
    assert result["reason"] == "exploration_budget"
    assert result["target"] == "docs"
    assert result["budget_class"] == "inventory_only"
    assert result["risk_score"] == 5


def test_directory_delegator_allows_full_delegate_directory(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    firmware = tmp_path / "fw"
    high = firmware / "www"
    high.mkdir(parents=True)
    created_prompts = []
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        output=(tmp_path / "out").as_posix(),
        runtime_exploration_index={
            "www": {
                "budget_class": "full_delegate",
                "risk_score": 90,
                "reasons": ["web surface", "script asset"],
                "probe_commands": ["file handler.cgi"],
            }
        },
    )

    class FakeSubAgent:
        def run(self, prompt):
            created_prompts.append(prompt)
            return "done"

    monkeypatch.setattr(assistants_module, "build_agent", lambda agent_config, context: FakeSubAgent())
    result = DeepDirectoryAnalysisAssistant(context=context).execute(dir_name="www")

    assert result == "done"
    assert len(created_prompts) == 1


def test_file_delegator_skips_current_file_self_delegation(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    target = current / "handler.lua"
    target.write_text("print('x')\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        file_path=target.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    def fail_if_subagent_created(*args, **kwargs):
        raise AssertionError("self-delegation must not create a sub-agent")

    monkeypatch.setattr(assistants_module, "build_agent", fail_if_subagent_created)
    result = json.loads(DeepFileAnalysisAssistant(context=context).execute(file_name="handler.lua"))

    assert result["not_delegated"] is True
    assert result["reason"] == "current_file"
    assert result["target"] == "handler.lua"


def test_parallel_base_assistant_creates_child_context_with_root_goal_summary(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    created_contexts = []

    class FakeSubAgent:
        def __init__(self, context):
            self.context = context

        def run(self, prompt):
            return {
                "root_goal_summary": self.context.get("root_goal_summary"),
                "task_summary": self.context.get("task_summary"),
                "task_index": self.context.get("task_index"),
                "user_input": self.context.get("user_input"),
                "prompt": prompt,
            }

    def fake_build_agent(agent_config, context):
        created_contexts.append(context)
        return FakeSubAgent(context)

    monkeypatch.setattr(assistants_module, "build_agent", fake_build_agent)
    root_goal = "Analyze firmware for exploitable issues. " + ("x" * 900)
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        user_input=root_goal,
        max_parallel_tasks_per_delegation=2,
    )
    tool = ParallelBaseAssistant(context=context)

    result = json.loads(tool.execute(tasks=["inspect web entrypoints", "inspect init scripts"]))
    results = result["results"]

    assert len(created_contexts) == 2
    assert [item["task"] for item in results] == ["inspect web entrypoints", "inspect init scripts"]
    assert all("error_message" not in item for item in results)
    assert result["delegation_limit"]["requested_task_count"] == 2
    assert result["delegation_limit"]["omitted_task_count"] == 0
    assert all(context.get("root_goal_summary") == root_goal[:800] for context in created_contexts)
    assert [context.get("task_summary") for context in created_contexts] == [
        "inspect web entrypoints",
        "inspect init scripts",
    ]
    assert [context.get("task_index") for context in created_contexts] == [0, 1]
    assert all(context.get("user_input") is None for context in created_contexts)
    assert results[0]["result"]["root_goal_summary"] == root_goal[:800]
    assert results[0]["result"]["task_summary"] == "inspect web entrypoints"
    assert "Root goal summary:" in results[0]["result"]["prompt"]


def test_parallel_base_assistant_reports_omitted_tasks_when_capped(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    executed_prompts = []

    class FakeSubAgent:
        def run(self, prompt):
            executed_prompts.append(prompt)
            return "done"

    monkeypatch.setattr(assistants_module, "build_agent", lambda agent_config, context: FakeSubAgent())
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        max_parallel_tasks_per_delegation=1,
    )
    tool = ParallelBaseAssistant(context=context)

    result = json.loads(tool.execute(tasks=["inspect uhttpd", "inspect handler.lua"]))

    assert len(executed_prompts) == 1
    assert result["results"][0]["task"] == "inspect uhttpd"
    assert result["results"][0]["result"] == "done"
    assert result["delegation_limit"]["accepted_task_count"] == 1
    assert result["delegation_limit"]["omitted_task_count"] == 1
    assert result["delegation_limit"]["omitted_tasks"] == ["inspect handler.lua"]


def test_assistant_contract_equivalence_prompt_and_child_context(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    created: list[tuple[FlexibleContext, str]] = []

    class FakeSubAgent:
        def __init__(self, context):
            self.context = context

        def run(self, prompt):
            created.append((self.context, prompt))
            return "done"

    monkeypatch.setattr(
        assistants_module,
        "build_agent",
        lambda agent_config, context: FakeSubAgent(context),
    )
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        user_input="Inspect the firmware attack surface",
        max_parallel_tasks_per_delegation=1,
    )

    serial_result = BaseAssistant(context=context).execute(task="inspect web handlers")
    parallel_result = json.loads(
        ParallelBaseAssistant(context=context).execute(tasks=["inspect web handlers"])
    )

    assert serial_result == "done"
    assert parallel_result["results"][0]["result"] == "done"
    assert len(created) == 2
    for child_context, prompt in created:
        assert child_context.get("root_goal_summary") == "Inspect the firmware attack surface"
        assert child_context.get("task_summary") == "inspect web handlers"
        assert child_context.get("user_input") is None
        assert "Root goal summary:\nInspect the firmware attack surface" in prompt
        assert "Current specific task:\ninspect web handlers" in prompt
    assert created[0][0].get("task_index") is None
    assert created[1][0].get("task_index") == 0


def test_assistant_contract_equivalence_skip_envelopes(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")

    class SkippingSerialAssistant(BaseAssistant):
        def _delegation_skip_payload(self, **task_details):
            return {"not_delegated": True, "reason": "policy", "target": task_details["task"]}

    class SkippingParallelAssistant(ParallelBaseAssistant):
        def _delegation_skip_payload(self, **task_details):
            return {"not_delegated": True, "reason": "policy", "target": task_details["task"]}

    monkeypatch.setattr(
        assistants_module,
        "build_agent",
        lambda *args, **kwargs: pytest.fail("skipped delegation must not build an agent"),
    )
    context = FlexibleContext(output=tmp_path.as_posix())

    serial = json.loads(SkippingSerialAssistant(context=context).execute(task="inspect target"))
    parallel = json.loads(SkippingParallelAssistant(context=context).execute(tasks=["inspect target"]))

    assert serial == {"not_delegated": True, "reason": "policy", "target": "inspect target"}
    assert parallel["results"] == [{
        "task": "inspect target",
        "not_delegated": serial,
    }]


def test_assistant_contract_equivalence_error_envelopes(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")

    def fail_build(*args, **kwargs):
        raise ValueError("agent construction failed")

    monkeypatch.setattr(assistants_module, "build_agent", fail_build)
    context = FlexibleContext(output=tmp_path.as_posix())

    serial = BaseAssistant(context=context).execute(task="inspect target")
    parallel = json.loads(ParallelBaseAssistant(context=context).execute(tasks=["inspect target"]))

    assert "TaskDelegator failed to execute subtask" in serial
    assert "ValueError - agent construction failed" in serial
    assert parallel["results"][0]["error_message"] == (
        "Error: Parallel subtask #1 of ParallelTaskDelegator failed "
        "(ValueError): agent construction failed"
    )


def test_assistant_contract_equivalence_parallel_truncation_and_order(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")

    class FakeSubAgent:
        def __init__(self, context):
            self.context = context

        def run(self, prompt):
            return self.context.get("task_summary")

    monkeypatch.setattr(
        assistants_module,
        "build_agent",
        lambda agent_config, context: FakeSubAgent(context),
    )
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        max_parallel_tasks_per_delegation=2,
    )

    result = json.loads(
        ParallelBaseAssistant(context=context).execute(tasks=["first", "second", "third"])
    )

    assert result["results"] == [
        {"task": "first", "result": "first"},
        {"task": "second", "result": "second"},
    ]
    assert result["delegation_limit"]["requested_task_count"] == 3
    assert result["delegation_limit"]["accepted_task_count"] == 2
    assert result["delegation_limit"]["omitted_tasks"] == ["third"]


def test_parallel_directory_delegator_marks_self_scope_without_subagent(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    firmware = tmp_path / "fw"
    current = firmware / "www"
    child = current / "cgi-bin"
    child.mkdir(parents=True)
    created_prompts = []
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
        max_parallel_tasks_per_delegation=2,
    )

    class FakeSubAgent:
        def run(self, prompt):
            created_prompts.append(prompt)
            return "done"

    monkeypatch.setattr(assistants_module, "build_agent", lambda agent_config, context: FakeSubAgent())
    result = json.loads(ParallelDeepDirectoryAnalysisDelegator(context=context).execute(dir_names=[".", "cgi-bin"]))

    assert len(created_prompts) == 1
    assert result["results"][0]["task"] == {"dir_name": "."}
    assert result["results"][0]["not_delegated"]["reason"] == "current_scope"
    assert result["results"][1]["task"] == {"dir_name": "cgi-bin"}
    assert result["results"][1]["result"] == "done"
    assert result["delegation_limit"]["accepted_task_count"] == 2


def test_parallel_file_delegator_marks_current_file_without_subagent(monkeypatch, tmp_path):
    assistants_module = importlib.import_module("auto_firm_agent.agent_core.core.assistants")
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    target = current / "handler.lua"
    other = current / "other.lua"
    target.write_text("print('x')\n", encoding="utf-8")
    other.write_text("print('y')\n", encoding="utf-8")
    created_prompts = []
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        file_path=target.as_posix(),
        output=(tmp_path / "out").as_posix(),
        max_parallel_tasks_per_delegation=2,
    )

    class FakeSubAgent:
        def run(self, prompt):
            created_prompts.append(prompt)
            return "done"

    monkeypatch.setattr(assistants_module, "build_agent", lambda agent_config, context: FakeSubAgent())
    result = json.loads(ParallelDeepFileAnalysisDelegator(context=context).execute(file_names=["handler.lua", "other.lua"]))

    assert len(created_prompts) == 1
    assert result["results"][0]["task"] == {"file_name": "handler.lua"}
    assert result["results"][0]["not_delegated"]["reason"] == "current_file"
    assert result["results"][1]["task"] == {"file_name": "other.lua"}
    assert result["results"][1]["result"] == "done"
    assert result["delegation_limit"]["accepted_task_count"] == 2


def test_firmware_delegator_prompts_use_root_goal_summary_when_user_input_is_stripped(tmp_path):
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        root_goal_summary="Analyze firmware attack chains and store evidence-backed findings.",
    )

    file_prompt = DeepFileAnalysisAssistant(context=context)._build_sub_agent_prompt(
        None,
        task="Inspect file",
    )
    parallel_file_prompt = ParallelDeepFileAnalysisDelegator(context=context)._build_sub_agent_prompt(
        None,
        task="Inspect file",
    )
    directory_prompt = DeepDirectoryAnalysisAssistant(context=context)._build_sub_agent_prompt(
        None,
        task="Inspect directory",
    )
    parallel_directory_prompt = ParallelDeepDirectoryAnalysisDelegator(context=context)._build_sub_agent_prompt(
        None,
        task="Inspect directory",
    )
    function_prompt = ParallelFunctionDelegator(context=context)._build_sub_agent_prompt(
        None,
        task="Trace tainted register",
    )

    prompts = [
        file_prompt,
        parallel_file_prompt,
        directory_prompt,
        parallel_directory_prompt,
        function_prompt,
    ]
    assert all("Analyze firmware attack chains" in prompt for prompt in prompts)
    assert all("No user initial request provided" not in prompt for prompt in prompts)


def test_directory_delegator_prompt_includes_deterministic_inventory_hint(tmp_path):
    firmware = tmp_path / "firmware"
    target = firmware / "bin"
    target.mkdir(parents=True)
    (target / "httpd").write_text("ELF-ish", encoding="utf-8")
    (target / "scripts").mkdir()
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        root_goal_summary="Analyze firmware attack chains.",
    )

    prompt = DeepDirectoryAnalysisAssistant(context=context)._build_sub_agent_prompt(
        None,
        task="Inspect bin",
        dir_name="bin",
    )

    assert "Known immediate entries for 'bin'" in prompt
    assert "avoid spending initial turns on simple directory enumeration" in prompt
    assert "[file] httpd" in prompt
    assert "[dir] scripts" in prompt


def test_context_info_tool_reports_runtime_task_summary(tmp_path):
    tool_module = importlib.import_module("auto_firm_agent.agent_core.firmware.tools.context_info")
    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    target = current / "handler.lua"
    target.write_text("print('x')\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        file_path=target.as_posix(),
        task_summary="Trace HTTP input to command sink",
        runtime_inventory_summary="Runtime prescan inventory is already available.\n- top_level_dirs: www",
    )

    result = tool_module.GetContextInfoTool(context).execute()

    assert "- Task: Trace HTTP input to command sink" in result
    assert "- File: handler.lua" in result
    assert "- Directory path relative to firmware root: www" in result
    assert "Current file metadata" in result
    assert "- Relative path: www/handler.lua" in result
    assert "Immediate entries for current directory 'www'" in result
    assert "[file] handler.lua" in result
    assert "Runtime prescan inventory summary" in result
    assert "top_level_dirs: www" in result


def test_context_info_tool_reports_exploration_policy(tmp_path):
    tool_module = importlib.import_module("auto_firm_agent.agent_core.firmware.tools.context_info")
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

    result = tool_module.GetContextInfoTool(context).execute()

    assert "Exploration policy for current directory" in result
    assert "budget_class: cheap_probe" in result
    assert "risk_score: 30" in result
    assert "config asset" in result
    assert 'grep -R "system" .' in result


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
    assert "risk_score: 30" in result
    assert "head -80 config" in result


def test_exploration_policy_adapter_falls_back_to_parent_directory_record(tmp_path):
    from auto_firm_agent.agent_core.firmware.delegator.scope import resolve_scoped_target
    from auto_firm_agent.agent_core.firmware.exploration_policy import exploration_budget_delegation_skip

    firmware = tmp_path / "fw"
    nested = firmware / "docs" / "manuals"
    nested.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        runtime_exploration_index={
            "docs": {
                "budget_class": "inventory_only",
                "risk_score": 5,
                "reasons": ["plain files only"],
                "probe_commands": [],
            }
        },
    )

    target = resolve_scoped_target(context, "docs/manuals", target_kind="directory")
    result = exploration_budget_delegation_skip(context, "docs/manuals", target)

    assert result is not None
    assert result["not_delegated"] is True
    assert result["reason"] == "exploration_budget"
    assert result["scope"] == "docs/manuals"
    assert result["policy_path"] == "docs"
    assert result["budget_class"] == "inventory_only"


def test_child_context_inherits_runtime_inventory_summary(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        runtime_inventory_summary="Runtime prescan inventory is already available.",
    )

    child = context.child_context(task_summary="Inspect bin")

    assert child.get("runtime_inventory_summary") == "Runtime prescan inventory is already available."


def test_child_context_inherits_runtime_exploration_index(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    exploration_index = {"www": {"budget_class": "llm_triage", "risk_score": 65}}
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=firmware.as_posix(),
        runtime_exploration_index=exploration_index,
    )

    child = context.child_context(task_summary="Inspect www")

    assert child.get("runtime_exploration_index") == exploration_index


def test_delegator_scope_helper_applies_file_scope(tmp_path):
    from auto_firm_agent.agent_core.firmware.delegator.scope import apply_file_scope, resolve_scoped_target

    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    target = current / "handler.lua"
    target.write_text("print('x')\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )
    child = FlexibleContext(output=(tmp_path / "out").as_posix())

    scoped = resolve_scoped_target(context, "handler.lua", target_kind="file")
    result = apply_file_scope(child, scoped)

    assert result.get("file_path") == target.as_posix()
    assert result.get("file_name") == "handler.lua"
    assert result.get("current_dir") == current.as_posix()


def test_delegator_scope_helper_applies_directory_scope_and_clears_file(tmp_path):
    from auto_firm_agent.agent_core.firmware.delegator.scope import apply_directory_scope, resolve_scoped_target

    firmware = tmp_path / "fw"
    current = firmware / "www"
    target = current / "lua"
    target.mkdir(parents=True)
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )
    child = FlexibleContext(file_path=(current / "old.lua").as_posix())

    scoped = resolve_scoped_target(context, "lua", target_kind="directory")
    result = apply_directory_scope(child, scoped)

    assert result.get("current_dir") == target.as_posix()
    assert result.get("file_path") is None


def test_delegator_scope_helper_rejects_root_relative_path_outside_current_scope(tmp_path):
    from auto_firm_agent.agent_core.firmware.delegator.scope import resolve_scoped_target

    firmware = tmp_path / "fw"
    current = firmware / "www"
    other = firmware / "etc"
    current.mkdir(parents=True)
    other.mkdir(parents=True)
    (other / "passwd").write_text("root:x\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    with pytest.raises(ValueError, match="Access denied"):
        resolve_scoped_target(context, "etc/passwd", target_kind="file")


def test_delegator_scope_helper_rejects_path_escaping_firmware_root(tmp_path):
    from auto_firm_agent.agent_core.firmware.delegator.scope import resolve_scoped_target

    firmware = tmp_path / "fw"
    current = firmware / "www"
    current.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    context = FlexibleContext(
        base_path=firmware.as_posix(),
        current_dir=current.as_posix(),
        output=(tmp_path / "out").as_posix(),
    )

    with pytest.raises(ValueError, match="outside the firmware root"):
        resolve_scoped_target(context, "../../outside.txt", target_kind="file")


def test_firmhive_kb_query_tool_returns_related_layered_records(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '\n'.join([
            '{"record_type":"firmware_structure","runtime_stack":["uhttpd","luci"],"interesting_assets":["www/cgi-bin/luci","etc/init.d/uhttpd"]}',
            '{"record_type":"external_entry","id":"entry-luci","kind":"luci_cgi","asset":"www/cgi-bin/luci","handler":"luci.sgi.cgi.run","evidence":["#!/usr/bin/lua"]}',
            '{"record_type":"protocol_fact","id":"proto-http","protocol":"http","endpoint":"www/cgi-bin/luci","evidence":["uhttpd"]}',
            '{"record_type":"connectivity_fact","id":"connect-uhttpd-luci","source":"etc/init.d/uhttpd","target":"www/cgi-bin/luci","relation":"dispatches_cgi","evidence":["cgi"]}',
            '{"record_type":"handoff_fact","id":"handoff-luci","source":"www/cgi-bin/luci","target":"luci.dispatcher","channel":"lua_require","evidence":["require luci.sgi.cgi"]}',
            '{"record_type":"dataflow_fact","id":"flow-luci","source":{"file":"www/cgi-bin/luci"},"sink":{"file":"luci.dispatcher","operation":"dispatch"},"evidence":["dispatch"]}',
            '{"record_type":"vulnerability_point","id":"vp-luci","kind":"command_injection","path_hypothesis":"LuCI input reaches dispatcher sink","source_refs":["entry-luci"],"sink_refs":["flow-luci"],"evidence":["dispatch"]}',
            '{"record_type":"confirmed_finding","id":"confirmed-luci","title":"Confirmed LuCI command injection","asset":"www/cgi-bin/luci","evidence":["verified"]}',
            '{"record_type":"vulnerability_effect","id":"effect-luci","finding_id":"confirmed-luci","effect":"command execution","evidence":["verified"],"confidence":"high"}',
            '{"record_type":"agent_observation","kind":"pretool_result","raw_knowledge":[{"path":"www/cgi-bin/luci","reason":"Lua CGI entry"}]}',
        ]) + '\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: output.as_posix() if key == "output" else default})()

    result = QueryFindingsTool(context).execute("file_path", "www/cgi-bin/luci", exposure="full")

    assert result["query_agent"] == "FirmKbQueryAgent"
    assert result["payload"]["firmware_structure"]["runtime_stack"] == ["uhttpd", "luci"]
    assert result["payload"]["external_entries"][0]["id"] == "entry-luci"
    assert result["payload"]["protocol_facts"][0]["id"] == "proto-http"
    assert result["payload"]["connectivity_facts"][0]["id"] == "connect-uhttpd-luci"
    assert result["payload"]["handoff_facts"][0]["id"] == "handoff-luci"
    assert result["payload"]["dataflow_facts"][0]["id"] == "flow-luci"
    assert result["payload"]["vulnerability_points"][0]["id"] == "vp-luci"
    assert result["payload"]["confirmed_findings"][0]["id"] == "confirmed-luci"
    assert result["payload"]["vulnerability_effects"][0]["id"] == "effect-luci"
    assert result["payload"]["agent_observations"][0]["kind"] == "pretool_result"


def test_firmhive_kb_query_tool_derives_layers_from_raw_finding_records(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '\n'.join([
            '{"name":"uci-injection-openvpn-cmd-exec","location":"etc/init.d/openvpn:42","description":"UCI option reaches OpenVPN script command execution","link_identifiers":["/etc/config/openvpn","etc/init.d/openvpn","system"],"code_snippet":"system($script)","notes":"config-to-service handoff from /etc/config/openvpn to init.d/openvpn enables command execution","file_path":"etc/init.d/openvpn","agent_id":"agent-1"}',
            '{"name":"luci-openvpn-entry","location":"usr/lib/lua/luci/controller/openvpn.lua:10","description":"LuCI controller writes OpenVPN UCI config","link_identifiers":["/etc/config/openvpn","uci"],"code_snippet":"uci:set(openvpn, name, key, value)","notes":"LuCI HTTP input updates /etc/config/openvpn before service restart","file_path":"usr/lib/lua/luci/controller/openvpn.lua","agent_id":"agent-2"}',
        ]) + '\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: output.as_posix() if key == "output" else default})()

    result = QueryFindingsTool(context).execute("file_path", "etc/init.d/openvpn", exposure="full")
    payload = result["payload"]

    assert payload["handoff_facts"]
    assert payload["dataflow_facts"]
    assert payload["vulnerability_effects"]
    assert payload["agent_observations"]
    assert payload["handoff_facts"][0]["source"] == "/etc/config/openvpn"
    assert payload["handoff_facts"][0]["target"] == "etc/init.d/openvpn"


def test_firmhive_kb_query_tool_defaults_to_compact_evidence_exposure(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '{"name":"apply-command-injection","location":"www/apply.cgi:12","description":"QUERY_STRING reaches a shell sink","link_identifiers":["www/apply.cgi","system"],"code_snippet":"system(user_input)","notes":"raw exploit notes","file_path":"www/apply.cgi","agent_id":"agent-1"}\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: output.as_posix() if key == "output" else default})()

    result = QueryFindingsTool(context).execute("file_path", "www/apply.cgi")

    assert result["payload"]["agent_observations"] == []
    assert result["payload"]["matching_records"][0]["finding_id"] == "apply-command-injection"
    assert "code_snippet" not in result["payload"]["matching_records"][0]
    assert "notes" not in result["payload"]["matching_records"][0]


def test_firmhive_kb_query_cache_refreshes_when_kb_file_changes(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    kb_file = output / "knowledge_base.jsonl"
    kb_file.write_text("", encoding="utf-8")
    context = FlexibleContext(output=output.as_posix())
    tool = QueryFindingsTool(context)

    first = tool.execute("file_path", "www/apply.cgi")
    kb_file.write_text(
        '{"name":"apply-command-injection","location":"www/apply.cgi:12","description":"QUERY_STRING reaches a shell sink","link_identifiers":["www/apply.cgi","system"],"file_path":"www/apply.cgi","risk_score":8}\n',
        encoding="utf-8",
    )
    second = tool.execute("file_path", "www/apply.cgi")

    assert first["matched_count"] == 0
    assert second["matched_count"] == 1
    assert second.get("cached") is None
    assert second["payload"]["matching_records"][0]["finding_id"] == "apply-command-injection"


def test_firmhive_kb_list_tool_loads_existing_records(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '{"file_path":"www/apply.cgi","link_identifiers":["QUERY_STRING","system"],"notes":"command sink"}\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: output.as_posix() if key == "output" else default})()

    assert ListUniqueValuesTool(context).execute("link_identifiers")["values"] == ["QUERY_STRING", "system"]


def _blueprint_tool_entries(config) -> list[str]:
    names: list[str] = []
    pending = [config]
    while pending:
        current = pending.pop()
        for tool in current.tool_configs:
            if isinstance(tool, AssistantToolConfig):
                names.append(tool.assistant_class.__name__)
                pending.append(tool.sub_agent_config)
                continue
            names.append(tool.__name__ if isinstance(tool, type) else tool.__class__.__name__)
    return names


def _blueprint_tool_names(config) -> set[str]:
    return set(_blueprint_tool_entries(config))


def _assistant_configs(config, assistant_class) -> list[AssistantToolConfig]:
    return [
        tool
        for tool in config.tool_configs
        if isinstance(tool, AssistantToolConfig) and tool.assistant_class is assistant_class
    ]


def _plain_tool_names(config) -> set[str]:
    return {
        tool.__name__ if isinstance(tool, type) else tool.__class__.__name__
        for tool in config.tool_configs
        if not isinstance(tool, AssistantToolConfig)
    }


def _blueprint_system_prompts(config) -> list[str]:
    prompts = [config.system_prompt]
    for tool in config.tool_configs:
        if isinstance(tool, AssistantToolConfig):
            prompts.extend(_blueprint_system_prompts(tool.sub_agent_config))
    return prompts


class FakeFirmHiveTool:
    name = "fake_firmhive_tool"
    description = "test tool"
    parameters = {"type": "object", "properties": {}, "required": []}

    def execute(self, **kwargs):
        return "ok"



def test_firmhive_blueprint_includes_injected_worker_tools_in_file_analysis_only():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=1,
        max_iterations_per_agent=3,
        extra_worker_tools=[FakeFirmHiveTool()],
    )
    root_tools = _plain_tool_names(blueprint)
    file_configs = [
        assistant.sub_agent_config
        for assistant in _assistant_configs(blueprint, DeepFileAnalysisAssistant)
        + _assistant_configs(blueprint, ParallelDeepFileAnalysisDelegator)
    ]
    directory_configs = [
        assistant.sub_agent_config
        for assistant in _assistant_configs(blueprint, DeepDirectoryAnalysisAssistant)
        + _assistant_configs(blueprint, ParallelDeepDirectoryAnalysisDelegator)
    ]

    assert "FakeFirmHiveTool" not in root_tools
    assert file_configs
    assert all("FakeFirmHiveTool" not in _plain_tool_names(config) for config in file_configs)
    assert all(
        "FakeFirmHiveTool" in _plain_tool_names(assistant.sub_agent_config)
        for config in file_configs
        for assistant in _assistant_configs(config, BaseAssistant) + _assistant_configs(config, ParallelBaseAssistant)
    )
    assert all("FakeFirmHiveTool" not in _plain_tool_names(config) for config in directory_configs)
    assert "Radare2Tool" not in _blueprint_tool_names(blueprint)
    assert "Radare2FileTargetTool" not in _blueprint_tool_names(blueprint)

def test_firmhive_llm_client_skips_config_ini_lookup_when_overrides_are_supplied(capsys):
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")

    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
    })

    output = capsys.readouterr().out
    assert "config.ini" not in output
    assert client.active_text_provider == "openai"
    assert client.llm_overrides["model"] == "test-model"


def test_firmhive_llm_client_creates_independent_instances():
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")

    first = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
    })
    second = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
    })

    assert first is not second
    assert first.callbacks is not second.callbacks
    assert first._provider_cache is not second._provider_cache


def test_firmhive_llm_client_config_helper_resolves_overrides_without_config_lookup(capsys):
    llmclient_config = importlib.import_module("auto_firm_agent.agent_core.llm.config")

    config, active_text_provider, active_vision_provider = llmclient_config.resolve_llm_client_config(
        config_path="missing.ini",
        llm_overrides={"model": "override-model"},
    )

    output = capsys.readouterr().out
    assert "config.ini" not in output
    assert config.sections() == []
    assert active_text_provider == "openai"
    assert active_vision_provider == "openai"


def test_firmhive_llm_provider_config_prefers_openai_overrides(monkeypatch):
    llmclient_config = importlib.import_module("auto_firm_agent.agent_core.llm.config")
    config = llmclient_config.configparser.ConfigParser()
    config["openai"] = {
        "api_key": "config-key",
        "model": "config-model",
        "base_url": "https://config.invalid/v1",
        "org_id": "org-from-config",
        "temperature": "0.7",
    }
    monkeypatch.setenv("OPENAI_API_KEY", "env-key")

    provider = llmclient_config.resolve_provider_config(
        config,
        provider_name="openai",
        llm_overrides={
            "api_key": "override-key",
            "model": "override-model",
            "base_url": "https://override.invalid/v1",
            "temperature": 0.2,
        },
    )

    assert provider == {
        "api_key": "override-key",
        "model": "override-model",
        "base_url": "https://override.invalid/v1",
        "org_id": "org-from-config",
        "temperature": 0.2,
        "provider_name": "openai",
    }


def test_firmhive_llm_request_provider_preserves_existing_mode_selection():
    llmclient_config = importlib.import_module("auto_firm_agent.agent_core.llm.config")
    text_provider = "text-model"
    vision_provider = "vision-model"
    image_messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "inspect this"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,abc"}},
            ],
        }
    ]

    assert llmclient_config.resolve_request_provider(
        [{"role": "user", "content": "hello"}],
        mode="image",
        active_text_provider=text_provider,
        active_vision_provider=vision_provider,
    ) == ("image", vision_provider)
    assert llmclient_config.resolve_request_provider(
        [{"role": "user", "content": "hello"}],
        mode="text",
        active_text_provider=text_provider,
        active_vision_provider=vision_provider,
    ) == ("text", text_provider)
    assert llmclient_config.resolve_request_provider(
        image_messages,
        mode="invalid",
        active_text_provider=text_provider,
        active_vision_provider=vision_provider,
    ) == ("vl", text_provider)


def test_firmhive_llm_client_writes_token_usage_log(tmp_path):
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")

    class FakeCompletions:
        def create(self, **kwargs):
            return type("Response", (), {
                "usage": type("Usage", (), {
                    "prompt_tokens": 3,
                    "completion_tokens": 4,
                    "total_tokens": 7,
                })(),
                "choices": [
                    type("Choice", (), {
                        "message": type("Message", (), {"content": "ok"})(),
                    })(),
                ],
            })()

    fake_client = type("FakeClient", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = FakeCompletions()

    token_usage_path = tmp_path / "configured" / "usage.jsonl"
    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "token_usage_path": token_usage_path.as_posix(),
        "token_run_id": "fw-001/auto/full",
    })
    client._load_provider = lambda provider_name: {
        "client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }

    client.invoke([{"role": "user", "content": "hello"}], output_dir=tmp_path.as_posix())

    records = token_usage_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(records[0])
    assert len(records) == 1
    assert {
        key: record[key]
        for key in ("prompt_tokens", "completion_tokens", "total_tokens", "run_id")
    } == {
        "prompt_tokens": 3,
        "completion_tokens": 4,
        "total_tokens": 7,
        "run_id": "fw-001/auto/full",
    }
    assert record["event"] == "llm_call"
    assert record["provider"] == "openai"
    assert record["model"] == "test-model"
    assert record["seed"] == 42
    assert record["status"] == "success"
    assert record["attempts"] == 1
    assert record["retries"] == 0
    assert record["cached_tokens"] == 0
    assert record["reasoning_tokens"] == 0
    assert record["latency_seconds"] >= 0


def test_firmhive_llm_client_records_retry_count(tmp_path, monkeypatch):
    import httpx
    import openai

    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")

    class FakeCompletions:
        calls = 0

        def create(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise openai.APIConnectionError(request=httpx.Request("POST", "https://example.invalid/v1"))
            return type("Response", (), {
                "usage": type("Usage", (), {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                })(),
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})(),
                })()],
            })()

    fake_client = type("FakeClient", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = FakeCompletions()
    token_usage_path = tmp_path / "usage.jsonl"
    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "token_usage_path": token_usage_path.as_posix(),
    })
    client._load_provider = lambda provider_name: {
        "client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }
    monkeypatch.setattr(llmclient.time, "sleep", lambda seconds: None)

    client.invoke([{"role": "user", "content": "hello"}])

    record = json.loads(token_usage_path.read_text(encoding="utf-8"))
    assert record["status"] == "success"
    assert record["attempts"] == 2
    assert record["retries"] == 1


def test_firmhive_llm_client_records_failed_calls(tmp_path):
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")

    class FailingCompletions:
        def create(self, **kwargs):
            raise ValueError("invalid response")

    fake_client = type("FakeClient", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = FailingCompletions()
    token_usage_path = tmp_path / "usage.jsonl"
    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "token_usage_path": token_usage_path.as_posix(),
    })
    client._load_provider = lambda provider_name: {
        "client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }

    with pytest.raises(ValueError, match="invalid response"):
        client.invoke([{"role": "user", "content": "hello"}])

    record = json.loads(token_usage_path.read_text(encoding="utf-8"))
    assert record["status"] == "error"
    assert record["error_type"] == "ValueError"
    assert record["attempts"] == 1
    assert record["total_tokens"] == 0


def test_firmhive_llm_client_applies_configured_request_timeout():
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")
    seen: dict[str, object] = {}

    class FakeCompletions:
        def create(self, **kwargs):
            seen.update(kwargs)
            return type("Response", (), {
                "usage": type("Usage", (), {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                })(),
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})(),
                })()],
            })()

    fake_client = type("FakeClient", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = FakeCompletions()
    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "seed": 7,
        "timeout_seconds": 7,
    })
    client._load_provider = lambda provider_name: {
        "client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }

    client.invoke([{"role": "user", "content": "hello"}])

    assert seen["timeout"] == 7
    assert seen["seed"] == 7


def test_firmhive_async_llm_client_applies_configured_request_timeout():
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")
    seen: dict[str, object] = {}

    class FakeCompletions:
        async def create(self, **kwargs):
            seen.update(kwargs)
            return type("Response", (), {
                "usage": type("Usage", (), {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                })(),
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})(),
                })()],
            })()

    fake_client = type("FakeClient", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = FakeCompletions()
    client = llmclient.LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "seed": 9,
        "timeout_seconds": 9,
    })
    client._load_provider = lambda provider_name: {
        "async_client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }

    asyncio.run(client.ainvoke([{"role": "user", "content": "hello"}]))

    assert seen["timeout"] == 9
    assert seen["seed"] == 9


def test_firmhive_llm_token_usage_helper_appends_jsonl(tmp_path):
    llmclient_logging = importlib.import_module("auto_firm_agent.agent_core.llm.logging")
    usage = {
        "prompt_tokens": 5,
        "completion_tokens": 6,
        "total_tokens": 11,
    }

    token_usage_path = tmp_path / "usage.jsonl"
    llmclient_logging.append_token_usage_log(token_usage_path, usage, "run-1")
    llmclient_logging.append_token_usage_log(token_usage_path, usage, "run-1")

    records = token_usage_path.read_text(encoding="utf-8").splitlines()
    expected = {**usage, "run_id": "run-1"}
    assert [json.loads(line) for line in records] == [expected, expected]


def test_firmhive_llm_token_usage_helper_serializes_concurrent_writers(tmp_path, monkeypatch):
    llmclient_logging = importlib.import_module("auto_firm_agent.agent_core.llm.logging")
    counter_lock = threading.Lock()
    active_writers = 0
    max_active_writers = 0

    class DetectingHandle:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def write(self, value):
            nonlocal active_writers, max_active_writers
            with counter_lock:
                active_writers += 1
                max_active_writers = max(max_active_writers, active_writers)
            time.sleep(0.01)
            with counter_lock:
                active_writers -= 1
            return len(value)

    monkeypatch.setattr(Path, "open", lambda self, *args, **kwargs: DetectingHandle())
    token_usage_path = tmp_path / "usage.jsonl"
    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [
            executor.submit(
                llmclient_logging.append_token_usage_log,
                token_usage_path,
                {"total_tokens": index},
                f"run-{index}",
            )
            for index in range(8)
        ]
        for future in futures:
            future.result()

    assert max_active_writers == 1


def test_firmhive_llm_token_usage_logging_helper_is_optional_and_warns(tmp_path, monkeypatch, capsys):
    llmclient_logging = importlib.import_module("auto_firm_agent.agent_core.llm.logging")
    usage = {
        "prompt_tokens": 5,
        "completion_tokens": 6,
        "total_tokens": 11,
    }

    llmclient_logging.log_token_usage_if_enabled(None, usage)
    assert not (tmp_path / "token_usage.jsonl").exists()

    def raise_write_error(token_usage_path, usage, run_id=""):
        raise RuntimeError("disk full")

    monkeypatch.setattr(llmclient_logging, "append_token_usage_log", raise_write_error)
    llmclient_logging.log_token_usage_if_enabled(tmp_path.as_posix(), usage)

    output = capsys.readouterr().out
    assert f"Failed to log token usage to {tmp_path.as_posix()}" in output
    assert "disk full" in output


def test_firmhive_llm_callback_helpers_ignore_callback_failures():
    llmclient_logging = importlib.import_module("auto_firm_agent.agent_core.llm.logging")
    events = []

    class RaisingCallback:
        def on_llm_start(self, serialized, messages):
            raise RuntimeError("start failed")

        def on_llm_end(self, response):
            raise RuntimeError("end failed")

    class RecordingCallback:
        def on_llm_start(self, serialized, messages):
            events.append(("start", serialized, messages))

        def on_llm_end(self, response):
            events.append(("end", response))

    callbacks = [RaisingCallback(), RecordingCallback()]
    messages = [{"role": "user", "content": "hello"}]
    result = {
        "content": "ok",
        "usage": {
            "prompt_tokens": 1,
            "completion_tokens": 2,
            "total_tokens": 3,
        },
    }

    llmclient_logging.notify_llm_start(callbacks, "openai", messages)
    llmclient_logging.notify_llm_end(callbacks, "gpt-test", result)

    assert events == [
        ("start", {"name": "openai"}, ["hello"]),
        ("end", {
            "llm_output": {
                "token_usage": result["usage"],
                "model_name": "gpt-test",
            },
            "generations": [[{"text": "ok"}]],
        }),
    ]


def test_firmhive_llm_new_token_helper_propagates_callback_failures():
    llmclient_logging = importlib.import_module("auto_firm_agent.agent_core.llm.logging")
    events = []

    class RecordingCallback:
        def on_llm_new_token(self, token):
            events.append(token)

    class RaisingCallback:
        def on_llm_new_token(self, token):
            raise RuntimeError("token failed")

    llmclient_logging.notify_llm_new_token([RecordingCallback()], "abc")
    with pytest.raises(RuntimeError, match="token failed"):
        llmclient_logging.notify_llm_new_token([RecordingCallback(), RaisingCallback()], "def")

    assert events == ["abc", "def"]


def test_firmhive_default_callback_tracks_and_resets_token_usage():
    llmclient_callbacks = importlib.import_module("auto_firm_agent.agent_core.llm.callbacks")
    callback = llmclient_callbacks.DefaultCallback()

    callback.on_llm_start({}, [])
    assert callback.start_time is not None
    callback.on_llm_end({"llm_output": {"token_usage": {"total_tokens": 12}}})
    callback.on_llm_end({"llm_output": {"token_usage": {"total_tokens": 5}}})

    assert callback.total_tokens == 17
    callback.reset_stats()
    assert callback.total_tokens == 0


def test_firmhive_llm_response_helper_uses_zero_usage_fallback():
    llmclient_response = importlib.import_module("auto_firm_agent.agent_core.llm.response")
    messages = [{"role": "user", "content": "hello"}]
    response = type("Response", (), {
        "choices": [
            type("Choice", (), {
                "message": type("Message", (), {"content": "ok"})(),
            })(),
        ],
    })()

    result = llmclient_response.build_chat_completion_result(response, messages)

    assert result == {
        "content": "ok",
        "usage": {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cached_tokens": 0,
            "reasoning_tokens": 0,
        },
        "prompt_messages": messages,
    }


def test_firmhive_llm_stream_response_helper_uses_zero_usage():
    llmclient_response = importlib.import_module("auto_firm_agent.agent_core.llm.response")
    messages = [{"role": "user", "content": "hello"}]

    result = llmclient_response.build_stream_completion_result("chunked", messages)

    assert result == {
        "content": "chunked",
        "usage": {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cached_tokens": 0,
            "reasoning_tokens": 0,
        },
        "prompt_messages": messages,
    }


def test_firmhive_llm_request_kwargs_helper_preserves_request_defaults():
    llmclient_response = importlib.import_module("auto_firm_agent.agent_core.llm.response")
    messages = [{"role": "user", "content": "hello"}]

    assert llmclient_response.build_chat_request_kwargs(
        model="test-model",
        messages=messages,
        temperature=0.25,
        stream=True,
        timeout=30,
    ) == {
        "model": "test-model",
        "messages": messages,
        "temperature": 0.25,
        "stream": True,
        "timeout": 30,
        "seed": 42,
    }

    assert llmclient_response.build_chat_request_kwargs(
        model="test-model",
        messages=messages,
        temperature=0,
        stream=False,
        timeout=30,
        seed=7,
    )["seed"] == 7


def test_firmhive_llm_request_kwargs_helper_controls_reasoning_and_json_mode():
    llmclient_response = importlib.import_module("auto_firm_agent.agent_core.llm.response")
    messages = [{"role": "user", "content": "Return JSON."}]

    kwargs = llmclient_response.build_chat_request_kwargs(
        model="test-model",
        messages=messages,
        temperature=0,
        stream=False,
        timeout=30,
        reasoning_enabled=False,
        structured_output_enabled=True,
    )

    assert kwargs["extra_body"] == {"thinking": {"type": "disabled"}}
    assert kwargs["response_format"] == {"type": "json_object"}


def test_firmhive_llm_request_cache_key_includes_request_options():
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")
    client = llmclient.LLMClient(llm_overrides={
        "model": "test-model",
        "reasoning_enabled": False,
        "structured_output_enabled": True,
    })

    key = client._request_cache_key(
        provider="openai",
        model="test-model",
        temperature=0,
        seed=42,
        stream=False,
        mode="text",
        messages=[],
    )

    assert key["request_options"] == {
        "reasoning_enabled": False,
        "structured_output_enabled": True,
    }


def test_firmhive_llm_request_cache_key_preserves_default_requests():
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")
    client = llmclient.LLMClient(llm_overrides={"model": "test-model"})

    key = client._request_cache_key(
        provider="openai",
        model="test-model",
        temperature=0,
        seed=42,
        stream=False,
        mode="text",
        messages=[],
    )

    assert key["request_options"] == {}


def test_firmhive_llm_client_warns_when_no_overrides_and_no_config_ini(tmp_path, monkeypatch, capsys):
    llmclient = importlib.import_module("auto_firm_agent.agent_core.llmclient")
    llmclient_config = importlib.import_module("auto_firm_agent.agent_core.llm.config")
    missing_config = tmp_path / "missing.ini"
    monkeypatch.setattr(llmclient_config.pathlib.Path, "is_file", lambda self: False)

    llmclient.LLMClient(config_path=missing_config.as_posix())

    output = capsys.readouterr().out
    assert "Could not find" in output
    assert missing_config.name in output

    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    disabled_blueprint = blueprint_module.create_firmware_analysis_blueprint(max_levels=1, max_iterations_per_agent=3)
    enabled_blueprint = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=1,
        max_iterations_per_agent=3,
        include_agent_tree=True,
    )

    assert "QueryAgentTreeTool" not in _blueprint_tool_names(disabled_blueprint)
    assert "QueryAgentTreeTool" in _blueprint_tool_names(enabled_blueprint)


def test_firmhive_agent_tree_tool_returns_current_parent_and_children(tmp_path):
    agent_tree = tmp_path / "agent_tree.jsonl"
    agent_tree.write_text(
        '\n'.join([
            '{"agent_id":"root","agent_name":"Root","parent_agent_id":null,"focus":{"current_dir":"/fw"}}',
            '{"agent_id":"child","agent_name":"Child","parent_agent_id":"root","focus":{"file_path":"/fw/www/cgi-bin/luci"}}',
        ]) + '\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "agent_tree_enabled": True,
        "agent_tree_path": agent_tree.as_posix(),
        "agent_id": "root",
    }.get(key, default)})()
    tool_module = importlib.import_module("auto_firm_agent.agent_core.firmware.tools.agent_tree")

    result = tool_module.QueryAgentTreeTool(context).execute()

    assert result["enabled"] is True
    assert result["current_agent"]["agent_id"] == "root"
    assert result["children"][0]["agent_id"] == "child"
    assert result["agent_count"] == 2
    assert "agents" not in result

    full_result = tool_module.QueryAgentTreeTool(context).execute(include_agents=True, max_agents=1)

    assert full_result["agents"][0]["agent_id"] == "root"
    assert full_result["agents_truncated"] is True


def test_firmhive_kb_store_writes_unified_layered_records(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "etc/init.d/openvpn").as_posix(),
        "agent_id": "agent-1",
        "agent_name": "DeepFileAnalysisAssistant_sub_agent",
        "parent_agent_id": "root",
        "agent_log_dir": (output / "agent_logs").as_posix(),
    }.get(key, default)})()

    result = StoreFindingsTool(context).execute([{
        "name": "uci-injection-openvpn-cmd-exec",
        "location": "etc/init.d/openvpn:42",
        "description": "UCI option reaches OpenVPN script command execution",
        "link_identifiers": ["/etc/config/openvpn", "etc/init.d/openvpn", "system"],
        "code_snippet": "system($script)",
        "notes": "config-to-service handoff from /etc/config/openvpn to init.d/openvpn before service restart enables command execution",
        "risk_score": 8,
        "confidence": 8,
    }])
    records = [json.loads(line) for line in (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()]

    assert result["status"] == "success"
    assert {record["record_type"] for record in records} >= {"agent_observation", "handoff_fact", "dataflow_fact", "vulnerability_effect"}
    assert all(record["agent_id"] == "agent-1" for record in records)
    assert all(record["source_finding_id"] == "uci-injection-openvpn-cmd-exec" for record in records)
    assert any(record.get("file_path") == "etc/init.d/openvpn" for record in records)
    assert any(record.get("source") == "/etc/config/openvpn" and record.get("target") == "etc/init.d/openvpn" for record in records)


def test_firmhive_kb_store_skips_duplicate_record_ids(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "etc/init.d/openvpn").as_posix(),
        "agent_id": "agent-1",
    }.get(key, default)})()
    finding = {
        "candidate_id": "candidate-fixed",
        "name": "uci-injection-openvpn-cmd-exec",
        "location": "etc/init.d/openvpn:42",
        "description": "UCI option reaches OpenVPN script command execution",
        "risk_score": 8,
    }

    first = StoreFindingsTool(context).execute([finding])
    lines_before = (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()
    second = StoreFindingsTool(context).execute([{**finding, "source_finding_id": "duplicate-agent-copy"}])
    lines_after = (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()

    assert first["status"] == "success"
    assert second["status"] == "info"
    assert second["stored_count"] == 0
    assert lines_after == lines_before


def test_firmhive_kb_store_records_are_queryable_through_unified_layers(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "etc/init.d/openvpn").as_posix(),
        "agent_id": "agent-1",
    }.get(key, default)})()
    StoreFindingsTool(context).execute([{
        "name": "uci-injection-openvpn-cmd-exec",
        "location": "etc/init.d/openvpn:42",
        "description": "UCI option reaches OpenVPN script command execution",
        "link_identifiers": ["/etc/config/openvpn", "etc/init.d/openvpn", "system"],
        "code_snippet": "system($script)",
        "notes": "config-to-service handoff from /etc/config/openvpn to init.d/openvpn before service restart enables command execution",
        "risk_score": 8,
        "confidence": 8,
    }])

    result = QueryFindingsTool(context).execute("file_path", "etc/init.d/openvpn")

    assert result["matched_count"] >= 1
    assert result["payload"]["handoff_facts"][0]["source"] == "/etc/config/openvpn"
    assert result["payload"]["dataflow_facts"][0]["sink"]["file"] == "etc/init.d/openvpn"


def test_firmhive_kb_query_matches_nested_layered_finding_identifiers(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "etc/init.d/openvpn").as_posix(),
        "agent_id": "agent-1",
    }.get(key, default)})()
    StoreFindingsTool(context).execute([{
        "name": "uci-injection-openvpn-cmd-exec",
        "location": "etc/init.d/openvpn:42",
        "description": "UCI option reaches OpenVPN script command execution",
        "link_identifiers": ["/etc/config/openvpn", "etc/init.d/openvpn", "system"],
        "code_snippet": "system($script)",
        "notes": "config-to-service handoff from /etc/config/openvpn to init.d/openvpn before service restart enables command execution",
        "risk_score": 8,
        "confidence": 8,
    }])

    by_identifier = QueryFindingsTool(context).execute("link_identifiers", "/etc/config/openvpn")
    by_notes = QueryFindingsTool(context).execute("notes", "service restart")
    values = ListUniqueValuesTool(context).execute("link_identifiers")["values"]

    assert by_identifier["matched_count"] >= 1
    assert by_identifier["payload"]["matching_records"]
    assert by_identifier["payload"]["handoff_facts"][0]["source"] == "/etc/config/openvpn"
    assert by_notes["matched_count"] >= 1
    assert "/etc/config/openvpn" in values
    assert "system" in values


def test_firmhive_kb_store_adds_agent_provenance(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "www/apply.cgi").as_posix(),
        "agent_id": "agent-1",
        "agent_name": "DeepFileAnalysisAssistant_sub_agent",
        "parent_agent_id": "root",
        "agent_log_dir": (output / "agent_logs").as_posix(),
    }.get(key, default)})()

    result = StoreFindingsTool(context).execute([{"id": "finding-1", "description": "test"}])
    stored = (output / "knowledge_base.jsonl").read_text(encoding="utf-8")

    assert result["status"] == "success"
    assert '"agent_id": "agent-1"' in stored
    assert '"agent_name": "DeepFileAnalysisAssistant_sub_agent"' in stored
    assert '"parent_agent_id": "root"' in stored


def test_firmhive_kb_store_skips_records_when_knowledge_mode_is_none(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "www/apply.cgi").as_posix(),
        "knowledge_mode": "none",
    }.get(key, default)})()

    result = StoreFindingsTool(context).execute([{"id": "finding-1", "description": "test"}])

    assert result["status"] == "info"
    assert not (output / "knowledge_base.jsonl").exists()


def test_firmhive_kb_store_writes_flat_observation_records_when_knowledge_mode_is_flat(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "base_path": tmp_path.as_posix(),
        "file_path": (tmp_path / "www/apply.cgi").as_posix(),
        "agent_id": "agent-1",
        "knowledge_mode": "flat",
    }.get(key, default)})()

    result = StoreFindingsTool(context).execute([{
        "id": "finding-1",
        "description": "QUERY_STRING reaches system",
        "notes": "flat memory observation",
    }])
    records = [json.loads(line) for line in (output / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()]

    assert result["status"] == "success"
    assert len(records) == 1
    assert records[0]["record_type"] == "flat_observation"
    assert records[0]["agent_id"] == "agent-1"
    assert records[0]["finding"]["description"] == "QUERY_STRING reaches system"


def test_firmhive_kb_query_returns_flat_records_without_layer_expansion(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '{"record_type":"flat_observation","file_path":"www/apply.cgi","finding":{"description":"QUERY_STRING reaches system"}}\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "knowledge_mode": "flat",
    }.get(key, default)})()

    result = QueryFindingsTool(context).execute("file_path", "www/apply.cgi", exposure="full")

    assert result["query_agent"] == "FlatMemoryQuery"
    assert result["payload"] == {"flat_records": [{
        "record_type": "flat_observation",
        "file_path": "www/apply.cgi",
        "finding": {"description": "QUERY_STRING reaches system"},
    }]}


def test_firmhive_kb_query_prefers_parent_agent_records_when_tree_aware(tmp_path):
    output = tmp_path / "firmhive"
    output.mkdir()
    (output / "knowledge_base.jsonl").write_text(
        '\n'.join([
            '{"record_type":"agent_observation","kind":"peer","file_path":"www/apply.cgi","agent_id":"peer","parent_agent_id":"other","summary":"peer context"}',
            '{"record_type":"agent_observation","kind":"parent","file_path":"www/apply.cgi","agent_id":"parent","parent_agent_id":"root","summary":"parent context"}',
        ]) + '\n',
        encoding="utf-8",
    )
    context = type("Context", (), {"get": lambda self, key, default=None: {
        "output": output.as_posix(),
        "knowledge_mode": "layered",
        "tree_aware_retrieval": True,
        "parent_agent_id": "parent",
        "agent_id": "child",
    }.get(key, default)})()

    result = QueryFindingsTool(context).execute("file_path", "www/apply.cgi", exposure="full")

    assert [item["agent_id"] for item in result["payload"]["agent_observations"]] == ["parent", "peer"]


def test_firmhive_blueprint_keeps_kb_tool_surface_when_knowledge_mode_is_none():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=1,
        max_iterations_per_agent=3,
        include_kb=True,
        knowledge_mode="none",
    )

    assert "QueryFindingsTool" in _blueprint_tool_names(blueprint)
    assert "StoreFindingsTool" in _blueprint_tool_names(blueprint)
    assert any("Memory mode: no shared memory" in prompt for prompt in _blueprint_system_prompts(blueprint))
    assert not any("Memory mode: layered KB" in prompt for prompt in _blueprint_system_prompts(blueprint))


def test_firmhive_blueprint_preserves_no_memory_directory_delegation_depth():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=4,
        max_iterations_per_agent=3,
        include_kb=False,
        knowledge_mode="none",
    )
    layered_blueprint = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=4,
        max_iterations_per_agent=3,
        include_kb=False,
        knowledge_mode="layered",
    )
    tool_entries = _blueprint_tool_entries(blueprint)
    layered_tool_entries = _blueprint_tool_entries(layered_blueprint)

    assert tool_entries.count("DeepDirectoryAnalysisAssistant") > 1
    assert tool_entries.count("DeepDirectoryAnalysisAssistant") == layered_tool_entries.count(
        "DeepDirectoryAnalysisAssistant"
    )
    assert tool_entries.count("ParallelDeepDirectoryAnalysisDelegator") == layered_tool_entries.count(
        "ParallelDeepDirectoryAnalysisDelegator"
    )


def test_firmhive_blueprint_selects_prompt_family_by_knowledge_mode():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    layered = blueprint_module.create_firmware_analysis_blueprint(max_levels=1, max_iterations_per_agent=3, knowledge_mode="layered")
    flat = blueprint_module.create_firmware_analysis_blueprint(max_levels=1, max_iterations_per_agent=3, knowledge_mode="flat")
    pkh = blueprint_module.create_firmware_analysis_blueprint(max_levels=1, max_iterations_per_agent=3, knowledge_mode="pkh")
    none = blueprint_module.create_firmware_analysis_blueprint(
        max_levels=1,
        max_iterations_per_agent=3,
        include_kb=True,
        knowledge_mode="none",
    )

    assert any("Memory mode: layered KB" in prompt for prompt in _blueprint_system_prompts(layered))
    assert not any("Memory mode: flat memory" in prompt for prompt in _blueprint_system_prompts(layered))
    assert any("Memory mode: flat memory" in prompt for prompt in _blueprint_system_prompts(flat))
    assert not any("Memory mode: no shared memory" in prompt for prompt in _blueprint_system_prompts(flat))
    assert any("Memory mode: PKH-compatible structured memory" in prompt for prompt in _blueprint_system_prompts(pkh))
    assert any("Memory mode: no shared memory" in prompt for prompt in _blueprint_system_prompts(none))


def test_firmhive_blueprint_memory_modes_keep_identical_tool_topology():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    entries_by_mode = {
        mode: _blueprint_tool_entries(blueprint_module.create_firmware_analysis_blueprint(
            max_levels=2,
            max_iterations_per_agent=3,
            include_kb=True,
            knowledge_mode=mode,
        ))
        for mode in ("none", "flat", "pkh", "layered")
    }

    assert entries_by_mode["none"] == entries_by_mode["flat"]
    assert entries_by_mode["flat"] == entries_by_mode["pkh"]
    assert entries_by_mode["pkh"] == entries_by_mode["layered"]


def test_firmhive_verification_context_uses_child_context_policy(tmp_path):
    verification_module = importlib.import_module("auto_firm_agent.agent_core.firmware.verification_runner")
    context = FlexibleContext(
        base_path="/fw",
        current_dir="/fw",
        output=tmp_path.as_posix(),
        llm_overrides={"model": "test-model"},
        max_parallel_tasks_per_delegation=2,
        max_format_errors=3,
        private_scratch="parent-only",
    )
    runner = verification_module.FirmwareVerificationRunner(
        output_dir=tmp_path.as_posix(),
        context=context,
        max_findings=0,
        batch_size=1,
        max_levels=1,
        max_iterations=1,
        build_agent=lambda _config, _context: None,
        token_usage=lambda: 0,
    )

    context = runner.verification_batch_context(2, "verify this")

    assert context.get("base_path") == "/fw"
    assert context.get("llm_overrides") == {"model": "test-model"}
    assert context.get("max_parallel_tasks_per_delegation") == 2
    assert context.get("max_format_errors") == 3
    assert context.get("stage") == "verify_batch_2"
    assert context.get("user_input") == "verify this"
    assert context.get("private_scratch") is None
    assert context.get("context_shared_resources") == {"output": tmp_path.as_posix()}


def test_firmhive_blueprint_directory_delegation_depth_matches_max_levels():
    blueprint_module = importlib.import_module("auto_firm_agent.agent_core.firmware.blueprint")

    blueprint = blueprint_module.create_firmware_analysis_blueprint(max_levels=2, max_iterations_per_agent=3)
    directory_assistant_classes = {DeepDirectoryAnalysisAssistant, ParallelDeepDirectoryAnalysisDelegator}
    max_depth = 0
    pending = [(blueprint, 0)]
    while pending:
        current, depth = pending.pop()
        max_depth = max(max_depth, depth)
        for tool in current.tool_configs:
            if isinstance(tool, AssistantToolConfig):
                next_depth = depth + 1 if tool.assistant_class in directory_assistant_classes else depth
                pending.append((tool.sub_agent_config, next_depth))

    assert max_depth == 2
