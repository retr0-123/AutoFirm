from auto_firm_agent.agent_core.firmware.prompt.executor_prompt import (
    DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT,
    FLAT_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT,
    NO_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT,
    PKH_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT,
    _WORKER_EXECUTOR_BODY,
    worker_executor_prompt_for_mode,
)
from auto_firm_agent.agent_core.firmware.prompt.kb_prompt import (
    DEFAULT_KB_SYSTEM_PROMPT,
    FLAT_MEMORY_KB_SYSTEM_PROMPT,
    NO_MEMORY_KB_SYSTEM_PROMPT,
    PKH_MEMORY_KB_SYSTEM_PROMPT,
    kb_system_prompt_for_mode,
)
from auto_firm_agent.agent_core.firmware.prompt.planner_prompt import (
    DEFAULT_FILE_SYSTEM_PROMPT,
    FLAT_MEMORY_FILE_SYSTEM_PROMPT,
    NO_MEMORY_FILE_SYSTEM_PROMPT,
    PKH_MEMORY_FILE_SYSTEM_PROMPT,
    _FILE_SYSTEM_PROMPT_BODY,
    file_system_prompt_for_mode,
)
from auto_firm_agent.agent_core.firmware.prompt.response_format import SHARED_RESPONSE_FORMAT_BLOCK
from auto_firm_agent.agent_core.firmware.prompt.verification_prompt import (
    DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE,
)


def test_verification_prompt_discourages_subagent_delegation_by_default():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "Do not delegate to subagents by default" in prompt
    assert "Delegate at most once" in prompt


def test_verification_prompt_requires_early_finish():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "immediately use `finish`" in prompt
    assert "Do not continue exploring for additional confidence" in prompt


def test_verification_prompt_documents_simple_shell_rules():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "Use simple shell commands only" in prompt
    assert "Avoid redirection" in prompt
    assert "command chaining" in prompt


def test_verification_prompt_requires_flat_verifier_verdict_protocol():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "one flat JSON object" in prompt
    assert '"grade": "confirmed|probable|potential|rejected|deferred"' in prompt
    assert '"artifact_correct"' in prompt
    assert '"source_controlled"' in prompt
    assert '"chain_complete"' in prompt
    assert '"security_impact"' in prompt
    assert "Do not return `triage`" in prompt
    assert "nested `results` array" in prompt


def test_planner_prompt_requires_binary_handoff_analysis():
    assert "Binary Handoff Analysis" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "restore_cfg" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "sysupgrade" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "CGI binaries" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "service daemons" in DEFAULT_FILE_SYSTEM_PROMPT


def test_executor_prompt_requires_bounded_elf_triage():
    assert "ELF/Binary Triage" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "`file`" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "`readelf`" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "`strings`" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "`elf-strings`" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "demand-driven IDA" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT


def test_executor_prompt_is_controlled_across_memory_modes():
    prompts = {
        worker_executor_prompt_for_mode(mode)
        for mode in ("layered", "flat", "pkh", "none")
    }

    assert prompts == {DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT}
    assert "Shared-memory protocol" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT.endswith(_WORKER_EXECUTOR_BODY)
    assert FLAT_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT == DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert PKH_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT == DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert NO_MEMORY_WORKER_EXECUTOR_SYSTEM_PROMPT == DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT


def test_planner_prompt_is_controlled_across_memory_modes():
    prompts = {
        file_system_prompt_for_mode(mode)
        for mode in ("layered", "flat", "pkh", "none")
    }

    assert prompts == {DEFAULT_FILE_SYSTEM_PROMPT}
    assert "Shared-memory protocol" in DEFAULT_FILE_SYSTEM_PROMPT
    assert DEFAULT_FILE_SYSTEM_PROMPT.endswith(_FILE_SYSTEM_PROMPT_BODY)
    assert FLAT_MEMORY_FILE_SYSTEM_PROMPT == DEFAULT_FILE_SYSTEM_PROMPT
    assert PKH_MEMORY_FILE_SYSTEM_PROMPT == DEFAULT_FILE_SYSTEM_PROMPT
    assert NO_MEMORY_FILE_SYSTEM_PROMPT == DEFAULT_FILE_SYSTEM_PROMPT


def test_executor_prompt_requires_bounded_delegation():
    prompt = DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT.lower()

    assert "Bounded Delegation" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "at most one parallel delegation wave" in prompt
    assert "no more than four high-value targets" in prompt
    assert "HNAP1" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "ParallelDeepDirectoryAnalysisDelegator" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT


def test_runtime_prompts_require_budget_discipline_and_partial_finish():
    assert "Budget Discipline" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "partial `finish` summary" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "empty findings list" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "Budget Discipline" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "partial `finish` summary" in DEFAULT_FILE_SYSTEM_PROMPT
    assert "empty findings list" in DEFAULT_FILE_SYSTEM_PROMPT


def test_runtime_prompts_avoid_redundant_context_lookup():
    assert "Call `get_context_info` only when the current scope is ambiguous" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT
    assert "call `get_context_info` only when the current scope is ambiguous" in DEFAULT_FILE_SYSTEM_PROMPT.lower()
    assert "do not spend the first turn on context lookup" in DEFAULT_WORKER_EXECUTOR_SYSTEM_PROMPT


def test_shared_response_format_requires_poc_and_binary_coverage():
    assert "PoC / exploit sketch" in SHARED_RESPONSE_FORMAT_BLOCK
    assert "binary coverage" in SHARED_RESPONSE_FORMAT_BLOCK
    assert "Confirmed findings must include" in SHARED_RESPONSE_FORMAT_BLOCK


def test_kb_prompt_requires_binary_evidence_or_limitations():
    assert "Memory mode: layered KB" in DEFAULT_KB_SYSTEM_PROMPT
    assert "Memory mode: flat memory" in FLAT_MEMORY_KB_SYSTEM_PROMPT
    assert "Memory mode: PKH-compatible structured memory" in PKH_MEMORY_KB_SYSTEM_PROMPT
    assert "Memory mode: no shared memory" in NO_MEMORY_KB_SYSTEM_PROMPT
    assert kb_system_prompt_for_mode("layered") == DEFAULT_KB_SYSTEM_PROMPT
    assert kb_system_prompt_for_mode("flat") == FLAT_MEMORY_KB_SYSTEM_PROMPT
    assert kb_system_prompt_for_mode("pkh") == PKH_MEMORY_KB_SYSTEM_PROMPT
    assert kb_system_prompt_for_mode("none") == NO_MEMORY_KB_SYSTEM_PROMPT
    assert "binary evidence or binary-analysis limitations" in DEFAULT_KB_SYSTEM_PROMPT
    assert "PoC / exploit sketch" in DEFAULT_KB_SYSTEM_PROMPT
    assert "script-to-binary" in DEFAULT_KB_SYSTEM_PROMPT


def test_verification_prompt_checks_poc_and_binary_coverage():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "PoC or exploit sketch" in prompt
    assert "binary coverage" in prompt
    assert "attacker-controlled entry evidence" in prompt


def test_verification_prompt_requires_authentication_boundary_for_source_control():
    prompt = DEFAULT_VERIFICATION_INSTRUCTION_TEMPLATE.format(verification_task="task")

    assert "applicable authentication/guard boundary is accounted for" in prompt
