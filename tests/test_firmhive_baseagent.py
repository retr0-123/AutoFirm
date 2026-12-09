import asyncio
import json
import queue

from auto_firm_agent.agent_core.baseagent import BaseAgent
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.common import Message
from auto_firm_agent.agent_core.historystrategy import KeepLastN
from auto_firm_agent.agent_core.llmclient import LLMClient
import auto_firm_agent.agent_core.agent.actions as agent_actions
from auto_firm_agent.agent_core.agent.actions import classify_agent_action, has_valid_tool_input
import auto_firm_agent.agent_core.agent.logging as agent_logging
from auto_firm_agent.agent_core.agent.logging import configure_agent_logging, register_agent_tree_node
import auto_firm_agent.agent_core.agent.error_budget as agent_error_budget
from auto_firm_agent.agent_core.agent.error_budget import (
    build_technical_error_result,
    context_int_or_default,
    is_tool_usage_error_result,
)
import auto_firm_agent.agent_core.agent.completion as agent_completion
from auto_firm_agent.agent_core.agent.completion import (
    final_answer_after_max_iterations,
    final_answer_from_response,
    stream_final_response_content,
    stream_max_iterations_message,
)
from auto_firm_agent.agent_core.agent.parse_feedback import (
    build_parse_error_feedback,
    build_stream_parse_error_feedback,
    parse_error_feedback_message,
)
from auto_firm_agent.agent_core.agent.parse_recovery import (
    build_parse_retry_exhausted_response,
    build_parse_fallback_response,
    stream_parse_retry_exhausted_conversation_entry,
    stream_parse_failed_conversation_entry,
)
import auto_firm_agent.agent_core.agent.stream_events as agent_stream_events
import auto_firm_agent.agent_core.agent.stream_next_response as agent_stream_next_response
from auto_firm_agent.agent_core.agent.response_messages import (
    background_job_completed_message,
    background_job_failed_message,
    background_job_missing_result_message,
    background_task_completed_message,
    background_task_failed_message,
    background_task_started_message,
    finish_blocked_by_background_message,
    invalid_action_input_message,
    status_mismatch_message,
    stream_tool_input_error_message,
    wait_without_background_message,
)
from auto_firm_agent.agent_core.agent.stream_events import (
    append_final_response_event,
    append_final_response_from_response,
    append_status_mismatch_event,
    append_stream_max_iterations_event,
    append_tool_call_and_result_events,
    append_tool_input_error_event,
    assistant_stream_event,
    append_stream_parse_failed_event_if_needed,
    initial_stream_conversation,
    error_stream_event,
    stream_parse_fallback_response_and_maybe_event,
    stream_parse_retry_exhausted_response_and_event,
    stream_parse_error_feedback_message_and_event,
    status_mismatch_stream_message_and_event,
    system_feedback_stream_event,
    system_stream_event,
    tool_call_stream_event,
    tool_input_error_stream_message_and_event,
    tool_error_stream_event,
    tool_result_stream_event,
    user_stream_event,
)
import auto_firm_agent.agent_core.background.jobs as background_jobs
from auto_firm_agent.agent_core.background.jobs import start_background_job
import auto_firm_agent.agent_core.background.results as background_results
from auto_firm_agent.agent_core.background.results import (
    background_job_result_message,
    background_task_result_message,
    inject_completed_background_jobs,
    inject_completed_background_tasks,
)
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.agent.history import prepare_llm_request_messages
import auto_firm_agent.agent_core.agent.user_input as agent_user_input
from auto_firm_agent.agent_core.agent.user_input import (
    add_finish_blocked_by_background_note,
    add_user_tool_messages,
    record_stream_user_input_message,
    record_user_input_message,
)
import auto_firm_agent.agent_core.agent.prompting as agent_prompting
from auto_firm_agent.agent_core.agent.prompting import build_initial_system_message_content, format_tools_for_prompt
from auto_firm_agent.agent_core.agent.output_schema import default_agent_output_schema
import auto_firm_agent.agent_core.agent.entrypoints as agent_entrypoints
import auto_firm_agent.agent_core.agent.initialization as agent_initialization
import auto_firm_agent.agent_core.agent.llm_response as agent_llm_response
from auto_firm_agent.agent_core.agent.llm_response import (
    get_and_parse_llm_response,
    parse_llm_response_with_retries_async,
)
from auto_firm_agent.agent_core.agent.stream_llm_response import (
    parse_stream_llm_response_with_retries,
    parse_stream_llm_response_with_retries_async,
)
import auto_firm_agent.agent_core.agent.run_background as agent_run_background
import auto_firm_agent.agent_core.agent.run_loops as agent_run_loops
import auto_firm_agent.agent_core.agent.run_actions as agent_run_actions
import auto_firm_agent.agent_core.agent.stream_actions as agent_stream_actions
import auto_firm_agent.agent_core.agent.stream_loops as agent_stream_loops
import auto_firm_agent.agent_core.tools.execution as tool_execution
from auto_firm_agent.agent_core.tools.execution import execute_tool, execute_tool_async, run_auto_tools, run_auto_tools_async
from auto_firm_agent.agent_core.tools.initialization import initialize_tools_from_list
import auto_firm_agent.agent_core.tools.initialization as tool_initialization
import auto_firm_agent.agent_core.tools.result_formatting as tool_result_formatting
from auto_firm_agent.agent_core.tools.result_formatting import format_tool_result_for_history


class ScriptedAgent(BaseAgent):
    def __init__(self, responses, **kwargs):
        self._responses = list(responses)
        super().__init__(**kwargs)

    def get_llm_response(self, messages, output_dir=None):
        return {"content": self._responses.pop(0)}

    async def get_llm_response_async(self, messages, output_dir=None):
        return {"content": self._responses.pop(0)}


class EchoTool(ExecutableTool):
    name = "echo_tool"
    description = "Echo a value."
    parameters = {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "required": ["value"],
    }

    def execute(self, value: str) -> str:
        return value


class AlternateEchoTool(EchoTool):
    name = "alternate_echo"


class MissingExecuteTool:
    name = "missing_execute"
    description = "Invalid tool without execute."
    parameters = {"type": "object", "properties": {}}


class FailingTool(ExecutableTool):
    name = "failing_tool"
    description = "Always fails."
    parameters = {"type": "object", "properties": {}}

    def execute(self) -> str:
        raise RuntimeError("boom")


class AsyncEchoTool(EchoTool):
    name = "async_echo_tool"

    async def aexecute(self, value: str) -> str:
        return f"async:{value}"


class BackgroundAsyncEchoTool(AsyncEchoTool):
    name = "background_async_echo"
    is_background_task = True


class BackgroundCapableTool(EchoTool):
    name = "background_capable"
    parameters = {
        "type": "object",
        "properties": {
            "value": {"type": "string"},
            "run_in_background": {"type": "boolean"},
        },
    }


class BrokenHistoryStrategy:
    def apply(self, messages):
        raise RuntimeError("history failed")


class MessageRecorder:
    def __init__(self):
        self.context = FlexibleContext(value="ctx")
        self.messages = []

    def add_message(self, role, content, type=None):
        self.messages.append((role, content, type))


def test_parse_errors_do_not_consume_business_iterations(tmp_path):
    agent = ScriptedAgent(
        responses=[
            "not json",
            '{"thought":"done","action":"finish","action_input":{"final_response":"ok"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix(), max_format_errors=5),
        max_iterations=1,
    )

    assert agent.run("test") == "ok"


def test_agent_context_snapshot_inherits_only_declared_fields_and_marks_shared_resources(tmp_path):
    from auto_firm_agent.agent_core.context import AgentContextSnapshot, AGENT_CONTEXT_SCHEMA

    context = FlexibleContext(
        base_path="/fw",
        current_dir="/fw/www",
        output=tmp_path.as_posix(),
        agent_tree_path=(tmp_path / "agent_tree.jsonl").as_posix(),
        llm_overrides={"model": "test-model"},
        history_keep_last_n=12,
        user_input="full root task",
        private_scratch={"notes": ["parent-only"]},
    )

    snapshot = AgentContextSnapshot.from_context(context)
    child = snapshot.to_context(root_goal_summary="short root")

    assert child.get("base_path") == "/fw"
    assert child.get("current_dir") == "/fw/www"
    assert child.get("root_goal_summary") == "short root"
    assert child.get("user_input") is None
    assert child.get("private_scratch") is None
    assert child.get("context_shared_resources") == {
        "output": tmp_path.as_posix(),
        "agent_tree_path": (tmp_path / "agent_tree.jsonl").as_posix(),
    }
    assert child.get("context_read_only_keys") == sorted(AGENT_CONTEXT_SCHEMA.read_only_keys)
    child.get("llm_overrides")["model"] = "changed"
    assert context.get("llm_overrides")["model"] == "test-model"


def test_flexible_context_child_snapshot_uses_explicit_inheritance_policy(tmp_path):
    parent = FlexibleContext(
        base_path="/fw",
        current_dir="/fw",
        output=tmp_path.as_posix(),
        max_shell_output_chars=123,
        root_goal_keep_chars=321,
        task_summary_keep_chars=111,
        user_input="root task",
        unlisted_value="do-not-copy",
    )

    child = parent.child_context(root_goal_summary="root summary")

    assert child.get("base_path") == "/fw"
    assert child.get("max_shell_output_chars") == 123
    assert child.get("root_goal_keep_chars") == 321
    assert child.get("task_summary_keep_chars") == 111
    assert child.get("root_goal_summary") == "root summary"
    assert child.get("user_input") is None
    assert child.get("unlisted_value") is None


def test_invalid_tool_input_does_not_consume_business_iterations(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"bad","action":"echo_tool","action_input":"oops","status":"continue"}',
            '{"thought":"done","action":"finish","action_input":{"final_response":"ok"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix(), max_format_errors=5),
        tools=[EchoTool],
        max_iterations=1,
    )

    assert agent.run("test") == "ok"


def test_format_error_budget_exhaustion_returns_structured_error(tmp_path):
    agent = ScriptedAgent(
        responses=["not json", "still not json"],
        context=FlexibleContext(output=tmp_path.as_posix(), max_format_errors=1),
        max_iterations=3,
    )

    result = agent.run("test")

    assert result["status"] == "technical_error"
    assert result["error_type"] == "format_error_budget_exceeded"
    assert result["format_errors"] == 1


def test_agent_error_budget_helpers_normalize_context_values_and_results():
    context = FlexibleContext(max_format_errors="7", max_tool_usage_errors="bad")

    assert context_int_or_default(context, "max_format_errors", 5) == 7
    assert context_int_or_default(context, "max_tool_usage_errors", 5) == 5
    assert hasattr(agent_error_budget, "agent_error_limits")
    assert agent_error_budget.agent_error_limits(context) == (7, 5)
    assert build_technical_error_result(
        "tool_usage_error_budget_exceeded",
        business_iterations=3,
        format_errors=1,
        tool_usage_errors=5,
    ) == {
        "status": "technical_error",
        "error_type": "tool_usage_error_budget_exceeded",
        "business_iterations": 3,
        "format_errors": 1,
        "tool_usage_errors": 5,
    }
    assert is_tool_usage_error_result("prefix [Tool Usage Error: bad input]")
    assert is_tool_usage_error_result("prefix [Security Error] denied")
    assert not is_tool_usage_error_result("ordinary tool output")


def test_agent_error_budget_tracks_format_and_tool_usage_exhaustion():
    budget = agent_error_budget.AgentErrorBudget(max_format_errors=2, max_tool_usage_errors=1)

    assert budget.consume_format_error(business_iterations=3) is None
    assert budget.format_errors == 1
    assert budget.consume_format_error(business_iterations=3) == {
        "status": "technical_error",
        "error_type": "format_error_budget_exceeded",
        "business_iterations": 3,
        "format_errors": 2,
        "tool_usage_errors": 0,
    }

    budget = agent_error_budget.AgentErrorBudget.from_context(
        FlexibleContext(max_format_errors=4, max_tool_usage_errors=1)
    )

    assert budget.max_format_errors == 4
    assert budget.max_tool_usage_errors == 1
    assert budget.consume_tool_usage_error(business_iterations=5) == {
        "status": "technical_error",
        "error_type": "tool_usage_error_budget_exceeded",
        "business_iterations": 5,
        "format_errors": 0,
        "tool_usage_errors": 1,
    }


def test_agent_error_recorder_writes_messages_and_captures_final_answer():
    agent = MessageRecorder()
    recorder = agent_error_budget.AgentErrorRecorder(
        agent,
        agent_error_budget.AgentErrorBudget(max_format_errors=2, max_tool_usage_errors=1),
    )

    assert recorder.record_format_error("bad json", business_iterations=0) is True
    assert agent.messages == [("user", "bad json", "parse_error")]
    assert recorder.final_answer is None

    assert recorder.record_format_error("still bad", business_iterations=0) is False
    assert recorder.final_answer == {
        "status": "technical_error",
        "error_type": "format_error_budget_exceeded",
        "business_iterations": 0,
        "format_errors": 2,
        "tool_usage_errors": 0,
    }

    agent = MessageRecorder()
    recorder = agent_error_budget.AgentErrorRecorder.from_context(
        agent,
        FlexibleContext(max_format_errors=3, max_tool_usage_errors=1),
    )

    assert recorder.record_tool_usage_error("bad tool", business_iterations=4) is False
    assert agent.messages == []
    assert recorder.final_answer == {
        "status": "technical_error",
        "error_type": "tool_usage_error_budget_exceeded",
        "business_iterations": 4,
        "format_errors": 0,
        "tool_usage_errors": 1,
    }


def test_build_parse_error_feedback_includes_reason_truncated_raw_response_and_schema():
    feedback = build_parse_error_feedback(
        ValueError("bad json"),
        "x" * 250,
        "SCHEMA DETAILS",
    )

    assert "due to: bad json" in feedback
    assert f"The raw response started with: {'x' * 200}..." in feedback
    assert "Required schema:\nSCHEMA DETAILS" in feedback
    assert feedback.strip().endswith("Retry generating the response.")
    assert parse_error_feedback_message(ValueError("bad json"), "x" * 250, "SCHEMA DETAILS") == feedback


def test_build_stream_parse_error_feedback_matches_stream_retry_template():
    feedback = build_stream_parse_error_feedback(ValueError("bad stream"), "y" * 250, "STREAM SCHEMA")

    assert "Your previous response could not be parsed or validated: bad stream." in feedback
    assert f"Raw response started with: {'y' * 200}..." in feedback
    assert "Please strictly follow the required JSON schema:\nSTREAM SCHEMA" in feedback
    assert feedback.strip().endswith("Retry generating the response.")


def test_agent_parse_recovery_helpers_build_default_responses_and_stream_entries():
    assert build_parse_retry_exhausted_response(3) == {
        "error": "parse_error_max_retries",
        "thought": "After 3 attempts, still unable to generate a valid formatted response",
        "action": "finish",
        "action_input": {"final_response": "Sorry, I encountered a technical issue and couldn't process your request correctly."},
        "status": "complete",
    }
    assert build_parse_retry_exhausted_response(3, stream=True) == {
        "error": "parse_error_max_retries",
        "thought": "After 3 attempts, still unable to generate a valid formatted response",
        "action": "finish",
        "action_input": {"final_response": "Sorry, I encountered a technical issue with response formatting."},
        "status": "complete",
    }
    assert build_parse_fallback_response() == {
        "thought": "Failed to parse response",
        "action": "finish",
        "action_input": {"final_response": "Sorry, I encountered a technical issue and couldn't process your request correctly."},
        "status": "complete",
    }
    assert stream_parse_failed_conversation_entry() == {
        "role": "error",
        "content": "Failed to parse response, cannot continue processing",
    }
    assert stream_parse_retry_exhausted_conversation_entry(3) == {
        "role": "error",
        "content": "After 3 attempts, still unable to parse LLM response",
    }


def test_agent_stream_event_helpers_build_conversation_items():
    assert system_stream_event("system prompt") == {"role": "system", "content": "system prompt"}
    assert user_stream_event("user prompt") == {"role": "user", "content": "user prompt"}
    assert assistant_stream_event("answer") == {"role": "assistant", "content": "answer"}
    agent = MessageRecorder()
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_assistant_response")
    assert agent_stream_events.record_stream_assistant_response(agent, conversation, "raw", 0) is True
    assert agent.messages == [("assistant", "raw", None)]
    assert conversation == [{"role": "assistant", "content": "raw"}]
    assert agent_stream_events.record_stream_assistant_response(agent, conversation, "retry raw", 1) is False
    assert agent.messages == [("assistant", "raw", None)]
    assert conversation == [{"role": "assistant", "content": "raw"}]
    assert system_feedback_stream_event("retry") == {"role": "system_feedback_to_llm", "content": "retry"}
    assert error_stream_event("bad status") == {"role": "error", "content": "bad status"}
    assert tool_error_stream_event("echo_tool", "bad input") == {
        "role": "tool_error",
        "tool_name": "echo_tool",
        "content": "bad input",
    }
    assert tool_call_stream_event("echo_tool", {"value": "ok"}) == {
        "role": "tool_call",
        "tool_name": "echo_tool",
        "tool_input": {"value": "ok"},
    }
    assert tool_result_stream_event("echo_tool", "ok") == {
        "role": "tool_result",
        "tool_name": "echo_tool",
        "content": "ok",
    }
    conversation = [{"role": "assistant", "content": "raw"}]
    append_tool_call_and_result_events(conversation, "echo_tool", {"value": "ok"}, "ok")
    assert conversation[-2:] == [
        {"role": "tool_call", "tool_name": "echo_tool", "tool_input": {"value": "ok"}},
        {"role": "tool_result", "tool_name": "echo_tool", "content": "ok"},
    ]
    agent = MessageRecorder()
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_tool_result")
    agent_stream_events.record_stream_tool_result(agent, conversation, "echo_tool", {"value": "ok"}, "ok")
    assert agent.messages == [("user", "ok", "tool_result")]
    assert conversation == [
        {"role": "tool_call", "tool_name": "echo_tool", "tool_input": {"value": "ok"}},
        {"role": "tool_result", "tool_name": "echo_tool", "content": "ok"},
    ]
    content, event = tool_input_error_stream_message_and_event("echo_tool", "x" * 120)
    assert content == (
        "Error: Tool 'echo_tool' expects 'action_input' to be a dictionary, "
        "received <class 'str'>: " + ("x" * 100) + "..."
    )
    assert event == {
        "role": "tool_error",
        "tool_name": "echo_tool",
        "content": content,
    }
    conversation = []
    message = append_tool_input_error_event(conversation, "echo_tool", "x" * 120)
    assert message == content
    assert conversation == [event]
    agent = MessageRecorder()
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_tool_input_error")
    message = agent_stream_events.record_stream_tool_input_error(agent, conversation, "echo_tool", "x" * 120)
    assert message == content
    assert agent.messages == [("user", content, "tool_result_error")]
    assert conversation == [event]
    content, event = status_mismatch_stream_message_and_event("scan", "complete")
    assert content == "Error: Response is inconsistent. If action is 'scan', status should be continue, but received 'complete'."
    assert event == {"role": "error", "content": content}
    conversation = []
    message = append_status_mismatch_event(conversation, "scan", "complete")
    assert message == content
    assert conversation == [event]
    agent = MessageRecorder()
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_status_mismatch")
    message = agent_stream_events.record_stream_status_mismatch(agent, conversation, "scan", "complete")
    assert message == content
    assert agent.messages == [("user", content, "error")]
    assert conversation == [event]
    content, event = stream_parse_error_feedback_message_and_event(ValueError("bad json"), "r" * 250, "SCHEMA")
    assert "Your previous response could not be parsed or validated: bad json." in content
    assert f"Raw response started with: {'r' * 200}..." in content
    assert "Please strictly follow the required JSON schema:\nSCHEMA" in content
    assert event == {"role": "system_feedback_to_llm", "content": content}
    agent = MessageRecorder()
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_parse_error_feedback")
    message = agent_stream_events.record_stream_parse_error_feedback(
        agent,
        conversation,
        ValueError("bad json"),
        "r" * 250,
        "SCHEMA",
    )
    assert message == content
    assert agent.messages == [("user", content, "parse_error")]
    assert conversation == [event]
    parsed_response, event = stream_parse_retry_exhausted_response_and_event(3)
    assert parsed_response == build_parse_retry_exhausted_response(3, stream=True)
    assert event == {
        "role": "error",
        "content": "After 3 attempts, still unable to parse LLM response",
    }
    conversation = []
    assert hasattr(agent_stream_events, "record_stream_parse_retry_exhausted")
    parsed_response = agent_stream_events.record_stream_parse_retry_exhausted(conversation, 3)
    assert parsed_response == build_parse_retry_exhausted_response(3, stream=True)
    assert conversation == [event]
    conversation = [{"role": "assistant", "content": "bad json"}]
    parsed_response = stream_parse_fallback_response_and_maybe_event(conversation)
    assert parsed_response == build_parse_fallback_response()
    assert conversation[-1] == {
        "role": "error",
        "content": "Failed to parse response, cannot continue processing",
    }


def test_handle_stream_tool_action_records_sync_results_and_input_errors():
    agent = MessageRecorder()
    conversation = []
    tools = {"echo_tool": EchoTool()}

    agent_stream_actions.handle_stream_tool_action(
        agent,
        conversation,
        "echo_tool",
        {"value": "ok"},
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert agent.messages == [
        (
            "user",
            'Tool: echo_tool\nParameters: {"value": "ok"}\nResult:\n ok',
            "tool_result",
        )
    ]
    assert conversation == [
        {"role": "tool_call", "tool_name": "echo_tool", "tool_input": {"value": "ok"}},
        {
            "role": "tool_result",
            "tool_name": "echo_tool",
            "content": 'Tool: echo_tool\nParameters: {"value": "ok"}\nResult:\n ok',
        },
    ]

    bad_message = agent_stream_actions.handle_stream_tool_action(
        agent,
        conversation,
        "echo_tool",
        "oops",
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    expected_error = stream_tool_input_error_message("echo_tool", "oops")
    assert bad_message == expected_error
    assert agent.messages[-1] == ("user", expected_error, "tool_result_error")
    assert conversation[-1] == {
        "role": "tool_error",
        "tool_name": "echo_tool",
        "content": expected_error,
    }


def test_handle_stream_tool_action_async_records_results_and_input_errors():
    agent = MessageRecorder()
    conversation = []
    tools = {"async_echo_tool": AsyncEchoTool()}

    asyncio.run(
        agent_stream_actions.handle_stream_tool_action_async(
            agent,
            conversation,
            "async_echo_tool",
            {"value": "ok"},
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )
    )

    assert agent.messages == [
        (
            "user",
            'Tool: async_echo_tool\nParameters: {"value": "ok"}\nResult:\n async:ok',
            "tool_result",
        )
    ]
    assert conversation == [
        {"role": "tool_call", "tool_name": "async_echo_tool", "tool_input": {"value": "ok"}},
        {
            "role": "tool_result",
            "tool_name": "async_echo_tool",
            "content": 'Tool: async_echo_tool\nParameters: {"value": "ok"}\nResult:\n async:ok',
        },
    ]

    bad_message = asyncio.run(
        agent_stream_actions.handle_stream_tool_action_async(
            agent,
            conversation,
            "async_echo_tool",
            "oops",
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )
    )

    expected_error = stream_tool_input_error_message("async_echo_tool", "oops")
    assert bad_message == expected_error
    assert agent.messages[-1] == ("user", expected_error, "tool_result_error")
    assert conversation[-1] == {
        "role": "tool_error",
        "tool_name": "async_echo_tool",
        "content": expected_error,
    }


def test_handle_stream_finish_and_status_mismatch_actions_record_events():
    conversation = [{"role": "user", "content": "request"}]
    parsed_response = {"action_input": {"final_response": "done"}}

    result = agent_stream_actions.handle_stream_finish_action(
        conversation,
        parsed_response,
        mode_label="Stream Mode",
    )

    assert result == "done"
    assert conversation[-1] == {"role": "assistant", "content": "done"}

    agent = MessageRecorder()
    conversation = []
    message = agent_stream_actions.handle_stream_status_mismatch_action(
        agent,
        conversation,
        "scan",
        "complete",
        mode_label="Async Stream Mode",
    )

    assert message == status_mismatch_message("scan", "complete", stream=True)
    assert agent.messages == [("user", message, "error")]
    assert conversation == [{"role": "error", "content": message}]


def test_handle_stream_action_returns_continue_or_break_decisions():
    agent = MessageRecorder()
    tools = {"echo_tool": EchoTool()}

    finish_conversation = []
    finish_decision = agent_stream_actions.handle_stream_action(
        agent,
        finish_conversation,
        {"action": "finish", "action_input": {"final_response": "done"}, "status": "complete"},
        mode_label="Stream Mode",
        execute_tool_func=lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert finish_decision.kind == "break"
    assert finish_conversation == [{"role": "assistant", "content": "done"}]

    tool_conversation = []
    tool_decision = agent_stream_actions.handle_stream_action(
        agent,
        tool_conversation,
        {"action": "echo_tool", "action_input": {"value": "ok"}, "status": "continue"},
        mode_label="Stream Mode",
        execute_tool_func=lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert tool_decision.kind == "continue"
    assert tool_conversation[-1]["role"] == "tool_result"

    mismatch_conversation = []
    mismatch_decision = agent_stream_actions.handle_stream_action(
        agent,
        mismatch_conversation,
        {"action": "finish", "action_input": {}, "status": "continue"},
        mode_label="Stream Mode",
        execute_tool_func=lambda tool_name, tool_input: "unused",
    )

    assert mismatch_decision.kind == "continue"
    assert mismatch_conversation[-1]["role"] == "error"


def test_handle_stream_action_async_returns_continue_or_break_decisions():
    async def run_case():
        agent = MessageRecorder()
        tools = {"async_echo_tool": AsyncEchoTool()}

        finish_conversation = []
        finish_decision = await agent_stream_actions.handle_stream_action_async(
            agent,
            finish_conversation,
            {"action": "finish", "action_input": {"final_response": "done"}, "status": "complete"},
            mode_label="Async Stream Mode",
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert finish_decision.kind == "break"
        assert finish_conversation == [{"role": "assistant", "content": "done"}]

        tool_conversation = []
        tool_decision = await agent_stream_actions.handle_stream_action_async(
            agent,
            tool_conversation,
            {"action": "async_echo_tool", "action_input": {"value": "ok"}, "status": "continue"},
            mode_label="Async Stream Mode",
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert tool_decision.kind == "continue"
        assert tool_conversation[-1]["role"] == "tool_result"

        mismatch_conversation = []
        mismatch_decision = await agent_stream_actions.handle_stream_action_async(
            agent,
            mismatch_conversation,
            {"action": "finish", "action_input": {}, "status": "continue"},
            mode_label="Async Stream Mode",
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert mismatch_decision.kind == "continue"
        assert mismatch_conversation[-1]["role"] == "error"

    asyncio.run(run_case())


def test_handle_run_tool_action_returns_invalid_background_and_tool_results():
    agent = MessageRecorder()
    background_tool = BackgroundAsyncEchoTool()
    tools = {"echo_tool": EchoTool(), "background_async_echo": background_tool}
    background_jobs = {}

    invalid_result = agent_run_actions.handle_run_tool_action(
        agent,
        tools,
        background_jobs,
        "echo_tool",
        "oops",
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert invalid_result.kind == "format_error"
    assert invalid_result.message == invalid_action_input_message("echo_tool", "oops")
    assert agent.messages == []

    background_result = agent_run_actions.handle_run_tool_action(
        agent,
        tools,
        background_jobs,
        "background_async_echo",
        {"value": "ok"},
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert background_result.kind == "background_started"
    assert background_result.message.startswith("Background task started. Task Name: 'background_async_echo'")
    assert list(background_jobs) == [background_result.task_id]
    assert agent.messages[-1] == ("user", background_result.message, "tool_result")

    tool_result = agent_run_actions.handle_run_tool_action(
        agent,
        tools,
        background_jobs,
        "echo_tool",
        {"value": "ok"},
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert tool_result.kind == "tool_result"
    assert tool_result.message == 'Tool: echo_tool\nParameters: {"value": "ok"}\nResult:\n ok'
    assert agent.messages[-1] == ("user", tool_result.message, "tool_result")


def test_agent_run_models_define_action_result_defaults():
    agent_run_models = __import__("auto_firm_agent.agent_core.agent.run_models", fromlist=[""])

    tool_result = agent_run_models.RunToolActionResult(kind="tool_result", message="ok")
    control_result = agent_run_models.RunControlActionResult(kind="continue")
    loop_decision = agent_run_models.RunLoopDecision(kind="next", iteration_count=3)

    assert tool_result.task_id is None
    assert control_result.message is None
    assert control_result.final_answer is None
    assert loop_decision.is_waiting is False
    assert loop_decision.final_answer is None


def test_handle_run_tool_action_async_returns_invalid_background_and_tool_results():
    async def run_case():
        agent = MessageRecorder()
        background_tool = BackgroundAsyncEchoTool()
        tools = {"async_echo_tool": AsyncEchoTool(), "background_async_echo": background_tool}
        background_tasks = {}

        invalid_result = await agent_run_actions.handle_run_tool_action_async(
            agent,
            tools,
            background_tasks,
            "async_echo_tool",
            "oops",
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert invalid_result.kind == "format_error"
        assert invalid_result.message == invalid_action_input_message("async_echo_tool", "oops")
        assert agent.messages == []

        background_result = await agent_run_actions.handle_run_tool_action_async(
            agent,
            tools,
            background_tasks,
            "background_async_echo",
            {"value": "ok"},
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        try:
            assert background_result.kind == "background_started"
            assert background_result.message.startswith("Background task started. Task name: 'background_async_echo'")
            assert list(background_tasks) == [background_result.task_id]
            assert agent.messages[-1] == ("user", background_result.message, "tool_result")
            assert await background_tasks[background_result.task_id] == (
                'Tool: background_async_echo\nParameters: {"value": "ok"}\nResult:\n async:ok'
            )
        finally:
            for task in background_tasks.values():
                if not task.done():
                    task.cancel()

        tool_result = await agent_run_actions.handle_run_tool_action_async(
            agent,
            tools,
            background_tasks,
            "async_echo_tool",
            {"value": "ok"},
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert tool_result.kind == "tool_result"
        assert tool_result.message == 'Tool: async_echo_tool\nParameters: {"value": "ok"}\nResult:\n async:ok'
        assert agent.messages[-1] == ("user", tool_result.message, "tool_result")

    asyncio.run(run_case())


def test_handle_run_wait_and_finish_actions_return_sync_and_async_decisions():
    agent = MessageRecorder()

    wait_result = agent_run_actions.handle_run_wait_action(agent, {}, async_mode=False)
    assert wait_result.kind == "format_error"
    assert wait_result.message == wait_without_background_message()
    assert agent.messages == []

    wait_result = agent_run_actions.handle_run_wait_action(agent, {"job": object()}, async_mode=False)
    assert wait_result.kind == "enter_waiting"
    assert wait_result.message is None

    async_agent = MessageRecorder()
    wait_result = agent_run_actions.handle_run_wait_action(async_agent, {}, async_mode=True)
    assert wait_result.kind == "continue"
    assert wait_result.message == wait_without_background_message(async_mode=True)
    assert async_agent.messages == [("user", wait_result.message, "system_warning")]

    finish_result = agent_run_actions.handle_run_finish_action(
        agent,
        {"action_input": {"final_response": "done"}},
        {},
        async_mode=False,
    )
    assert finish_result.kind == "final_answer"
    assert finish_result.final_answer == "done"

    finish_result = agent_run_actions.handle_run_finish_action(
        agent,
        {"action_input": {"final_response": "done"}},
        {"job": object()},
        async_mode=True,
    )
    assert finish_result.kind == "enter_waiting"
    assert finish_result.message == finish_blocked_by_background_message(async_mode=True)
    assert agent.messages[-1] == ("user", finish_result.message, "system_note")


def test_agent_run_control_actions_module_handles_wait_without_background():
    agent_run_control = __import__("auto_firm_agent.agent_core.agent.run_control", fromlist=[""])
    agent = MessageRecorder()

    result = agent_run_control.handle_run_wait_action(agent, {}, async_mode=True)

    assert result.kind == "continue"
    assert result.message == wait_without_background_message(async_mode=True)
    assert agent.messages == [("user", result.message, "system_warning")]


def test_handle_run_status_mismatch_action_returns_sync_and_async_decisions():
    agent = MessageRecorder()

    sync_result = agent_run_actions.handle_run_status_mismatch_action(
        agent,
        "scan",
        "complete",
        async_mode=False,
    )

    assert sync_result.kind == "format_error"
    assert sync_result.message == status_mismatch_message("scan", "complete")
    assert agent.messages == []

    async_result = agent_run_actions.handle_run_status_mismatch_action(
        agent,
        "scan",
        "complete",
        async_mode=True,
    )

    assert async_result.kind == "continue"
    assert async_result.message == status_mismatch_message("scan", "complete")
    assert agent.messages == [("user", async_result.message, "error")]


def test_handle_sync_run_action_returns_loop_decisions_for_action_kinds():
    agent = MessageRecorder()
    tools = {"echo_tool": EchoTool()}

    def recorder():
        return agent_error_budget.AgentErrorRecorder(
            agent,
            agent_error_budget.AgentErrorBudget(max_format_errors=5, max_tool_usage_errors=5),
        )

    wait_decision = agent_run_actions.handle_sync_run_action(
        agent,
        {"thought": "wait", "action": "wait", "action_input": {}, "status": "continue"},
        tools,
        {},
        recorder(),
        business_iterations=0,
        execute_tool_func=lambda tool_name, tool_input: "unused",
    )

    assert wait_decision.kind == "continue"
    assert wait_decision.iteration_count == 0
    assert wait_decision.is_waiting is False
    assert agent.messages[-1][2] == "parse_error"

    finish_decision = agent_run_actions.handle_sync_run_action(
        agent,
        {"thought": "done", "action": "finish", "action_input": {"final_response": "ok"}, "status": "complete"},
        tools,
        {},
        recorder(),
        business_iterations=0,
        execute_tool_func=lambda tool_name, tool_input: "unused",
    )

    assert finish_decision.kind == "break"
    assert finish_decision.iteration_count == 1
    assert finish_decision.final_answer == "ok"

    tool_decision = agent_run_actions.handle_sync_run_action(
        agent,
        {"thought": "tool", "action": "echo_tool", "action_input": {"value": "ok"}, "status": "continue"},
        tools,
        {},
        recorder(),
        business_iterations=1,
        execute_tool_func=lambda tool_name, tool_input: "tool output",
    )

    assert tool_decision.kind == "next"
    assert tool_decision.iteration_count == 2
    assert agent.messages[-1] == ("user", "tool output", "tool_result")

    tool_error_decision = agent_run_actions.handle_sync_run_action(
        agent,
        {"thought": "tool", "action": "echo_tool", "action_input": {"value": "bad"}, "status": "continue"},
        tools,
        {},
        recorder(),
        business_iterations=2,
        execute_tool_func=lambda tool_name, tool_input: "[Tool Usage Error: bad]",
    )

    assert tool_error_decision.kind == "next"
    assert tool_error_decision.iteration_count == 3
    assert agent.messages[-1] == ("user", "[Tool Usage Error: bad]", "tool_result_error")

    mismatch_decision = agent_run_actions.handle_sync_run_action(
        agent,
        {"thought": "bad", "action": "finish", "action_input": {}, "status": "continue"},
        tools,
        {},
        recorder(),
        business_iterations=3,
        execute_tool_func=lambda tool_name, tool_input: "unused",
    )

    assert mismatch_decision.kind == "continue"
    assert mismatch_decision.iteration_count == 3
    assert agent.messages[-1][2] == "parse_error"


def test_handle_async_run_action_returns_loop_decisions_for_action_kinds():
    async def run_case():
        agent = MessageRecorder()
        tools = {"async_echo_tool": AsyncEchoTool()}

        async def tool_usage_error_stub(tool_name, tool_input):
            return "[Tool Usage Error: bad async tool]"

        def recorder():
            return agent_error_budget.AgentErrorRecorder(
                agent,
                agent_error_budget.AgentErrorBudget(max_format_errors=5, max_tool_usage_errors=5),
            )

        wait_decision = await agent_run_actions.handle_async_run_action(
            agent,
            {"thought": "wait", "action": "wait", "action_input": {}, "status": "continue"},
            tools,
            {},
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
            error_recorder=recorder(),
        )

        assert wait_decision.kind == "continue"
        assert wait_decision.is_waiting is False
        assert agent.messages[-1][2] == "system_warning"

        finish_decision = await agent_run_actions.handle_async_run_action(
            agent,
            {
                "thought": "done",
                "action": "finish",
                "action_input": {"final_response": "async ok"},
                "status": "complete",
            },
            tools,
            {},
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
            error_recorder=recorder(),
        )

        assert finish_decision.kind == "break"
        assert finish_decision.final_answer == "async ok"

        invalid_tool_decision = await agent_run_actions.handle_async_run_action(
            agent,
            {"thought": "bad", "action": "async_echo_tool", "action_input": "oops", "status": "continue"},
            tools,
            {},
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
            error_recorder=recorder(),
        )

        assert invalid_tool_decision.kind == "continue"
        assert agent.messages[-1][2] == "parse_error"

        tool_error_decision = await agent_run_actions.handle_async_run_action(
            agent,
            {"thought": "tool", "action": "async_echo_tool", "action_input": {"value": "bad"}, "status": "continue"},
            tools,
            {},
            execute_tool_func=tool_usage_error_stub,
            error_recorder=recorder(),
        )

        assert tool_error_decision.kind == "next"
        assert agent.messages[-1] == ("user", "[Tool Usage Error: bad async tool]", "tool_result_error")

        mismatch_decision = await agent_run_actions.handle_async_run_action(
            agent,
            {"thought": "bad", "action": "finish", "action_input": {}, "status": "continue"},
            tools,
            {},
            execute_tool_func=lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
            error_recorder=recorder(),
        )

        assert mismatch_decision.kind == "continue"
        assert agent.messages[-1][2] == "error"

    asyncio.run(run_case())


def test_run_sync_loop_returns_final_answer_from_finish_response(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"done","action":"finish","action_input":{"final_response":"sync done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        max_iterations=2,
    )

    result = agent_run_loops.run_sync_loop(
        agent,
        execute_tool_func=agent._execute_tool,
        sleep_func=lambda seconds: None,
    )

    assert result == "sync done"


def test_run_sync_loop_adds_final_turn_summary_note(tmp_path):
    seen_prompts = []

    class RecordingAgent(ScriptedAgent):
        def get_llm_response(self, messages, output_dir=None):
            seen_prompts.append(messages[:])
            return super().get_llm_response(messages, output_dir=output_dir)

    agent = RecordingAgent(
        responses=[
            '{"thought":"done","action":"finish","action_input":{"final_response":"sync done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        max_iterations=1,
    )

    result = agent_run_loops.run_sync_loop(
        agent,
        execute_tool_func=agent._execute_tool,
        sleep_func=lambda seconds: None,
    )

    assert result == "sync done"
    assert any(
        message.role == "user"
        and message.type == "system_note"
        and "final allowed iteration" in message.content
        for message in seen_prompts[0]
    )


def test_run_sync_loop_returns_partial_tool_summary_after_max_iterations(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"inspect once","action":"echo_tool","action_input":{"value":"saw bin and etc"},"status":"continue"}',
        ],
        tools=[EchoTool],
        context=FlexibleContext(output=tmp_path.as_posix()),
        max_iterations=1,
    )

    result = agent_run_loops.run_sync_loop(
        agent,
        execute_tool_func=agent._execute_tool,
        sleep_func=lambda seconds: None,
    )

    assert "Max iterations reached before finish" in result
    assert "Tool: echo_tool" in result
    assert "saw bin and etc" in result


def test_run_async_loop_returns_final_answer_from_finish_response(tmp_path):
    async def run_case():
        agent = ScriptedAgent(
            responses=[
                (
                    '{"thought":"done","action":"finish",'
                    '"action_input":{"final_response":"async done"},"status":"complete"}'
                ),
            ],
            context=FlexibleContext(output=tmp_path.as_posix()),
            max_iterations=2,
        )

        result = await agent_run_loops.run_async_loop(
            agent,
            execute_tool_func=agent._execute_tool_async,
            sleep_func=lambda seconds: asyncio.sleep(0),
        )

        assert result == "async done"

    asyncio.run(run_case())


def test_agent_entrypoints_run_and_stream_delegate_to_runtime_helpers(tmp_path):
    run_agent = ScriptedAgent(
        responses=[
            '{"thought":"done","action":"finish","action_input":{"final_response":"entry done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        max_iterations=2,
    )

    assert agent_entrypoints.run_agent(run_agent, "hello", auto_tools=None) == "entry done"
    assert any(message.role == "user" and message.content == "hello" for message in run_agent.messages)

    stream_agent = ScriptedAgent(
        responses=[
            '{"thought":"done","action":"finish","action_input":{"final_response":"stream done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        max_iterations=2,
    )

    conversation = agent_entrypoints.stream_agent(stream_agent, "stream hello")

    assert conversation[1] == {"role": "user", "content": "stream hello"}
    assert conversation[-1] == {"role": "assistant", "content": "stream done"}


def test_append_final_response_event_replaces_thought_or_appends_assistant():
    conversation = [{"role": "assistant_thought_process", "content": "thinking"}]
    append_final_response_event(conversation, "done")
    assert conversation == [{"role": "assistant", "content": "done"}]

    conversation = [{"role": "user", "content": "request"}]
    append_final_response_event(conversation, "done")
    assert conversation == [
        {"role": "user", "content": "request"},
        {"role": "assistant", "content": "done"},
    ]
    response = {"action_input": {"final_response": "from response"}}
    final_content = append_final_response_from_response(conversation, response)
    assert final_content == "from response"
    assert conversation[-1] == {"role": "assistant", "content": "from response"}


def test_append_stream_parse_failed_event_if_needed_skips_existing_error_and_handles_empty_conversation():
    conversation = []
    append_stream_parse_failed_event_if_needed(conversation)
    assert conversation == [
        {"role": "error", "content": "Failed to parse response, cannot continue processing"}
    ]

    append_stream_parse_failed_event_if_needed(conversation)
    assert conversation == [
        {"role": "error", "content": "Failed to parse response, cannot continue processing"}
    ]

    conversation = [{"role": "assistant", "content": "bad json"}]
    append_stream_parse_failed_event_if_needed(conversation)
    assert conversation[-1] == {
        "role": "error",
        "content": "Failed to parse response, cannot continue processing",
    }


def test_initial_stream_conversation_includes_system_and_optional_user():
    assert initial_stream_conversation([Message(role="system", content="system prompt")], "user prompt") == [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "user prompt"},
    ]
    assert initial_stream_conversation([Message(role="system", content="system prompt")], None) == [
        {"role": "system", "content": "system prompt"}
    ]
    assert initial_stream_conversation([Message(role="user", content="not system")], "user prompt") == [
        {"role": "user", "content": "user prompt"}
    ]


def test_prepare_stream_conversation_records_user_input_once():
    agent = MessageRecorder()
    agent.messages.append(Message(role="system", content="system prompt"))

    conversation = agent_stream_events.prepare_stream_conversation(agent, "stream prompt")

    assert conversation == [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "stream prompt"},
    ]
    assert agent.messages == [
        Message(role="system", content="system prompt"),
        ("user", "stream prompt", None),
    ]


def test_append_stream_max_iterations_event_uses_last_assistant_response():
    conversation = []
    messages = [
        Message(role="assistant", content='{"action_input":{"final_response":"late answer"}}'),
    ]

    append_stream_max_iterations_event(conversation, messages, lambda raw: json.loads(raw))

    assert conversation == [{"role": "assistant", "content": "late answer"}]


def test_agent_completion_helpers_extract_final_answers():
    parsed = {"action_input": {"final_response": "done"}, "thought": "last step"}
    fallback = {"action_input": {"message": "raw"}, "thought": "raw response"}

    assert final_answer_from_response(parsed) == "done"
    assert final_answer_from_response(fallback) is fallback
    assert stream_final_response_content(parsed) == "done"
    assert stream_final_response_content({"action_input": "plain final"}) == "plain final"
    assert stream_final_response_content({"action_input": {}, "thought": "checked sinks"}) == (
        "Completed. Last thought: checked sinks"
    )
    assert stream_final_response_content({"action_input": {}}) == "Task completed."
    assert hasattr(agent_completion, "final_answer_or_default")
    assert agent_completion.final_answer_or_default("answer") == "answer"
    assert agent_completion.final_answer_or_default(None) == "Sorry, I was unable to complete the request."


def test_final_answer_after_max_iterations_prefers_last_assistant_message():
    assert final_answer_after_max_iterations([]) == "Max iterations reached but no answer found."
    assert final_answer_after_max_iterations([Message(role="user", content="last user")]) == (
        "Max iterations reached but no answer found."
    )
    assert final_answer_after_max_iterations([Message(role="assistant", content="last assistant")]) == "last assistant"


def test_final_answer_after_max_iterations_summarizes_recent_tool_results():
    messages = [
        Message(role="assistant", content='{"action":"execute_shell","status":"continue"}'),
        Message(role="user", content="Tool: execute_shell\nResult:\n./bin\n./etc\n", type="tool_result"),
    ]

    result = final_answer_after_max_iterations(messages)

    assert "Max iterations reached before finish" in result
    assert "Tool: execute_shell" in result
    assert "./bin" in result
    assert "./etc" in result


def test_stream_max_iterations_message_uses_last_assistant_response():
    def parse_response(raw_response):
        return json.loads(raw_response)

    assert (
        stream_max_iterations_message(
            [{"role": "assistant", "content": '{"action_input":{"final_response":"done"}}'}],
            parse_response,
        )
        == "done"
    )
    assert (
        stream_max_iterations_message(
            [{"role": "assistant", "content": '{"thought":"still working","action_input":{}}'}],
            parse_response,
        )
        == "Max iterations. Last thought: still working"
    )
    assert (
        stream_max_iterations_message(
            [{"role": "assistant", "content": "not json"}],
            parse_response,
        )
        == "Max iterations. Last raw response: not json..."
    )
    assert stream_max_iterations_message([], parse_response) == "Max iterations reached."


def test_agent_prompting_helpers_format_tools_and_initial_system_message():
    tools = {"echo_tool": EchoTool(), "background_capable": BackgroundCapableTool()}

    tool_prompt = format_tools_for_prompt(tools)

    assert "- Name: echo_tool" in tool_prompt
    assert "- Name: background_capable" in tool_prompt

    system_message = build_initial_system_message_content(
        "System prompt",
        tools,
        "SCHEMA",
    )

    assert system_message.startswith("System prompt\n\nCurrent available tools:\n")
    assert "**Background Execution & Task Scheduling**:" in system_message
    assert "- Set `run_in_background: true` in action_input to run tasks asynchronously." in system_message
    assert system_message.endswith("Response format requirements:\nSCHEMA")


def test_agent_prompting_helpers_format_message_without_tools():
    assert format_tools_for_prompt({}) == "Current no available tools."
    assert build_initial_system_message_content("System prompt", {}, "SCHEMA") == (
        "System prompt\n\nCurrent no available tools.\n\nResponse format requirements:\nSCHEMA"
    )


def test_record_initial_system_message_builds_and_adds_system_message():
    agent = MessageRecorder()
    tools = {"echo_tool": EchoTool()}

    content = agent_prompting.record_initial_system_message(agent, "System prompt", tools, "SCHEMA")

    assert content == build_initial_system_message_content("System prompt", tools, "SCHEMA")
    assert agent.messages == [("system", content, None)]


def test_append_final_output_schema_prompt_adds_schema_only_when_present():
    base_prompt = "base format"

    assert hasattr(agent_prompting, "append_final_output_schema_prompt")
    assert agent_prompting.append_final_output_schema_prompt(base_prompt, None) == base_prompt
    assert agent_prompting.append_final_output_schema_prompt(base_prompt, {}) == base_prompt

    content = agent_prompting.append_final_output_schema_prompt(base_prompt, {"type": "object", "title": "结果"})

    assert content.startswith(base_prompt)
    assert "--- Final Output Schema ---" in content
    assert '"title": "结果"' in content
    assert "final_response" in content


def test_default_agent_output_schema_describes_agent_action_contract():
    schema = default_agent_output_schema()

    assert schema["type"] == "object"
    assert schema["required"] == ["thought", "action"]
    assert schema["properties"]["action"]["type"] == "string"
    assert schema["properties"]["action_input"]["oneOf"] == [{"type": "object"}, {"type": "string"}]
    assert schema["properties"]["status"]["enum"] == ["continue", "complete"]

    second_schema = default_agent_output_schema()
    schema["required"].append("mutated")
    assert second_schema["required"] == ["thought", "action"]


def test_get_and_parse_llm_response_records_raw_response_and_exposes_parse_errors(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
            "not json",
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)

    parsed, raw_response = get_and_parse_llm_response(agent, prompt_messages, iteration_number=1)

    assert parsed["action"] == "finish"
    assert raw_response.startswith('{"thought":"ok"')
    assert agent.messages[-1].role == "assistant"
    assert agent.messages[-1].content == raw_response

    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)
    try:
        get_and_parse_llm_response(agent, prompt_messages, iteration_number=2)
    except Exception as exc:
        assert "No valid JSON object found" in str(exc)
    else:
        raise AssertionError("expected parse failure")

    assert agent.messages[-1].role == "assistant"
    assert agent.messages[-1].content == "not json"


def test_handle_sync_parse_failure_records_feedback_or_returns_budget_error():
    agent = MessageRecorder()
    recorder = agent_error_budget.AgentErrorRecorder(
        agent,
        agent_error_budget.AgentErrorBudget(max_format_errors=2, max_tool_usage_errors=5),
    )

    should_continue, final_answer = agent_llm_response.handle_sync_parse_failure(
        agent,
        recorder,
        ValueError("bad json"),
        raw_response="raw response",
        format_prompt="SCHEMA",
        business_iterations=3,
    )

    assert should_continue is True
    assert final_answer is None
    assert recorder.budget.format_errors == 1
    assert agent.messages == [
        (
            "user",
            parse_error_feedback_message(ValueError("bad json"), "raw response", "SCHEMA"),
            "parse_error",
        )
    ]

    should_continue, final_answer = agent_llm_response.handle_sync_parse_failure(
        agent,
        recorder,
        ValueError("still bad"),
        raw_response="still raw",
        format_prompt="SCHEMA",
        business_iterations=3,
    )

    assert should_continue is False
    assert final_answer == {
        "status": "technical_error",
        "error_type": "format_error_budget_exceeded",
        "business_iterations": 3,
        "format_errors": 2,
        "tool_usage_errors": 0,
    }
    assert agent.messages == [
        (
            "user",
            parse_error_feedback_message(ValueError("bad json"), "raw response", "SCHEMA"),
            "parse_error",
        )
    ]


def test_next_sync_run_response_returns_parsed_or_parse_error_decision(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    recorder = agent_error_budget.AgentErrorRecorder(
        agent,
        agent_error_budget.AgentErrorBudget(max_format_errors=2, max_tool_usage_errors=5),
    )

    result = agent_llm_response.next_sync_run_response(
        agent,
        recorder,
        format_prompt="SCHEMA",
        iteration_number=1,
        business_iterations=0,
    )

    assert result.kind == "parsed"
    assert result.parsed_response["action_input"]["final_response"] == "done"
    assert result.should_continue is False
    assert result.final_answer is None

    retry_agent = ScriptedAgent(
        responses=["not json"],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    retry_recorder = agent_error_budget.AgentErrorRecorder(
        retry_agent,
        agent_error_budget.AgentErrorBudget(max_format_errors=2, max_tool_usage_errors=5),
    )

    retry_result = agent_llm_response.next_sync_run_response(
        retry_agent,
        retry_recorder,
        format_prompt="SCHEMA",
        iteration_number=1,
        business_iterations=0,
    )

    assert retry_result.kind == "parse_error"
    assert retry_result.parsed_response is None
    assert retry_result.should_continue is True
    assert retry_result.final_answer is None
    assert retry_agent.messages[-1].type == "parse_error"

    exhausted_agent = ScriptedAgent(
        responses=["not json"],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    exhausted_recorder = agent_error_budget.AgentErrorRecorder(
        exhausted_agent,
        agent_error_budget.AgentErrorBudget(max_format_errors=1, max_tool_usage_errors=5),
    )

    exhausted_result = agent_llm_response.next_sync_run_response(
        exhausted_agent,
        exhausted_recorder,
        format_prompt="SCHEMA",
        iteration_number=1,
        business_iterations=4,
    )

    assert exhausted_result.kind == "parse_error"
    assert exhausted_result.should_continue is False
    assert exhausted_result.final_answer == {
        "status": "technical_error",
        "error_type": "format_error_budget_exceeded",
        "business_iterations": 4,
        "format_errors": 1,
        "tool_usage_errors": 0,
    }


def test_parsed_response_or_fallback_keeps_valid_responses_and_replaces_parse_failures():
    valid_response = {"thought": "ok", "action": "finish", "action_input": {}, "status": "complete"}

    assert agent_llm_response.parsed_response_or_fallback(valid_response) is valid_response
    assert agent_llm_response.parsed_response_or_fallback(None) == build_parse_fallback_response()
    assert agent_llm_response.parsed_response_or_fallback({"error": "bad"}) == build_parse_fallback_response()


def test_parse_llm_response_with_retries_async_adds_feedback_and_keeps_first_assistant_message(tmp_path):
    agent = ScriptedAgent(
        responses=[
            "not json",
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)

    parsed_response = asyncio.run(
        parse_llm_response_with_retries_async(
            agent,
            prompt_messages,
            format_prompt="SCHEMA",
            iteration_number=1,
            max_parse_retries=3,
        )
    )

    assert parsed_response["action"] == "finish"
    assistant_messages = [message for message in agent.messages if message.role == "assistant"]
    assert [message.content for message in assistant_messages] == ["not json"]
    parse_error_messages = [message for message in agent.messages if message.type == "parse_error"]
    assert len(parse_error_messages) == 1
    assert "No valid JSON object found" in parse_error_messages[0].content


def test_next_async_run_response_returns_parsed_or_fallback(tmp_path):
    async def run_case():
        agent = ScriptedAgent(
            responses=[
                '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
            ],
            context=FlexibleContext(output=tmp_path.as_posix()),
        )

        result = await agent_llm_response.next_async_run_response(
            agent,
            format_prompt="SCHEMA",
            iteration_number=1,
        )

        assert result["action_input"]["final_response"] == "done"

        fallback_agent = ScriptedAgent(
            responses=["not json", "still not json", "bad again"],
            context=FlexibleContext(output=tmp_path.as_posix()),
        )

        fallback_result = await agent_llm_response.next_async_run_response(
            fallback_agent,
            format_prompt="SCHEMA",
            iteration_number=1,
        )

        assert fallback_result == build_parse_fallback_response()

    asyncio.run(run_case())


def test_parse_stream_llm_response_with_retries_records_stream_events_and_feedback(tmp_path):
    agent = ScriptedAgent(
        responses=[
            "not json",
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    conversation = initial_stream_conversation(agent.messages, "stream input")
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)

    parsed_response = parse_stream_llm_response_with_retries(
        agent,
        conversation,
        prompt_messages,
        format_prompt="SCHEMA",
        mode_label="Stream Mode",
        max_parse_retries=3,
    )

    assert parsed_response["action"] == "finish"
    assert conversation[0]["role"] == "system"
    assert conversation[1] == {"role": "user", "content": "stream input"}
    assert conversation[2] == {"role": "assistant", "content": "not json"}
    assert conversation[3]["role"] == "system_feedback_to_llm"
    assert "No valid JSON object found" in conversation[3]["content"]
    assert [message.content for message in agent.messages if message.role == "assistant"] == ["not json"]


def test_parse_stream_llm_response_with_retries_async_records_stream_events_and_feedback(tmp_path):
    agent = ScriptedAgent(
        responses=[
            "not json",
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    conversation = initial_stream_conversation(agent.messages, "stream input")
    prompt_messages = prepare_llm_request_messages(agent.messages, agent.history_strategy)

    parsed_response = asyncio.run(
        parse_stream_llm_response_with_retries_async(
            agent,
            conversation,
            prompt_messages,
            format_prompt="SCHEMA",
            mode_label="Async Stream Mode",
            max_parse_retries=3,
        )
    )

    assert parsed_response["action"] == "finish"
    assert conversation[0]["role"] == "system"
    assert conversation[1] == {"role": "user", "content": "stream input"}
    assert conversation[2] == {"role": "assistant", "content": "not json"}
    assert conversation[3]["role"] == "system_feedback_to_llm"
    assert "No valid JSON object found" in conversation[3]["content"]
    assert [message.content for message in agent.messages if message.role == "assistant"] == ["not json"]


def test_parse_next_stream_response_returns_parsed_response_or_fallback(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    conversation = initial_stream_conversation(agent.messages, "stream input")

    parsed_response = agent_stream_next_response.parse_next_stream_response(
        agent,
        conversation,
        format_prompt="SCHEMA",
        mode_label="Stream Mode",
        max_parse_retries=1,
    )

    assert parsed_response["action_input"]["final_response"] == "done"
    assert conversation[-1]["role"] == "assistant"

    fallback_agent = ScriptedAgent(
        responses=["not json"],
        context=FlexibleContext(output=tmp_path.as_posix()),
    )
    fallback_conversation = initial_stream_conversation(fallback_agent.messages, "stream input")

    fallback_response = agent_stream_next_response.parse_next_stream_response(
        fallback_agent,
        fallback_conversation,
        format_prompt="SCHEMA",
        mode_label="Stream Mode",
        max_parse_retries=1,
    )

    assert fallback_response == build_parse_fallback_response()
    assert fallback_conversation[-1] == {
        "role": "error",
        "content": "After 1 attempts, still unable to parse LLM response",
    }


def test_parse_next_stream_response_async_returns_parsed_response_or_fallback(tmp_path):
    async def run_case():
        agent = ScriptedAgent(
            responses=[
                '{"thought":"ok","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
            ],
            context=FlexibleContext(output=tmp_path.as_posix()),
        )
        conversation = initial_stream_conversation(agent.messages, "stream input")

        parsed_response = await agent_stream_next_response.parse_next_stream_response_async(
            agent,
            conversation,
            format_prompt="SCHEMA",
            mode_label="Async Stream Mode",
            max_parse_retries=1,
        )

        assert parsed_response["action_input"]["final_response"] == "done"
        assert conversation[-1]["role"] == "assistant"

        fallback_agent = ScriptedAgent(
            responses=["not json"],
            context=FlexibleContext(output=tmp_path.as_posix()),
        )
        fallback_conversation = initial_stream_conversation(fallback_agent.messages, "stream input")

        fallback_response = await agent_stream_next_response.parse_next_stream_response_async(
            fallback_agent,
            fallback_conversation,
            format_prompt="SCHEMA",
            mode_label="Async Stream Mode",
            max_parse_retries=1,
        )

        assert fallback_response == build_parse_fallback_response()
        assert fallback_conversation[-1] == {
            "role": "error",
            "content": "After 1 attempts, still unable to parse LLM response",
        }

    asyncio.run(run_case())


def test_run_stream_loop_appends_max_iteration_event_when_no_finish(tmp_path):
    agent = ScriptedAgent(
        responses=[
            '{"thought":"again","action":"echo_tool","action_input":{"value":"x"},"status":"continue"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        tools=[EchoTool],
        max_iterations=1,
    )
    conversation = initial_stream_conversation(agent.messages, "stream input")
    agent.add_message(
        "assistant",
        '{"thought":"keep going","action":"echo_tool","action_input":{"value":"x"},"status":"continue"}',
    )

    result = agent_stream_loops.run_stream_loop(
        agent,
        conversation,
        mode_label="Stream Mode",
        parse_next_response=lambda active_agent, active_conversation, format_prompt, mode_label: {
            "thought": "again",
            "action": "echo_tool",
            "action_input": {"value": "x"},
            "status": "continue",
        },
        handle_action=lambda active_agent, active_conversation, parsed_response, mode_label, execute_tool_func: (
            agent_stream_actions.StreamActionDecision(kind="continue")
        ),
        execute_tool_func=agent._execute_tool,
    )

    assert result is conversation
    assert conversation[-1] == {"role": "assistant", "content": "Max iterations. Last thought: keep going"}


def test_agent_history_helper_applies_strategy_and_falls_back_on_errors():
    system = Message(role="system", content="system")
    first = Message(role="user", content="first")
    second = Message(role="assistant", content="second")

    assert prepare_llm_request_messages([system, first, second], history_strategy=KeepLastN(1)) == [system, second]
    assert prepare_llm_request_messages([system, first, second], history_strategy=BrokenHistoryStrategy()) == [
        system,
        first,
        second,
    ]
    assert prepare_llm_request_messages([first, second], history_strategy=KeepLastN(1)) == [first, second]


def test_baseagent_uses_agent_history_helper_without_wrapper():
    assert "_prepare_llm_request_messages" not in BaseAgent.__dict__


def test_baseagent_uses_agent_error_budget_helper_without_wrapper():
    assert "_technical_error_result" not in BaseAgent.__dict__


def test_baseagent_uses_tool_usage_error_helper_without_wrapper():
    assert "_is_tool_usage_error_result" not in BaseAgent.__dict__


def test_baseagent_uses_agent_prompting_format_helper_without_wrapper():
    assert "_format_tools_for_prompt" not in BaseAgent.__dict__


def test_baseagent_uses_agent_logging_registration_helper_without_wrapper():
    assert "_register_agent_tree_node" not in BaseAgent.__dict__


def test_baseagent_uses_tool_initialization_helper_without_wrapper():
    assert "_initialize_tools_from_list" not in BaseAgent.__dict__


def test_build_tools_by_name_initializes_tools_and_indexes_by_name():
    context = FlexibleContext()

    assert tool_initialization.build_tools_by_name([], context, owner_name="Owner") == {}

    tools = tool_initialization.build_tools_by_name([EchoTool, AlternateEchoTool()], context, owner_name="Owner")

    assert sorted(tools) == ["alternate_echo", "echo_tool"]
    assert tools["echo_tool"].context is context
    assert tools["alternate_echo"].context is context


def test_baseagent_uses_initial_prompt_helper_without_wrapper():
    assert "_build_initial_system_message_content" not in BaseAgent.__dict__


def test_baseagent_uses_agent_logging_setup_helper_without_wrapper():
    assert "_setup_output_paths" not in BaseAgent.__dict__


def test_initialize_base_agent_state_sets_constructor_fields(tmp_path):
    class BareAgent:
        pass

    agent = BareAgent()
    context = FlexibleContext(output=tmp_path.as_posix())
    filters = [{"role": "tool"}]
    output_schema = {"type": "object", "properties": {"answer": {"type": "string"}}}

    agent_initialization.initialize_base_agent_state(
        agent,
        llm_client=None,
        tools=[EchoTool],
        system_prompt="System",
        output_schema=output_schema,
        max_iterations=7,
        history_strategy="history",
        messages_filters=filters,
        context=context,
        agent_instance_name="Worker",
        owner_name="OwnerClass",
    )

    assert agent.context is context
    assert isinstance(agent.llm_client, LLMClient)
    assert agent.tool_configs == [EchoTool]
    assert agent.system_prompt == "System"
    assert agent.max_iterations == 7
    assert agent.history_strategy == "history"
    assert agent.messages_filters is filters
    assert agent.background_tasks == {}
    assert agent.background_jobs == {}
    assert sorted(agent.tools) == ["echo_tool"]
    assert agent.tools["echo_tool"].context is context
    assert agent.output_schema is output_schema
    assert agent.final_output_schema is None
    assert agent.name == "Worker"
    assert agent.messages_log_path.endswith("Worker_logs/message.jsonl")


def test_baseagent_uses_auto_tool_helpers_without_wrappers():
    assert "_auto_execute_tools" not in BaseAgent.__dict__
    assert "_aauto_execute_tools" not in BaseAgent.__dict__


def test_baseagent_uses_bound_tool_executor_without_wrapper_methods(tmp_path):
    agent = ScriptedAgent(
        responses=[],
        context=FlexibleContext(output=tmp_path.as_posix(), history_tool_keep_chars=4),
        tools=[EchoTool],
    )

    assert "_execute_tool" not in BaseAgent.__dict__
    assert "_execute_tool_async" not in BaseAgent.__dict__
    assert agent._execute_tool("echo_tool", {"value": "abcdef"}).endswith(
        "abcd\n[Tool result truncated before history: kept 4 of 6 characters]"
    )


def test_record_user_input_message_adds_message_and_skips_empty_input(capsys):
    agent = MessageRecorder()

    assert record_user_input_message(agent, "hello") is True
    assert agent.messages == [("user", "hello", None)]
    captured = capsys.readouterr().out
    assert "User input:\n hello" in captured
    assert "Current context:\n" in captured

    assert record_user_input_message(agent, None) is False
    assert agent.messages == [("user", "hello", None)]


def test_record_stream_user_input_message_adds_message_and_skips_empty_input(capsys):
    agent = MessageRecorder()

    assert record_stream_user_input_message(agent, "stream hello") is True
    assert agent.messages == [("user", "stream hello", None)]
    captured = capsys.readouterr().out
    assert "Stream input:\n stream hello" in captured

    assert record_stream_user_input_message(agent, None) is False
    assert agent.messages == [("user", "stream hello", None)]


def test_add_user_tool_messages_writes_content_and_message_type():
    agent = MessageRecorder()

    count = add_user_tool_messages(agent, [("content", "tool_result"), ("bad", "tool_result_error")])

    assert count == 2
    assert agent.messages == [
        ("user", "content", "tool_result"),
        ("user", "bad", "tool_result_error"),
    ]


def test_prepare_run_inputs_records_user_and_auto_tools():
    agent = MessageRecorder()
    tools = {"echo_tool": EchoTool()}

    count = agent_user_input.prepare_run_inputs(
        agent,
        "hello",
        [{"name": "echo_tool", "input": {"value": "ok"}}],
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert count == 1
    assert agent.messages == [
        ("user", "hello", None),
        ("user", 'Tool: echo_tool\nParameters: {"value": "ok"}\nResult:\n ok', "tool_result"),
    ]


def test_prepare_run_inputs_async_records_user_and_auto_tools():
    async def run_case():
        agent = MessageRecorder()
        tools = {"async_echo_tool": AsyncEchoTool()}

        count = await agent_user_input.prepare_run_inputs_async(
            agent,
            "hello",
            [{"name": "async_echo_tool", "input": {"value": "ok"}}],
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )

        assert count == 1
        assert agent.messages == [
            ("user", "hello", None),
            ("user", 'Tool: async_echo_tool\nParameters: {"value": "ok"}\nResult:\n async:ok', "tool_result"),
        ]

    asyncio.run(run_case())


def test_add_finish_blocked_by_background_note_writes_system_note():
    agent = MessageRecorder()

    message = add_finish_blocked_by_background_note(agent, async_mode=True)

    assert message == finish_blocked_by_background_message(async_mode=True)
    assert agent.messages == [("user", message, "system_note")]


def test_add_background_task_started_result_writes_tool_result():
    agent = MessageRecorder()

    assert hasattr(agent_user_input, "add_background_task_started_result")
    message = agent_user_input.add_background_task_started_result(agent, "scan", "scan_ab12cd", sync=True)

    assert message == background_task_started_message("scan", "scan_ab12cd", sync=True)
    assert agent.messages == [("user", message, "tool_result")]


def test_add_tool_result_message_writes_tool_result():
    agent = MessageRecorder()

    assert hasattr(agent_user_input, "add_tool_result_message")
    message = agent_user_input.add_tool_result_message(agent, "tool output")

    assert message == "tool output"
    assert agent.messages == [("user", "tool output", "tool_result")]


def test_agent_response_message_helpers_format_validation_errors():
    assert invalid_action_input_message("echo_tool", "oops") == (
        "Error: 'action_input' for tool 'echo_tool' is invalid or missing "
        "(requires a dictionary), received <class 'str'>."
    )
    assert stream_tool_input_error_message("echo_tool", "x" * 120) == (
        "Error: Tool 'echo_tool' expects 'action_input' to be a dictionary, "
        "received <class 'str'>: " + ("x" * 100) + "..."
    )
    assert status_mismatch_message("scan", "complete") == (
        "Error: Your response is inconsistent. If action is 'scan', status should be "
        "'complete' if action is 'finish' else 'continue', but received 'complete'."
    )
    assert status_mismatch_message("scan", "complete", stream=True) == (
        "Error: Response is inconsistent. If action is 'scan', status should be continue, but received 'complete'."
    )


def test_agent_action_helpers_classify_actions_and_validate_tool_input():
    assert classify_agent_action("wait", {}, "continue") == "wait"
    assert classify_agent_action("finish", {"final_response": "done"}, "complete") == "finish"
    assert classify_agent_action("finish", {"final_response": "done"}, "pending") == "finish"
    assert classify_agent_action("echo_tool", {"value": "ok"}, "continue") == "tool"
    assert classify_agent_action("", {}, "continue") == "invalid"
    assert classify_agent_action("echo_tool", {"value": "ok"}, "complete") == "invalid"
    assert classify_agent_action("finish", {"value": "ok"}, "continue") == "invalid"

    assert has_valid_tool_input({"value": "ok"})
    assert not has_valid_tool_input("not a dict")


def test_parse_agent_action_extracts_fields_and_classification():
    assert hasattr(agent_actions, "parse_agent_action")
    parsed = agent_actions.parse_agent_action(
        {
            "action": "echo_tool",
            "action_input": {"value": "ok"},
            "status": "continue",
            "thought": "ignored",
        }
    )

    assert parsed.action == "echo_tool"
    assert parsed.action_input == {"value": "ok"}
    assert parsed.status == "continue"
    assert parsed.kind == "tool"


def test_parse_agent_action_derives_redundant_status():
    tool_response = {"action": "echo_tool", "action_input": {"value": "ok"}}
    finish_response = {"action": "finish", "action_input": {"final_response": "done"}}

    assert agent_actions.parse_agent_action(tool_response).kind == "tool"
    assert tool_response["status"] == "continue"
    assert agent_actions.parse_agent_action(finish_response).kind == "finish"
    assert finish_response["status"] == "complete"


def test_parse_agent_action_moves_stray_tool_parameters_into_action_input():
    response = {"action": "execute_shell", "command": "cat file", "status": "continue"}

    parsed = agent_actions.parse_agent_action(response)

    assert parsed.kind == "tool"
    assert parsed.action_input == {"command": "cat file"}
    assert response["action_input"] == {"command": "cat file"}


def test_json_parser_accepts_first_json_object_and_direct_verifier_payload(tmp_path):
    agent = ScriptedAgent(
        [],
        context=FlexibleContext(
            output=tmp_path.as_posix(),
            verification_kind="internal_agent_confirmation",
        ),
    )
    response = '{"thought":"done","action":"finish","action_input":{"final_response":"done"}} {"ignored":"trailing"}'

    parsed = agent._parse_llm_response(response)

    assert parsed["action"] == "finish"

    direct = {
        "candidate_id": "candidate-1",
        "grade": "probable",
        "artifact_correct": "partial",
        "source_controlled": "partial",
        "chain_complete": "partial",
        "security_impact": "partial",
    }
    parsed = agent._parse_llm_response(json.dumps(direct))

    assert parsed["action"] == "finish"
    assert parsed["action_input"]["final_response"] == direct


def test_json_parser_repairs_unescaped_quote_inside_reasoning_string(tmp_path):
    agent = ScriptedAgent([], context=FlexibleContext(output=tmp_path.as_posix()))
    response = (
        '{"thought":"The call system("/sbin/reboot") uses a constant.",'
        '"action":"execute_shell","action_input":{"command":"ls"},'
        '"status":"continue"}'
    )

    parsed = agent._parse_llm_response(response)

    assert parsed["action"] == "execute_shell"
    assert 'system("/sbin/reboot")' in parsed["thought"]


def test_json_parser_repairs_control_character_inside_string(tmp_path):
    agent = ScriptedAgent([], context=FlexibleContext(output=tmp_path.as_posix()))
    response = (
        '{"thought":"first line\nsecond line",'
        '"action":"finish","action_input":{"final_response":"done"}}'
    )

    parsed = agent._parse_llm_response(response)

    assert parsed["thought"] == "first line\nsecond line"


def test_json_parser_recovers_action_from_malformed_thought_wrapper(tmp_path):
    agent = ScriptedAgent([], context=FlexibleContext(output=tmp_path.as_posix()))
    response = (
        '{"thought":"bad "quoted, thought","action":"execute_shell",'
        '"action_input":{"command":"ls"},"status":"continue"}'
    )

    parsed = agent._parse_llm_response(response)

    assert parsed["action"] == "execute_shell"
    assert parsed["action_input"] == {"command": "ls"}
    assert parsed["status"] == "continue"


def test_json_parser_normalizes_inverted_tool_field(tmp_path):
    agent = ScriptedAgent([], context=FlexibleContext(output=tmp_path.as_posix()))

    parsed = agent._parse_llm_response(
        '{"thought":"inspect","execute_shell":{"command":"ls"}}'
    )

    assert parsed["action"] == "execute_shell"
    assert parsed["action_input"] == {"command": "ls"}


def test_background_response_message_helpers_format_task_lifecycle_messages():
    assert background_task_started_message("scan", "scan_ab12cd") == (
        "Background task started. Task name: 'scan', task ID: 'scan_ab12cd'. "
        "You can continue with other operations; the result will arrive automatically later."
    )
    assert background_task_started_message("scan", "scan_ab12cd", sync=True) == (
        "Background task started. Task Name: 'scan', Task ID: 'scan_ab12cd'. "
        "You can continue with other operations; the result will be provided automatically later."
    )
    assert background_job_completed_message("scan_ab12cd", "scan", '{"path": "fw"}', "ok") == (
        "Background job 'scan_ab12cd' (scan) has completed.\nParameters: {\"path\": \"fw\"}\nResult:\nok"
    )
    assert background_job_failed_message("scan_ab12cd", "scan", "{}", RuntimeError("boom")) == (
        "Background job 'scan_ab12cd' (scan) failed.\nParameters: {}\nError: RuntimeError: boom"
    )
    assert background_job_missing_result_message("scan_ab12cd") == (
        "Background job 'scan_ab12cd' finished but no result was found in its queue."
    )
    assert background_task_completed_message("scan_ab12cd", "ok") == "Background task 'scan_ab12cd' has completed.\nResult:\nok"
    assert background_task_failed_message("scan_ab12cd", RuntimeError("boom")) == (
        "Background task 'scan_ab12cd' failed.\nError: RuntimeError: boom"
    )
    assert wait_without_background_message() == (
        "Warning: You used the 'wait' action, but there are no background jobs running. "
        "Please choose another action or use 'finish' to complete the task."
    )
    assert wait_without_background_message(async_mode=True) == (
        "Warning: You used the 'wait' action, but there are no background tasks running. "
        "Please choose another action or use 'finish' to complete the task."
    )
    assert finish_blocked_by_background_message() == (
        "System Note: Your request to finish is acknowledged, but background jobs are still running. "
        "The system will wait for them to complete before generating the final summary. "
        "To explicitly wait without finishing, use the 'wait' action next time."
    )
    assert finish_blocked_by_background_message(async_mode=True) == (
        "System Note: Your request to finish is acknowledged. "
        "The system will now wait for all background tasks to complete before generating the final summary. "
        "To explicitly wait without finishing, use the 'wait' action next time."
    )


def test_resume_background_waiting_after_injected_result():
    assert hasattr(background_jobs, "resume_background_waiting_after_injected_result")
    assert background_jobs.resume_background_waiting_after_injected_result(True, True) is False
    assert background_jobs.resume_background_waiting_after_injected_result(True, False) is True
    assert background_jobs.resume_background_waiting_after_injected_result(False, True) is False


def test_is_background_tool_detects_background_task_capability():
    assert hasattr(background_jobs, "is_background_tool")
    assert background_jobs.is_background_tool(BackgroundAsyncEchoTool()) is True
    assert background_jobs.is_background_tool(EchoTool()) is False
    assert background_jobs.is_background_tool(None) is False


def test_background_job_result_message_formats_success_error_and_missing_results():
    result_queue = queue.Queue()
    result_queue.put(("success", "ok"))
    content, message_type = background_job_result_message(
        "scan_ab12cd",
        {
            "queue": result_queue,
            "tool_name": "scan",
            "tool_input": {"path": "fw"},
        },
    )
    assert content == "Background job 'scan_ab12cd' (scan) has completed.\nParameters: {\"path\": \"fw\"}\nResult:\nok"
    assert message_type == "background_tool_result"

    result_queue = queue.Queue()
    result_queue.put(("error", RuntimeError("boom")))
    content, message_type = background_job_result_message(
        "scan_ab12cd",
        {
            "queue": result_queue,
            "tool_name": "scan",
            "tool_input": {},
        },
    )
    assert content == "Background job 'scan_ab12cd' (scan) failed.\nParameters: {}\nError: RuntimeError: boom"
    assert message_type == "background_tool_result"

    content, message_type = background_job_result_message(
        "scan_ab12cd",
        {
            "queue": queue.Queue(),
            "tool_name": "scan",
            "tool_input": {},
        },
    )
    assert content == "Background job 'scan_ab12cd' finished but no result was found in its queue."
    assert message_type == "background_tool_error"


def test_background_task_result_message_formats_success_and_errors():
    async def run_success():
        task = asyncio.create_task(AsyncEchoTool().aexecute("ok"))
        content, message_type = await background_task_result_message("scan_ab12cd", task)
        assert content == "Background task 'scan_ab12cd' has completed.\nResult:\nasync:ok"
        assert message_type == "background_tool_result"

    async def run_error():
        async def fail():
            raise RuntimeError("boom")

        task = asyncio.create_task(fail())
        content, message_type = await background_task_result_message("scan_ab12cd", task)
        assert content == "Background task 'scan_ab12cd' failed.\nError: RuntimeError: boom"
        assert message_type == "background_tool_error"

    asyncio.run(run_success())
    asyncio.run(run_error())


def test_remove_completed_background_items_deletes_only_completed_ids():
    items = {"running": object(), "done-1": object(), "done-2": object()}

    assert hasattr(background_results, "remove_completed_background_items")
    removed = background_results.remove_completed_background_items(items, ["done-1", "missing", "done-2"])

    assert removed == 2
    assert set(items) == {"running"}


def test_inject_completed_background_jobs_records_messages_and_removes_completed():
    class FinishedThread:
        def is_alive(self):
            return False

    class RunningThread:
        def is_alive(self):
            return True

    result_queue = queue.Queue()
    result_queue.put(("success", "ok"))
    jobs = {
        "done": {
            "thread": FinishedThread(),
            "queue": result_queue,
            "tool_name": "scan",
            "tool_input": {"path": "fw"},
        },
        "running": {
            "thread": RunningThread(),
            "queue": queue.Queue(),
            "tool_name": "scan",
            "tool_input": {},
        },
    }
    agent = MessageRecorder()

    injected = inject_completed_background_jobs(agent, jobs)

    assert injected is True
    assert list(jobs) == ["running"]
    assert agent.messages == [
        (
            "user",
            "Background job 'done' (scan) has completed.\nParameters: {\"path\": \"fw\"}\nResult:\nok",
            "background_tool_result",
        )
    ]


def test_handle_run_background_jobs_waits_or_resumes_after_injected_result():
    class FinishedThread:
        def is_alive(self):
            return False

    class RunningThread:
        def is_alive(self):
            return True

    sleeps = []
    running_jobs = {
        "running": {
            "thread": RunningThread(),
            "queue": queue.Queue(),
            "tool_name": "scan",
            "tool_input": {},
        }
    }
    agent = MessageRecorder()

    result = agent_run_background.handle_run_background_jobs(
        agent,
        running_jobs,
        is_waiting_for_jobs=True,
        sleep_func=sleeps.append,
    )

    assert result.is_waiting is True
    assert result.should_continue is True
    assert sleeps == [1]
    assert agent.messages == []

    result_queue = queue.Queue()
    result_queue.put(("success", "ok"))
    finished_jobs = {
        "done": {
            "thread": FinishedThread(),
            "queue": result_queue,
            "tool_name": "scan",
            "tool_input": {"path": "fw"},
        }
    }

    result = agent_run_background.handle_run_background_jobs(
        agent,
        finished_jobs,
        is_waiting_for_jobs=True,
        sleep_func=sleeps.append,
    )

    assert result.is_waiting is False
    assert result.should_continue is False
    assert finished_jobs == {}
    assert agent.messages[-1] == (
        "user",
        "Background job 'done' (scan) has completed.\nParameters: {\"path\": \"fw\"}\nResult:\nok",
        "background_tool_result",
    )


def test_inject_completed_background_tasks_records_messages_and_removes_completed():
    async def run_success():
        running = asyncio.create_task(asyncio.sleep(1))
        done = asyncio.create_task(AsyncEchoTool().aexecute("ok"))
        await done
        tasks = {"done": done, "running": running}
        agent = MessageRecorder()

        try:
            injected = await inject_completed_background_tasks(agent, tasks)
        finally:
            running.cancel()

        assert injected is True
        assert list(tasks) == ["running"]
        assert agent.messages == [
            (
                "user",
                "Background task 'done' has completed.\nResult:\nasync:ok",
                "background_tool_result",
            )
        ]

    asyncio.run(run_success())


def test_handle_run_background_tasks_waits_or_resumes_after_injected_result():
    async def run_case():
        sleeps = []

        async def sleep_stub(delay):
            sleeps.append(delay)

        running = asyncio.create_task(asyncio.sleep(1))
        done = asyncio.create_task(AsyncEchoTool().aexecute("ok"))
        await done
        agent = MessageRecorder()

        try:
            tasks = {"running": running}
            result = await agent_run_background.handle_run_background_tasks(
                agent,
                tasks,
                is_waiting_for_tasks=True,
                sleep_func=sleep_stub,
            )

            assert result.is_waiting is True
            assert result.should_continue is True
            assert sleeps == [0.5]
            assert agent.messages == []

            tasks = {"done": done}
            result = await agent_run_background.handle_run_background_tasks(
                agent,
                tasks,
                is_waiting_for_tasks=True,
                sleep_func=sleep_stub,
            )

            assert result.is_waiting is False
            assert result.should_continue is False
            assert tasks == {}
            assert agent.messages[-1] == (
                "user",
                "Background task 'done' has completed.\nResult:\nasync:ok",
                "background_tool_result",
            )
        finally:
            if not running.done():
                running.cancel()

    asyncio.run(run_case())


def test_format_tool_result_for_history_normalizes_empty_values_and_truncates():
    context = FlexibleContext(history_tool_keep_chars="12")
    assert hasattr(tool_result_formatting, "tool_result_keep_chars")
    assert tool_result_formatting.tool_result_keep_chars(context) == 12
    assert tool_result_formatting.tool_result_keep_chars(FlexibleContext(history_tool_keep_chars="bad")) == 3000

    assert (
        format_tool_result_for_history("echo_tool", {"value": "x"}, None, keep_chars=3000)
        == 'Tool: echo_tool\nParameters: {"value": "x"}\nResult:\n <No return value>'
    )
    assert (
        format_tool_result_for_history("echo_tool", {"value": "x"}, "   ", keep_chars=3000)
        == 'Tool: echo_tool\nParameters: {"value": "x"}\nResult:\n <Empty string>'
    )

    formatted = format_tool_result_for_history("echo_tool", {"value": "abcdef"}, "abcdef", keep_chars=3)

    assert formatted == (
        'Tool: echo_tool\nParameters: {"value": "abcdef"}\nResult:\n abc\n'
        "[Tool result truncated before history: kept 3 of 6 characters]"
    )


def test_initialize_tools_from_list_instantiates_deduplicates_and_rebinds_context():
    context = FlexibleContext(output="runtime-output")
    stale_context = FlexibleContext(output="old-output")
    existing_tool = AlternateEchoTool(context=stale_context)

    tools = initialize_tools_from_list(
        [EchoTool, EchoTool, existing_tool, existing_tool, MissingExecuteTool()],
        context,
        owner_name="TestAgent",
    )

    assert [tool.name for tool in tools] == ["echo_tool", "alternate_echo"]
    assert tools[0].context is context
    assert tools[1] is existing_tool
    assert existing_tool.context is context


def test_configure_agent_logging_sets_child_context_and_message_log_path(tmp_path):
    parent_log_dir = tmp_path / "parent_logs"
    context = FlexibleContext(agent_log_dir=parent_log_dir.as_posix(), agent_id="parent-1")

    message_log_path = configure_agent_logging(context, "Worker Agent.1")

    assert context.get("parent_agent_id") == "parent-1"
    assert context.get("agent_name") == "Worker Agent.1"
    assert context.get("agent_id").startswith("Worker_Agent_1-")
    assert context.get("agent_log_dir") == (parent_log_dir / "subagents" / "Worker_Agent_1_logs").as_posix()
    assert message_log_path == (parent_log_dir / "subagents" / "Worker_Agent_1_logs" / "message.jsonl").as_posix()


def test_register_agent_tree_node_writes_focus_record(tmp_path):
    agent_tree = tmp_path / "tree" / "agent_tree.jsonl"
    context = FlexibleContext(
        agent_tree_enabled=True,
        agent_tree_path=agent_tree.as_posix(),
        agent_id="child-1",
        agent_name="ChildAgent",
        parent_agent_id="root-1",
        agent_log_dir=(tmp_path / "child_logs").as_posix(),
        task_summary="Inspect web handler evidence",
        task_index=2,
        current_dir="/firmware/www",
        file_path="/firmware/www/apply.cgi",
        stage="triage",
    )

    register_agent_tree_node(context, agent_class="BaseAgent")

    records = [json.loads(line) for line in agent_tree.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    record = records[0]
    assert record["agent_id"] == "child-1"
    assert record["agent_name"] == "ChildAgent"
    assert record["agent_class"] == "BaseAgent"
    assert record["parent_agent_id"] == "root-1"
    assert record["agent_log_dir"] == (tmp_path / "child_logs").as_posix()
    assert record["created_at"]
    assert record["task"] == {
        "summary": "Inspect web handler evidence",
        "index": 2,
    }
    assert record["focus"] == {
        "base_path": None,
        "current_dir": "/firmware/www",
        "file_path": "/firmware/www/apply.cgi",
        "file_name": None,
        "stage": "triage",
    }


def test_initialize_agent_identity_sets_name_log_path_and_tree_record(tmp_path):
    agent_tree = tmp_path / "tree" / "agent_tree.jsonl"
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        agent_tree_enabled=True,
        agent_tree_path=agent_tree.as_posix(),
        current_dir="/firmware/bin",
    )
    agent = MessageRecorder()
    agent.context = context

    name = agent_logging.initialize_agent_identity(agent, "Worker Agent", "WorkerClass")

    assert name == "Worker Agent"
    assert agent.name == "Worker Agent"
    assert agent.messages_log_path == (tmp_path / "Worker_Agent_logs" / "message.jsonl").as_posix()

    records = [json.loads(line) for line in agent_tree.read_text(encoding="utf-8").splitlines()]
    assert records[0]["agent_name"] == "Worker Agent"
    assert records[0]["agent_class"] == "WorkerClass"
    assert records[0]["focus"]["current_dir"] == "/firmware/bin"


def test_execute_tool_formats_success_missing_and_failed_results():
    echo = EchoTool()
    failing = FailingTool()
    tools = {echo.name: echo, failing.name: failing}

    assert (
        execute_tool(tools, "echo_tool", {"value": "ok"}, keep_chars=3000)
        == 'Tool: echo_tool\nParameters: {"value": "ok"}\nResult:\n ok'
    )
    assert execute_tool(tools, "missing_tool", {}, keep_chars=3000) == (
        "[Tool Usage Error: unknown_tool] Tool 'missing_tool' does not exist. "
        "Available tools: ['echo_tool', 'failing_tool']"
    )
    assert execute_tool(tools, "failing_tool", {}, keep_chars=3000) == (
        'Tool: failing_tool\nParameters: {}\nResult:\n [Tool Usage Error: tool_execution_failed] RuntimeError: boom'
    )


def test_execute_tool_async_uses_aexecute_and_formats_errors():
    async_echo = AsyncEchoTool()
    failing = FailingTool()
    tools = {async_echo.name: async_echo, failing.name: failing}

    assert (
        asyncio.run(execute_tool_async(tools, "async_echo_tool", {"value": "ok"}, keep_chars=3000))
        == 'Tool: async_echo_tool\nParameters: {"value": "ok"}\nResult:\n async:ok'
    )
    assert asyncio.run(execute_tool_async(tools, "missing_tool", {}, keep_chars=3000)) == (
        "[Tool Usage Error: unknown_tool] Tool 'missing_tool' does not exist. "
        "Available tools: ['async_echo_tool', 'failing_tool']"
    )
    assert asyncio.run(execute_tool_async(tools, "failing_tool", {}, keep_chars=3000)) == (
        'Tool: failing_tool\nParameters: {}\nResult:\n [Tool Usage Error: tool_execution_failed] RuntimeError: boom'
    )


def test_tool_execution_writes_structured_runtime_metrics(tmp_path):
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        llm_overrides={"token_run_id": "fw-001/full/trial-1"},
    )
    sync_tool = EchoTool(context)
    async_tool = AsyncEchoTool(context)

    execute_tool({sync_tool.name: sync_tool}, sync_tool.name, {"value": "ok"}, keep_chars=3000)
    asyncio.run(
        execute_tool_async(
            {async_tool.name: async_tool},
            async_tool.name,
            {"value": "ok"},
            keep_chars=3000,
        )
    )

    records = [
        json.loads(line)
        for line in (tmp_path / "runtime_metrics.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [record["tool"] for record in records] == ["echo_tool", "async_echo_tool"]
    assert all(record["event"] == "tool_call" for record in records)
    assert all(record["status"] == "success" for record in records)
    assert all(record["run_id"] == "fw-001/full/trial-1" for record in records)
    assert all(record["latency_seconds"] >= 0 for record in records)
    assert all(record["input_bytes"] > 0 and record["output_bytes"] > 0 for record in records)


def test_build_tool_executors_bind_tools_and_context_keep_chars():
    class ToolAgent:
        pass

    agent = ToolAgent()
    agent.context = FlexibleContext(history_tool_keep_chars=4)
    agent.tools = {
        "echo_tool": EchoTool(),
        "async_echo_tool": AsyncEchoTool(),
    }

    sync_execute, async_execute = tool_execution.build_tool_executors(agent)

    assert sync_execute("echo_tool", {"value": "abcdef"}).endswith(
        "abcd\n[Tool result truncated before history: kept 4 of 6 characters]"
    )
    assert asyncio.run(async_execute("async_echo_tool", {"value": "abcdef"})).endswith(
        "asyn\n[Tool result truncated before history: kept 4 of 12 characters]"
    )


def test_run_auto_tools_returns_tool_result_messages_and_skips_missing_names():
    echo = EchoTool()
    tools = {echo.name: echo}

    messages = run_auto_tools(
        [
            {"name": "echo_tool", "input": {"value": "by-name"}},
            {"tool_name": "echo_tool", "tool_input": {"value": "by-tool-name"}},
            {"input": {"value": "missing-name"}},
        ],
        lambda tool_name, tool_input: execute_tool(tools, tool_name, tool_input, keep_chars=3000),
    )

    assert sorted(messages) == [
        ('Tool: echo_tool\nParameters: {"value": "by-name"}\nResult:\n by-name', "tool_result"),
        ('Tool: echo_tool\nParameters: {"value": "by-tool-name"}\nResult:\n by-tool-name', "tool_result"),
    ]


def test_run_auto_tools_async_returns_tool_result_messages_and_skips_missing_names():
    async_echo = AsyncEchoTool()
    tools = {async_echo.name: async_echo}

    messages = asyncio.run(
        run_auto_tools_async(
            [
                {"name": "async_echo_tool", "input": {"value": "by-name"}},
                {"tool_name": "async_echo_tool", "tool_input": {"value": "by-tool-name"}},
                {"input": {"value": "missing-name"}},
            ],
            lambda tool_name, tool_input: execute_tool_async(tools, tool_name, tool_input, keep_chars=3000),
        )
    )

    assert sorted(messages) == [
        ('Tool: async_echo_tool\nParameters: {"value": "by-name"}\nResult:\n async:by-name', "tool_result"),
        (
            'Tool: async_echo_tool\nParameters: {"value": "by-tool-name"}\nResult:\n async:by-tool-name',
            "tool_result",
        ),
    ]


def test_arun_starts_async_background_task_and_injects_result(tmp_path):
    agent = ScriptedAgent(
        responses=[
            (
                '{"thought":"start bg","action":"background_async_echo",'
                '"action_input":{"value":"ok"},"status":"continue"}'
            ),
            '{"thought":"wait","action":"wait","action_input":{},"status":"continue"}',
            '{"thought":"done","action":"finish","action_input":{"final_response":"done"},"status":"complete"}',
        ],
        context=FlexibleContext(output=tmp_path.as_posix()),
        tools=[BackgroundAsyncEchoTool],
        max_iterations=3,
    )

    assert asyncio.run(agent.arun("test")) == "done"
    assert any(
        message.type == "background_tool_result" and "async:ok" in message.content
        for message in agent.messages
    )


def test_start_background_job_runs_tool_in_named_daemon_thread():
    tool = EchoTool()

    task_id, job_info = start_background_job("echo_tool", {"value": "ok"}, tool)

    assert task_id.startswith("echo_tool_")
    assert len(task_id.removeprefix("echo_tool_")) == 6
    assert job_info["thread"].name == f"BGToolThread-{task_id}"
    assert job_info["thread"].daemon is True
    assert job_info["tool_name"] == "echo_tool"
    assert job_info["tool_input"] == {"value": "ok"}

    job_info["thread"].join(timeout=1)
    assert not job_info["thread"].is_alive()
    assert job_info["queue"].get_nowait() == ("success", "ok")


def test_start_background_job_captures_tool_exceptions():
    task_id, job_info = start_background_job("failing_tool", {}, FailingTool())

    job_info["thread"].join(timeout=1)
    status, error = job_info["queue"].get_nowait()

    assert task_id.startswith("failing_tool_")
    assert status == "error"
    assert isinstance(error, RuntimeError)
    assert str(error) == "boom"
