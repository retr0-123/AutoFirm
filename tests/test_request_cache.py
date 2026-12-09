import asyncio
import json
import threading
import time
from pathlib import Path

import httpx
import openai
import pytest

from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.llmclient import LLMClient, LLMTransportError, reset_llm_circuit
from auto_firm_agent.agent_core.agent.error_budget import AgentErrorRecorder
from auto_firm_agent.agent_core.agent.llm_response import next_sync_run_response
from auto_firm_agent.agent_core.agent.run_loops import run_sync_loop
from auto_firm_agent.agent_core.request_cache import JsonCache
from auto_firm_agent.agent_core.tools.execution import execute_tool
from auto_firm_agent.agent_core.tools.execution import execute_tool_async


class FakeCompletions:
    def __init__(self) -> None:
        self.calls = 0
        self.kwargs = []

    def create(self, **kwargs):
        self.calls += 1
        self.kwargs.append(kwargs)
        return type("Response", (), {
            "usage": type("Usage", (), {
                "prompt_tokens": 3,
                "completion_tokens": 4,
                "total_tokens": 7,
            })(),
            "choices": [type("Choice", (), {
                "message": type("Message", (), {"content": f"ok-{self.calls}"})(),
            })()],
        })()


class AsyncFakeCompletions:
    def __init__(self, completions: FakeCompletions) -> None:
        self.completions = completions

    async def create(self, **kwargs):
        return self.completions.create(**kwargs)


def make_llm_client(
    tmp_path: Path,
    *,
    run_id: str = "run-1",
    enabled: bool = True,
    cache_dir: Path | None = None,
    budget_usd: float | None = None,
) -> tuple[LLMClient, FakeCompletions]:
    completions = FakeCompletions()
    client = LLMClient(llm_overrides={
        "api_key": "test-key",
        "base_url": "https://example.invalid/v1",
        "model": "test-model",
        "temperature": 0,
        "seed": 42,
        "token_usage_path": (tmp_path / "usage.jsonl").as_posix(),
        "token_run_id": run_id,
        "request_cache_enabled": enabled,
        "budget_usd": budget_usd,
        "budget_max_output_tokens": 256,
    })
    if cache_dir is not None:
        client.llm_overrides["request_cache_dir"] = cache_dir.as_posix()
        client.llm_overrides["budget_price_table"] = (tmp_path / "prices.json").as_posix()
        client._override_key = json.dumps(client.llm_overrides, sort_keys=True, default=str)
    fake_client = type("Client", (), {})()
    fake_client.chat = type("Chat", (), {})()
    fake_client.chat.completions = completions
    provider_config = {
        "client": fake_client,
        "async_client": fake_client,
        "model": "test-model",
        "temperature": 0,
    }
    client._provider_cache["openai"] = provider_config
    client._load_provider = lambda provider_name: provider_config
    return client, completions


def _write_price_table(path: Path) -> None:
    path.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "models": {
            "test-model": {
                "input_per_million_usd": 1,
                "output_per_million_usd": 2,
                "cached_input_per_million_usd": 0.1,
            }
        },
    }), encoding="utf-8")


def test_json_cache_persists_values_by_namespace(tmp_path):
    first = JsonCache(tmp_path / "cache.sqlite", namespace="one")
    second = JsonCache(tmp_path / "cache.sqlite", namespace="two")
    first.set("key", {"value": "alpha"})

    assert first.get("key") == {"value": "alpha"}
    assert second.get("key") is None


def test_llm_cache_reuses_identical_request_within_run(tmp_path):
    client, completions = make_llm_client(tmp_path)
    messages = [{"role": "user", "content": "hello"}]

    first = client.invoke(messages)
    second = client.invoke(messages)

    assert completions.calls == 1
    assert first["content"] == "ok-1"
    assert second["content"] == "ok-1"
    assert second["cache_hit"] is True
    assert second["usage"]["total_tokens"] == 0
    assert second["source_total_tokens"] == 7
    records = [json.loads(line) for line in (tmp_path / "usage.jsonl").read_text().splitlines()]
    assert [row["event"] for row in records] == ["llm_call", "llm_cache_hit"]
    assert [row["total_tokens"] for row in records] == [7, 0]
    assert records[0]["request_hash"] == records[1]["request_hash"]
    assert records[1]["source_total_tokens"] == 7


def test_llm_cache_reuses_across_client_instances_with_same_run(tmp_path):
    first_client, completions = make_llm_client(tmp_path, run_id="same-run")
    second_client, _ = make_llm_client(tmp_path, run_id="same-run")
    messages = [{"role": "user", "content": "hello"}]

    assert first_client.invoke(messages)["content"] == "ok-1"
    assert second_client.invoke(messages)["content"] == "ok-1"
    assert completions.calls == 1


def test_explicit_shared_llm_cache_reuses_across_runs(tmp_path):
    cache_dir = tmp_path / "shared-cache"
    first_client, first_completions = make_llm_client(tmp_path, run_id="run-one", cache_dir=cache_dir)
    second_client, second_completions = make_llm_client(tmp_path, run_id="run-two", cache_dir=cache_dir)
    messages = [{"role": "user", "content": "hello"}]

    first_client.invoke(messages)
    second_client.invoke(messages)

    assert first_completions.calls == 1
    assert second_completions.calls == 0


def test_llm_cache_can_be_disabled(tmp_path):
    client, completions = make_llm_client(tmp_path, enabled=False)
    messages = [{"role": "user", "content": "hello"}]

    client.invoke(messages)
    client.invoke(messages)

    assert completions.calls == 2


def test_non_retryable_llm_status_error_is_typed_as_transport_error(tmp_path, monkeypatch):
    client, _ = make_llm_client(tmp_path)
    request = httpx.Request("POST", "https://example.invalid/v1/chat/completions")
    response = httpx.Response(402, request=request, json={"error": {"message": "Insufficient Balance"}})

    def fail(**kwargs):
        raise openai.APIStatusError(
            "Error code: 402 - Insufficient Balance",
            response=response,
            body={"error": {"message": "Insufficient Balance"}},
        )

    client._provider_cache["openai"]["client"].chat.completions.create = fail

    with pytest.raises(LLMTransportError, match="Insufficient Balance"):
        client.invoke([{"role": "user", "content": "hello"}])

    with pytest.raises(LLMTransportError, match="LLM circuit is permanently open"):
        client.invoke([{"role": "user", "content": "different request"}])

    records = [json.loads(line) for line in (tmp_path / "usage.jsonl").read_text().splitlines()]
    assert records[0]["status"] == "error"
    assert records[0]["error_type"] == "APIStatusError"
    assert "Insufficient Balance" in records[0]["error_detail"]
    assert records[1]["event"] == "llm_circuit_open"
    assert records[1]["error_type"] == "LLMCircuitOpen"


class CountingTool:
    timeout = 5

    def __init__(self, output_dir: Path) -> None:
        self.context = FlexibleContext(
            output=output_dir.as_posix(),
            current_dir=output_dir.as_posix(),
            tool_cache_enabled=True,
            max_shell_output_chars=12000,
        )
        self.calls = 0
        self.lock = threading.Lock()

    def execute(self, command: str) -> str:
        with self.lock:
            self.calls += 1
        time.sleep(0.05)
        return f"result:{command}"

    def cache_key(self, tool_input):
        return {"tool": "counting", "command": tool_input.get("command"), "version": 1}


class ControlledCountingTool(CountingTool):
    def __init__(self, output_dir: Path) -> None:
        super().__init__(output_dir)
        self.requests = 0

    def duplicate_request_control(self, tool_input, cached_result=None):
        self.requests += 1
        if self.requests == 1:
            return None
        return f"duplicate-request-{self.requests}"


def test_tool_cache_coalesces_concurrent_duplicate_commands(tmp_path):
    output = tmp_path / "output"
    output.mkdir()
    tool = CountingTool(output)
    tools = {"counting": tool}

    def call_once():
        return execute_tool(tools, "counting", {"command": "same"}, keep_chars=10000)

    threads = [threading.Thread(target=call_once) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert tool.calls == 1
    records = [json.loads(line) for line in (output / "runtime_metrics.jsonl").read_text().splitlines()]
    assert sum(row["event"] == "tool_call" for row in records) == 1
    assert sum(row["event"] == "tool_cache_hit" for row in records) == 3


def test_async_tool_cache_coalesces_concurrent_duplicate_commands(tmp_path):
    output = tmp_path / "output"
    output.mkdir()
    tool = CountingTool(output)
    tools = {"counting": tool}

    async def run():
        return await asyncio.gather(*(
            execute_tool_async(tools, "counting", {"command": "same"}, keep_chars=10000)
            for _ in range(4)
        ))

    results = asyncio.run(run())

    assert tool.calls == 1
    assert sum(result.startswith("Tool: counting") for result in results) == 4
    records = [json.loads(line) for line in (output / "runtime_metrics.jsonl").read_text().splitlines()]
    assert sum(row["event"] == "tool_call" for row in records) == 1
    assert sum(row["event"] == "tool_cache_hit" for row in records) == 3


def test_tool_executor_returns_duplicate_control_before_cache_hit(tmp_path):
    output = tmp_path / "output"
    output.mkdir()
    tool = ControlledCountingTool(output)
    tools = {"counting": tool}

    first = execute_tool(tools, "counting", {"command": "same"}, keep_chars=10000)
    second = execute_tool(tools, "counting", {"command": "same"}, keep_chars=10000)

    assert "result:same" in first
    assert "duplicate-request-2" in second
    assert tool.calls == 1
    records = [json.loads(line) for line in (output / "runtime_metrics.jsonl").read_text().splitlines()]
    assert sum(row["event"] == "tool_call" for row in records) == 1
    assert sum(row["event"] == "tool_duplicate_control" for row in records) == 1


def test_async_llm_cache_reuses_request(tmp_path):
    client, completions = make_llm_client(tmp_path)
    async_fake_client = type("AsyncClient", (), {})()
    async_fake_client.chat = type("Chat", (), {})()
    async_fake_client.chat.completions = AsyncFakeCompletions(completions)
    client._provider_cache["openai"]["async_client"] = async_fake_client
    messages = [{"role": "user", "content": "hello"}]

    first = asyncio.run(client.ainvoke(messages))
    second = asyncio.run(client.ainvoke(messages))

    assert completions.calls == 1
    assert first["content"] == second["content"]
    assert second["cache_hit"] is True


def test_transport_error_does_not_consume_format_error_budget():
    class FakeAgent:
        def __init__(self):
            self.context = FlexibleContext(max_format_errors=5)
            self.messages = []
            self.history_strategy = None

        def add_message(self, *args, **kwargs):
            self.messages.append((args, kwargs))

        def get_llm_response(self, *args, **kwargs):
            raise LLMTransportError(
                "LLM transport failed",
                error_type="APIStatusError",
                error_detail="402 Insufficient Balance",
            )

    agent = FakeAgent()
    recorder = AgentErrorRecorder.from_context(agent, agent.context)

    result = next_sync_run_response(
        agent,
        recorder,
        format_prompt="schema",
        iteration_number=1,
        business_iterations=0,
    )

    assert result.kind == "technical_error"
    assert result.final_answer["error_type"] == "transport_error"
    assert result.final_answer["transport_error_type"] == "APIStatusError"
    assert recorder.budget.format_errors == 0


def test_insufficient_balance_circuit_is_global_across_runs_and_requires_reset(tmp_path, monkeypatch):
    cache_dir = tmp_path / "shared-cache"
    first_client, _ = make_llm_client(tmp_path, run_id="run-one", cache_dir=cache_dir)
    second_client, second_completions = make_llm_client(tmp_path, run_id="run-two", cache_dir=cache_dir)
    request = httpx.Request("POST", "https://example.invalid/v1/chat/completions")
    response = httpx.Response(402, request=request, json={"error": {"message": "Insufficient Balance"}})

    def fail(**kwargs):
        raise openai.APIStatusError(
            "Error code: 402 - Insufficient Balance",
            response=response,
            body={"error": {"message": "Insufficient Balance"}},
        )

    first_client._provider_cache["openai"]["client"].chat.completions.create = fail

    with pytest.raises(LLMTransportError, match="Insufficient Balance"):
        first_client.invoke([{"role": "user", "content": "first"}])
    with pytest.raises(LLMTransportError, match="permanently open"):
        second_client.invoke([{"role": "user", "content": "different"}])
    assert second_completions.calls == 0

    reset_llm_circuit(cache_dir)
    assert second_client.invoke([{"role": "user", "content": "different"}])["content"] == "ok-1"
    assert second_completions.calls == 1


def test_budget_ledger_limits_output_and_persists_spent_cost(tmp_path):
    _write_price_table(tmp_path / "prices.json")
    cache_dir = tmp_path / "shared-cache"
    first_client, first_completions = make_llm_client(
        tmp_path,
        run_id="run-one",
        cache_dir=cache_dir,
        budget_usd=0.01,
    )
    second_client, second_completions = make_llm_client(
        tmp_path,
        run_id="run-two",
        cache_dir=cache_dir,
        budget_usd=0.01,
    )
    messages = [{"role": "user", "content": "budgeted hello"}]

    first_result = first_client.invoke(messages)
    second_result = second_client.invoke([{"role": "user", "content": "another budgeted request"}])

    assert first_result["content"] == "ok-1"
    assert second_result["content"] == "ok-1"
    assert first_completions.kwargs[0]["max_tokens"] <= 256
    assert second_completions.kwargs[0]["max_tokens"] <= 256
    state = JsonCache(cache_dir / "llm_request_cache.sqlite", namespace="llm:circuit").get(
        {"kind": "experiment_budget"}
    )
    assert state["cap_usd"] == 0.01
    assert state["spent_usd"] > 0
    assert state["reservations"] == {}


def test_budget_ledger_rejects_request_before_provider_call(tmp_path):
    _write_price_table(tmp_path / "prices.json")
    cache_dir = tmp_path / "shared-cache"
    client, completions = make_llm_client(
        tmp_path,
        run_id="run-one",
        cache_dir=cache_dir,
        budget_usd=0.00001,
    )

    with pytest.raises(LLMTransportError, match="LLM budget exceeded"):
        client.invoke([{"role": "user", "content": "this prompt cannot fit"}])

    assert completions.calls == 0


def test_sync_run_loop_stops_before_action_parsing_on_transport_error(monkeypatch):
    class FakeAgent:
        max_iterations = 2
        tools = {}
        background_jobs = {}
        history_strategy = None

        def __init__(self):
            self.context = FlexibleContext(max_format_errors=5)
            self.messages = []

        def add_message(self, *args, **kwargs):
            self.messages.append((args, kwargs))

        def get_llm_response(self, *args, **kwargs):
            raise LLMTransportError(
                "Insufficient Balance",
                error_type="APIStatusError",
                error_detail="Error code: 402 - Insufficient Balance",
            )

        def _get_response_format_prompt(self):
            return "schema"

    action_calls = []

    def fail_if_called(*args, **kwargs):
        action_calls.append(args)
        raise AssertionError("technical errors must not reach action parsing")

    monkeypatch.setattr(
        "auto_firm_agent.agent_core.agent.run_loops.handle_sync_run_action",
        fail_if_called,
    )

    result = run_sync_loop(FakeAgent(), execute_tool_func=lambda *_: "", sleep_func=lambda _: None)

    assert result["status"] == "technical_error"
    assert result["transport_error_type"] == "APIStatusError"
    assert action_calls == []
