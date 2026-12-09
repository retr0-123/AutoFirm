from pathlib import Path

import pytest

from auto_firm_agent.config.loader import load_config
from auto_firm_agent.config.schema import AblationConfig
from auto_firm_agent.tools.registry import ToolRegistry


@pytest.mark.parametrize("removed_config", [
    "scan:\n  max_steps: 10\n",
    "scan:\n  focus: [command_injection]\n",
    "ablation:\n  disable_delegation: true\n",
    "ablation:\n  disable_blueprint: true\n",
    "output:\n  run_dir: /tmp/run\n",
    "logging:\n  level: debug\n",
])
def test_load_config_rejects_removed_fields(tmp_path, removed_config):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(removed_config, encoding="utf-8")

    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        load_config(config_path)


def test_load_config_reads_ablation_switches(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
ablation:
  disable_lua_tools: true
  disable_ida_tools: true
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert isinstance(config.ablation, AblationConfig)
    assert config.ablation.disable_lua_tools is True
    assert config.ablation.disable_ida_tools is True
    assert "disable_delegation" not in type(config.ablation).model_fields
    assert "disable_blueprint" not in type(config.ablation).model_fields


def test_load_config_reads_verification_ablation_switch(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
ablation:
  disable_verification: true
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.ablation.disable_verification is True

def test_load_config_reads_knowledge_ablation_switches(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
ablation:
  knowledge_mode: flat
  tree_aware_retrieval: true
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.ablation.knowledge_mode == "flat"
    assert config.ablation.tree_aware_retrieval is True


def test_load_config_accepts_pkh_compatible_memory_mode(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "ablation:\n  knowledge_mode: pkh\n",
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.ablation.knowledge_mode == "pkh"


def test_load_config_reads_llm_seed(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text("llm:\n  seed: 7\n", encoding="utf-8")

    config = load_config(config_path)

    assert config.llm.seed == 7


def test_load_config_reads_structured_llm_request_options(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
llm:
  reasoning_enabled: false
  structured_output_enabled: true
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.llm.reasoning_enabled is False
    assert config.llm.structured_output_enabled is True


def test_load_config_expands_environment_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("AFA_TEST_KEY", "secret-value")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
llm:
  base_url: "https://llm.example/v1"
  api_key: "${AFA_TEST_KEY}"
  model: "model-a"
ida:
  enabled: false
tools: {}
scan: {}
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.llm.api_key == "secret-value"
    assert config.llm.base_url == "https://llm.example/v1"
    assert "max_steps" not in type(config.scan).model_fields
    assert "focus" not in type(config.scan).model_fields
    assert "output" not in type(config).model_fields
    assert "logging" not in type(config).model_fields


def test_load_config_supports_environment_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("AFA_TEST_CACHE", raising=False)
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
llm:
  request_cache_dir: "${AFA_TEST_CACHE:-.afa-runs/default-cache}"
ida:
  enabled: false
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.llm.request_cache_dir == Path(".afa-runs/default-cache")


@pytest.mark.parametrize("profile_path", [
    Path(".afa-smoke-config.yaml"),
    Path(".afa-smoke-limited-config.yaml"),
    Path("configs/firmware20-paper.yaml"),
])
def test_tracked_llm_profiles_resolve_api_key_from_environment(profile_path, monkeypatch):
    monkeypatch.setenv("AFA_LLM_API_KEY", "environment-key")

    config = load_config(profile_path)

    assert config.llm.api_key == "environment-key"


def test_load_config_reads_ida_selection_options(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
ida:
  enabled: true
  install_dir: "/opt/ida-pro"
  max_binaries: 7
  min_score: 4
  decompile: false
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.ida.enabled is True
    assert config.ida.max_binaries == 7
    assert config.ida.min_score == 4
    assert config.ida.decompile is False


def test_load_config_reads_llm_request_and_review_provider_options(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
llm:
  request_delay_seconds: 2.5
  review:
    base_url: "https://review.example/v1"
    api_key: "review-key"
    model: "review-model"
    timeout_seconds: 30
    request_delay_seconds: 0.5
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.llm.request_delay_seconds == 2.5
    assert config.llm.review.base_url == "https://review.example/v1"
    assert config.llm.review.api_key == "review-key"
    assert config.llm.review.model == "review-model"
    assert config.llm.review.timeout_seconds == 30
    assert config.llm.review.request_delay_seconds == 0.5


def test_load_config_reads_request_and_tool_cache_options(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
llm:
  request_cache_enabled: false
  request_cache_dir: /tmp/afa-llm-cache
  circuit_breaker_cooldown_seconds: 30
firmhive:
  tool_cache_enabled: false
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.llm.request_cache_enabled is False
    assert config.llm.request_cache_dir == Path("/tmp/afa-llm-cache")
    assert config.llm.circuit_breaker_cooldown_seconds == 30
    assert config.firmhive.tool_cache_enabled is False


def test_load_config_reads_external_static_tool_options(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
tools:
  external_static:
    enabled: true
    command: ["python3", "analyze.py"]
    capability: "elf_static"
    timeout_seconds: 45
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)
    tool = config.tools["external_static"]

    assert tool.enabled is True
    assert tool.command == ["python3", "analyze.py"]
    assert tool.capability == "elf_static"
    assert tool.timeout_seconds == 45


def test_load_config_reads_firmhive_guardrails(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
firmhive:
  subagent_max_iterations: 6
  verification_max_findings: 3
  verification_max_levels: 1
  verification_max_iterations: 4
  max_shell_output_chars: 4096
  history_tool_keep_chars: 1024
  history_keep_last_n: 12
  kb_query_top_k: 17
  kb_query_token_budget: 4096
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.firmhive.subagent_max_iterations == 6
    assert config.firmhive.verification_max_findings == 3
    assert config.firmhive.verification_max_levels == 1
    assert config.firmhive.verification_max_iterations == 4
    assert config.firmhive.max_shell_output_chars == 4096
    assert config.firmhive.history_tool_keep_chars == 1024
    assert config.firmhive.history_keep_last_n == 12
    assert config.firmhive.kb_query_top_k == 17
    assert config.firmhive.kb_query_token_budget == 4096


    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")




def test_firmhive_recoverable_error_budget_defaults_are_bounded():
    config = load_config(Path("config.example.yaml"))

    assert config.firmhive.max_format_errors == 5
    assert config.firmhive.max_tool_usage_errors == 5


def test_firmhive_verification_concurrency_defaults_are_bounded():
    config = load_config(Path("config.example.yaml"))

    assert config.firmhive.verification_max_workers == 2


def test_example_config_uses_only_registry_tool_keys():
    config = load_config(Path("config.example.yaml"))

    assert set(config.tools) == {"artifacts", "elf_strings", "external_static", "luabyte", "unpack"}
    assert config.emulation.backend == "qemu-user"
    assert config.emulation.sandbox_command == ["bwrap"]
    assert "strings" not in config.tools
    assert "semgrep" not in config.tools
    assert "yara" not in config.tools
    assert "grep" not in config.tools


def test_example_config_tool_keys_are_consumed_by_registry():
    config = load_config(Path("config.example.yaml"))

    registry = ToolRegistry.from_config(config)

    assert registry.has("elf-strings")
    assert registry.has("firmware-unpack")
    assert registry.has("ida-demand")
    assert "ida_list_imports" in registry.agent_action_names()


def test_registry_factory_builds_same_configured_tools():
    from auto_firm_agent.tools.registry_factory import build_tool_registry_from_config

    config = load_config(Path("config.example.yaml"))

    registry = build_tool_registry_from_config(config)

    assert registry.has("elf-strings")
    assert registry.has("ida-demand")
    assert "ida_list_imports" in registry.agent_action_names()


def test_registry_factory_exposes_declarative_tool_specs():
    from auto_firm_agent.tools.registry_factory import configured_tool_specs

    config = load_config(Path("config.example.yaml"))
    config.tools["luabyte"].enabled = True
    config.tools["luabyte"].path = Path("/tmp/luabyte")

    specs = configured_tool_specs(config)

    assert [spec.name for spec in specs] == ["firmware-unpack", "elf-strings", "luabyte", "ida-demand"]
    assert specs[0].config_key == "unpack"
    assert specs[0].capabilities == {"firmware_unpack"}
    assert specs[0].registry_kind == "input"
    assert specs[1].config_key == "elf_strings"
    assert specs[1].capabilities == {"elf_static"}
    assert specs[1].registry_kind == "static"
    assert specs[1].ablation_flag is None
    assert specs[2].ablation_flag == "disable_lua_tools"
    assert specs[3].registry_kind == "agent_action"
    assert specs[3].ablation_flag == "disable_ida_tools"
    assert specs[3].agent_card_source == "tool"


def test_elf_strings_config_can_disable_elf_strings_tool():
    config = load_config(Path("config.example.yaml"))
    config.tools["elf_strings"].enabled = False

    registry = ToolRegistry.from_config(config)

    assert not registry.has("elf-strings")
