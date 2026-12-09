import pytest
from typer.testing import CliRunner

from auto_firm_agent.agent.orchestration.scan import ScanResult
from auto_firm_agent.cli import app
from auto_firm_agent.config import load_config
from auto_firm_agent.config.token_usage import resolve_token_usage_path
from auto_firm_agent.reporting.writer import ReportPaths


def test_cli_help_shows_scan_command():
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "firmware_path" in result.stdout.lower()


def test_cli_accepts_raw_firmware_file_for_input_tools(tmp_path, monkeypatch):
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware")
    config = tmp_path / "config.yaml"
    config.write_text("tools: {}\n", encoding="utf-8")
    output = tmp_path / "run"
    seen: list[Path] = []

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        seen.append(firmware_path)
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        markdown = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        markdown.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        return ScanResult(
            reports=ReportPaths(markdown=markdown, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [
        image.as_posix(),
        "--config", config.as_posix(),
        "--output", output.as_posix(),
        "--no-llm",
        "--silent",
    ])

    assert result.exit_code == 0, result.output
    assert seen == [image.resolve()]


def test_cli_scan_help_omits_max_steps():
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "--max-steps" not in result.stdout


def test_cli_scan_help_omits_resume():
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "--resume" not in result.stdout
    assert "--no-resume" not in result.stdout


def test_cli_scan_help_omits_ineffective_ablation_options():
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "--disable-delegation" not in result.stdout
    assert "--disable-blueprint" not in result.stdout


@pytest.mark.parametrize("removed_args", [
    ["--max-steps", "10"],
    ["--resume"],
    ["--disable-delegation"],
    ["--disable-blueprint"],
])
def test_cli_rejects_removed_scan_options(tmp_path, removed_args):
    firmware = tmp_path / "firmware"
    firmware.mkdir()

    result = CliRunner().invoke(app, [str(firmware), *removed_args])

    assert result.exit_code != 0
    assert "unsupported scan argument" in result.output


def test_cli_help_shows_ida_overrides():
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "--with-ida" in result.stdout
    assert "--no-ida" in result.stdout
    assert "--ida-max-binaries" in result.stdout
    assert "--min-binary-score" in result.stdout


def test_cli_applies_ablation_overrides(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: true\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        seen["ablation"] = app_config.ablation.model_dump()
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [
        str(firmware),
        "--config", str(config),
        "--output", str(output),
        "--disable-lua-tools",
        "--disable-ida-tools",
    ])

    assert result.exit_code == 0, result.stdout
    assert seen["ablation"] == {
        "disable_lua_tools": True,
        "disable_ida_tools": True,
        "disable_verification": False,
        "knowledge_mode": "layered",
        "tree_aware_retrieval": False,
    }


def test_cli_applies_knowledge_ablation_overrides(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: true\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        seen["ablation"] = app_config.ablation.model_dump()
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [
        str(firmware),
        "--config", str(config),
        "--output", str(output),
        "--knowledge-mode", "flat",
        "--tree-aware-retrieval",
    ])

    assert result.exit_code == 0, result.stdout
    assert seen["ablation"]["knowledge_mode"] == "flat"
    assert seen["ablation"]["tree_aware_retrieval"] is True

def test_cli_scan_prints_rich_summary(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"
    report_md = output / "reports" / "report.md"
    report_json = output / "reports" / "report.json"

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=2,
            probable=1,
            triage=3,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--with-ida"])

    assert result.exit_code == 0, result.stdout
    assert "Scan Summary" in result.stdout
    assert "Confirmed" in result.stdout
    assert "2" in result.stdout
    assert "LLM" in result.stdout
    assert "IDA" in result.stdout
    assert str(report_json) in result.stdout


def test_cli_long_scan_expands_agent_limits(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text(
        "llm:\n  model: deepseek-chat\nida:\n  enabled: false\ntools: {}\nscan: {}\n",
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        seen["firmhive_max_iterations"] = app_config.firmhive.max_iterations
        seen["firmhive_max_workers"] = app_config.firmhive.max_workers
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--long-scan"])

    assert result.exit_code == 0, result.stdout
    assert seen == {
        "firmhive_max_iterations": 100,
        "firmhive_max_workers": 5,
    }
    assert "Long scan" in result.stdout


def test_cli_scan_shows_progress_tui_by_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        progress.update("inventory", "complete", assets=12)
        progress.update("entries", "complete", entries=3)
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=1,
            probable=0,
            triage=2,
        )

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output)])

    assert result.exit_code == 0, result.stdout
    assert "Auto Firm Agent" in result.stdout
    assert "Inventory" in result.stdout
    assert "assets: 12" in result.stdout
    assert "Entries" in result.stdout
    assert "entries: 3" in result.stdout


def test_cli_configures_file_logging_without_console_when_tui_is_enabled(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_configure_logging(logs_dir, log_level, console=False):
        seen["logs_dir"] = logs_dir
        seen["log_level"] = log_level
        seen["console"] = console

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.configure_logging", fake_configure_logging)
    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--log-level", "debug"])

    assert result.exit_code == 0, result.stdout
    assert seen == {
        "logs_dir": output / "logs",
        "log_level": "debug",
        "console": False,
    }


def test_cli_silent_keeps_console_logging(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text("ida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_configure_logging(logs_dir, log_level, console=False):
        seen["console"] = console

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        return ScanResult(
            reports=ReportPaths(markdown=report_md, json=report_json),
            confirmed=0,
            probable=0,
            triage=0,
        )

    monkeypatch.setattr("auto_firm_agent.cli.configure_logging", fake_configure_logging)
    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [str(firmware), "--config", str(config), "--output", str(output), "--silent"])

    assert result.exit_code == 0, result.stdout
    assert seen["console"] is True


def test_cli_applies_verification_ablation_override(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    config = tmp_path / "config.yaml"
    explicit_token_path = tmp_path / "shared" / "usage.jsonl"
    config.write_text(
        f"llm:\n  token_usage_path: {explicit_token_path.as_posix()}\nida:\n  enabled: false\ntools: {{}}\nscan: {{}}\n",
        encoding="utf-8",
    )
    output = tmp_path / "project" / ".afa-runs" / "scan"
    seen = {}

    def fake_run_scan(firmware_path, app_config, workspace, no_llm, progress=None):
        workspace.reports_dir.mkdir(parents=True, exist_ok=True)
        report_md = workspace.reports_dir / "report.md"
        report_json = workspace.reports_dir / "report.json"
        report_md.write_text("# report\n", encoding="utf-8")
        report_json.write_text("{}\n", encoding="utf-8")
        seen["ablation"] = app_config.ablation.model_dump()
        seen["token_usage_path"] = app_config.llm.token_usage_path
        seen["token_run_id"] = app_config.llm.token_run_id
        seen["llm_seed"] = app_config.llm.seed
        return ScanResult(reports=ReportPaths(markdown=report_md, json=report_json), confirmed=0, probable=0, triage=0)

    monkeypatch.setattr("auto_firm_agent.cli.run_scan", fake_run_scan)

    result = CliRunner().invoke(app, [
        str(firmware),
        "--config", str(config),
        "--output", str(output),
        "--disable-verification",
        "--knowledge-mode", "pkh",
        "--token-run-id", "fw-001/auto/no_verification",
        "--llm-seed", "7",
    ])

    assert result.exit_code == 0, result.stdout
    assert seen["ablation"]["disable_verification"] is True
    assert seen["ablation"]["knowledge_mode"] == "pkh"
    assert seen["token_usage_path"] == explicit_token_path
    assert seen["token_run_id"] == "fw-001/auto/no_verification"
    assert seen["llm_seed"] == 7
    default_config = tmp_path / "default-config.yaml"
    default_config.write_text("{}\n", encoding="utf-8")
    assert resolve_token_usage_path(load_config(default_config), output) == output / "artifacts" / "firmhive" / "token_usage.jsonl"


def test_cli_benchmark_invokes_scheduler(tmp_path, monkeypatch):
    manifest = tmp_path / "manifest.jsonl"
    firmware = tmp_path / "fw"
    firmware.mkdir()
    manifest.write_text('{"firmware_id":"fw-001","firmware_dir":"' + firmware.as_posix() + '"}\n', encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")
    output = tmp_path / "runs"
    seen = {}

    def fake_run_benchmark(
        manifest_path,
        firmhive_command,
        config_path,
        output_dir,
        limit=None,
        resume=True,
        run_timeout_seconds=None,
        benchmark_workers=1,
    ):
        seen["manifest_path"] = manifest_path
        seen["firmhive_command"] = firmhive_command
        seen["config_path"] = config_path
        seen["output_dir"] = output_dir
        seen["limit"] = limit
        seen["resume"] = resume
        seen["run_timeout_seconds"] = run_timeout_seconds
        seen["benchmark_workers"] = benchmark_workers
        return {"scheduled": 7, "completed": 7, "failed": 0}

    monkeypatch.setattr("auto_firm_agent.cli.run_benchmark", fake_run_benchmark)

    result = CliRunner().invoke(app, [
        "benchmark",
        "--manifest", str(manifest),
        "--firmhive-command", "python firmhive.py --firmware {firmware_dir} --out {output_dir}",
        "--config", str(config),
        "--output", str(output),
        "--limit", "1",
        "--run-timeout-seconds", "99",
        "--benchmark-workers", "3",
    ])

    assert result.exit_code == 0, result.stdout
    assert seen == {
        "manifest_path": manifest,
        "firmhive_command": "python firmhive.py --firmware {firmware_dir} --out {output_dir}",
        "config_path": config,
        "output_dir": output,
        "limit": 1,
        "resume": True,
        "run_timeout_seconds": 99,
        "benchmark_workers": 3,
    }
    assert "scheduled" in result.stdout


def test_cli_benchmark_exits_nonzero_when_scheduler_records_failures(tmp_path, monkeypatch):
    manifest = tmp_path / "manifest.jsonl"
    firmware = tmp_path / "fw"
    firmware.mkdir()
    manifest.write_text('{"firmware_id":"fw-001","firmware_dir":"' + firmware.as_posix() + '"}\n', encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("llm:\n  base_url: mock://llm\nida:\n  enabled: false\ntools: {}\nscan: {}\n", encoding="utf-8")

    monkeypatch.setattr(
        "auto_firm_agent.cli.run_benchmark",
        lambda *_args, **_kwargs: {"scheduled": 1, "completed": 0, "failed": 1},
    )

    result = CliRunner().invoke(app, [
        "benchmark",
        "--manifest", str(manifest),
        "--firmhive-command", "unused",
        "--config", str(config),
        "--output", str(tmp_path / "runs"),
    ])

    assert result.exit_code == 2
    assert "failed=1" in result.stdout
