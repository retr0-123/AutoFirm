from pathlib import Path
import json
import sys

from auto_firm_agent.agent.orchestration.setup import prepare_scan_input
from auto_firm_agent.agent.orchestration.scan import run_scan
from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.config.loader import load_config
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.tools.base import InputPreparationResult
from auto_firm_agent.tools.firmware_unpack import UnblobFirmwareTool
from auto_firm_agent.tools.firmware_emulation import QemuUserEmulationTool
from auto_firm_agent.tools.registry import ToolRegistry
from auto_firm_agent.tools.specs import ToolPluginSpec
from auto_firm_agent.workspace.manager import WorkspaceManager


class FakeInputTool:
    name = "fake-input"


def test_registry_exposes_declarative_input_tools():
    registry = ToolRegistry()
    input_tool = FakeInputTool()
    registry.register_spec(ToolPluginSpec(
        name="fake-input",
        config_key="fake_input",
        factory=lambda config: input_tool,
        registry_kind="input",
    ), config=None)
    registry.register_spec(ToolPluginSpec(
        name="fake-static",
        config_key="fake_static",
        factory=lambda config: object(),
        registry_kind="static",
    ), config=None)

    assert registry.input_tools() == [input_tool]


def test_prepare_scan_input_uses_registered_tool_for_raw_image(tmp_path):
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware")
    prepared = tmp_path / "prepared-rootfs"
    prepared.mkdir()
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")

    class PreparingTool:
        def supports(self, source: Path) -> bool:
            return source == image

        def prepare(self, source: Path, output_dir: Path) -> InputPreparationResult:
            assert source == image
            assert output_dir == workspace.artifacts_dir / "unpacking"
            return InputPreparationResult(
                tool="fake-input",
                source=source,
                prepared_path=prepared,
                status="ready",
            )

    registry = ToolRegistry()
    registry.register_spec(ToolPluginSpec(
        name="fake-input",
        config_key="fake_input",
        factory=lambda config: PreparingTool(),
        registry_kind="input",
    ), config=None)

    assert prepare_scan_input(image, workspace, registry) == prepared


def test_unblob_tool_extracts_and_selects_rootfs(tmp_path):
    backend = tmp_path / "fake_unblob.py"
    backend.write_text(
        """
import json
import sys
from pathlib import Path

args = sys.argv[1:]
extract_dir = Path(args[args.index("-e") + 1])
report = Path(args[args.index("--report") + 1])
log = Path(args[args.index("--log") + 1])
rootfs = extract_dir / "layer" / "rootfs"
for name in ("bin", "etc", "lib", "www"):
    (rootfs / name).mkdir(parents=True, exist_ok=True)
(rootfs / "bin" / "service").write_bytes(b"ELF")
report.write_text(json.dumps({"chunks": 1}), encoding="utf-8")
log.write_text("extracted\\n", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware")
    output_dir = tmp_path / "unpacking"

    result = UnblobFirmwareTool(
        command=[sys.executable, backend.as_posix()],
        timeout_seconds=10,
        max_depth=4,
        process_num=1,
    ).prepare(image, output_dir)

    assert result.status == "ready"
    assert result.prepared_path == output_dir / "extracted" / "layer" / "rootfs"
    assert result.evidence["source_sha256"] == "c3bf47ea1f4a4a605470313cacb3a44f4a461f68c6faeab07e737610cb5ac835"
    assert result.evidence["backend_exit_code"] == 0
    assert result.artifact == output_dir / "manifest.json"
    manifest = json.loads(result.artifact.read_text(encoding="utf-8"))
    assert manifest["prepared_path"] == result.prepared_path.as_posix()


def test_unblob_tool_reports_missing_backend(tmp_path):
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware")

    result = UnblobFirmwareTool(
        command=[(tmp_path / "missing-unblob").as_posix()],
        timeout_seconds=10,
        max_depth=4,
        process_num=1,
    ).prepare(image, tmp_path / "unpacking")

    assert result.status == "failed"
    assert result.prepared_path is None
    assert result.evidence["backend_exit_code"] is None
    assert "could not start" in result.limitations[0]
    assert result.artifact.is_file()


def test_unpack_config_registers_input_tool(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
tools:
  unpack:
    enabled: true
    command: ["unblob-custom"]
    timeout_seconds: 45
    max_depth: 6
    process_num: 3
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)
    registry = ToolRegistry.from_config(config)
    unpack = config.tools["unpack"]

    assert unpack.command == ["unblob-custom"]
    assert unpack.timeout_seconds == 45
    assert unpack.max_depth == 6
    assert unpack.process_num == 3
    assert registry.names() == ["elf-strings", "firmware-unpack"]
    assert [tool.name for tool in registry.input_tools()] == ["firmware-unpack"]


def test_run_scan_prepares_raw_image_before_inventory(tmp_path):
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware")
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "service").write_bytes(b"ELF")
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")
    calls: list[tuple[Path, Path]] = []

    class PreparingTool:
        def supports(self, source: Path) -> bool:
            return source.is_file()

        def prepare(self, source: Path, output_dir: Path) -> InputPreparationResult:
            calls.append((source, output_dir))
            return InputPreparationResult(
                tool="fake-input",
                source=source,
                prepared_path=rootfs,
                status="ready",
            )

    registry = ToolRegistry()
    registry.register_spec(ToolPluginSpec(
        name="fake-input",
        config_key="fake_input",
        factory=lambda config: PreparingTool(),
        registry_kind="input",
    ), config=None)

    result = run_scan(image, AppConfig(), workspace, no_llm=True, registry=registry)

    assert calls == [(image, workspace.artifacts_dir / "unpacking")]
    assert result.reports.markdown.is_file()
    assert result.reports.json.is_file()


def test_qemu_user_action_runs_bounded_binary_and_returns_evidence(tmp_path):
    backend = tmp_path / "fake_qemu.py"
    backend.write_text(
        """
import json
import sys
print(json.dumps({"argv": sys.argv[1:]}))
""".strip(),
        encoding="utf-8",
    )
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "bin" / "service"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"ELF")
    tool = QemuUserEmulationTool(
        command=[sys.executable, backend.as_posix()],
        timeout_seconds=5,
        output_dir=tmp_path / "emulation",
    )
    registry = ToolRegistry()
    registry.register_spec(ToolPluginSpec(
        name="firmware-emulation",
        config_key="emulation",
        factory=lambda config: tool,
        registry_kind="agent_action",
        worker_tool=True,
        agent_card_source="tool",
    ), config=None)
    finding = Finding(
        id="FIRMHIVE-CONTEXT",
        type="firmware_context",
        severity="low",
        confidence="low",
        status="triage",
        affected_files=[rootfs],
        entry_points=[],
        sinks=[],
        route=[rootfs.as_posix()],
        root_cause="context",
        external_trigger_evidence="context",
        impact="context",
        limitations=[],
        raw_evidence_refs=[],
    )

    result = registry.execute_agent_action(finding, {
        "action": "qemu_run_binary",
        "rootfs": rootfs.as_posix(),
        "binary": binary.as_posix(),
        "argv": ["--check"],
    })

    assert result["ok"] is True
    payload = result["payload"]
    assert payload["status"] == "completed"
    assert payload["exit_code"] == 0
    assert payload["timed_out"] is False
    assert payload["filesystem_isolation"] is False
    assert payload["target_sha256"] == "706abe3c90152075e656b661079730facf323f3ebccda7547ee1935c90845a09"
    assert Path(payload["stdout_log"]).is_file()
    assert '"--check"' in payload["stdout_excerpt"]


def test_qemu_user_action_reports_missing_backend(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "bin" / "service"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"ELF")
    tool = QemuUserEmulationTool(
        command=[(tmp_path / "missing-qemu").as_posix()],
        timeout_seconds=5,
        output_dir=tmp_path / "emulation",
    )
    registry = ToolRegistry()
    registry.register_spec(ToolPluginSpec(
        name="firmware-emulation",
        config_key="emulation",
        factory=lambda config: tool,
        registry_kind="agent_action",
        worker_tool=True,
    ), config=None)
    finding = Finding(
        id="FIRMHIVE-CONTEXT",
        type="firmware_context",
        severity="low",
        confidence="low",
        status="triage",
        affected_files=[rootfs],
        entry_points=[],
        sinks=[],
        route=[rootfs.as_posix()],
        root_cause="context",
        external_trigger_evidence="context",
        impact="context",
        limitations=[],
        raw_evidence_refs=[],
    )

    result = registry.execute_agent_action(finding, {
        "action": "qemu_run_binary",
        "rootfs": rootfs.as_posix(),
        "binary": binary.as_posix(),
        "argv": [],
    })

    assert result["ok"] is False
    assert "could not start" in result["error"]


def test_legacy_tool_emulation_config_does_not_register_worker_action(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""
tools:
  artifacts:
    output_dir: "{(tmp_path / 'artifacts').as_posix()}"
  emulation:
    enabled: true
    backend: qemu-user
    command: ["qemu-arm-static"]
    timeout_seconds: 12
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)
    registry = ToolRegistry.from_config(config)
    assert not registry.has("firmware-emulation")
    assert registry.worker_action_names() == set()
