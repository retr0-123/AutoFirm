from pathlib import Path
import json
import sys

from typer.testing import CliRunner

from auto_firm_agent.agent_core.baseagent import BaseAgent
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.emulation.agents import build_emulation_agent
from auto_firm_agent.emulation.discovery import discover_emulation_targets, preflight_emulation_target, profile_elf
from auto_firm_agent.emulation.cli import app as emulation_app
from auto_firm_agent.emulation.models import EmulationTarget, EmulationWorkflowResult
from auto_firm_agent.emulation.tools import EmulationEvidenceTool, EmulationInventoryTool, EmulationProbeTool, _bounded_json
from auto_firm_agent.emulation.workflow import run_emulation_workflow
from auto_firm_agent.inventory.scanner import InventoryScanner
from auto_firm_agent.workspace.manager import WorkspaceManager


def _write_elf(
    path: Path,
    machine: int,
    *,
    little_endian: bool = True,
    interpreter: str | None = None,
) -> None:
    byteorder = "little" if little_endian else "big"
    interpreter_data = interpreter.encode("utf-8") + b"\x00" if interpreter is not None else b""
    program_count = 2 if interpreter_data else 1
    interpreter_offset = 64 + program_count * 56
    header = bytearray(interpreter_offset + len(interpreter_data))
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1 if little_endian else 2
    header[6] = 1
    header[16:18] = (2).to_bytes(2, byteorder)
    header[18:20] = machine.to_bytes(2, byteorder)
    header[32:40] = (64).to_bytes(8, byteorder)
    header[52:54] = (64).to_bytes(2, byteorder)
    header[54:56] = (56).to_bytes(2, byteorder)
    header[56:58] = program_count.to_bytes(2, byteorder)
    header[64:68] = (1).to_bytes(4, byteorder)
    header[64 + 16:64 + 24] = (0x400000).to_bytes(8, byteorder)
    header[64 + 32:64 + 40] = len(header).to_bytes(8, byteorder)
    header[64 + 40:64 + 48] = len(header).to_bytes(8, byteorder)
    if interpreter_data:
        program_start = 64 + 56
        header[program_start:program_start + 4] = (3).to_bytes(4, byteorder)
        header[program_start + 8:program_start + 16] = interpreter_offset.to_bytes(8, byteorder)
        header[program_start + 16:program_start + 24] = (0x400000 + interpreter_offset).to_bytes(8, byteorder)
        header[program_start + 32:program_start + 40] = len(interpreter_data).to_bytes(8, byteorder)
        header[program_start + 40:program_start + 48] = len(interpreter_data).to_bytes(8, byteorder)
        header[interpreter_offset:] = interpreter_data
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header)
    path.chmod(0o755)


def _write_dynamic_elf(path: Path, needed_libraries: list[str]) -> None:
    byteorder = "little"
    image = bytearray(1024)
    image[:4] = b"\x7fELF"
    image[4:7] = bytes([2, 1, 1])
    image[16:18] = (2).to_bytes(2, byteorder)
    image[18:20] = (62).to_bytes(2, byteorder)
    image[32:40] = (64).to_bytes(8, byteorder)
    image[52:54] = (64).to_bytes(2, byteorder)
    image[54:56] = (56).to_bytes(2, byteorder)
    image[56:58] = (3).to_bytes(2, byteorder)

    def program_header(index, kind, offset, virtual_address, size):
        start = 64 + index * 56
        image[start:start + 4] = kind.to_bytes(4, byteorder)
        image[start + 8:start + 16] = offset.to_bytes(8, byteorder)
        image[start + 16:start + 24] = virtual_address.to_bytes(8, byteorder)
        image[start + 32:start + 40] = size.to_bytes(8, byteorder)
        image[start + 40:start + 48] = size.to_bytes(8, byteorder)

    base_address = 0x400000
    interpreter = b"/lib64/ld-linux-x86-64.so.2\x00"
    interpreter_offset = 256
    dynamic_offset = 384
    string_offset = 640
    strings = bytearray(b"\x00")
    needed_offsets = []
    for name in needed_libraries:
        needed_offsets.append(len(strings))
        strings.extend(name.encode("utf-8") + b"\x00")
    dynamic_entries = [(1, offset) for offset in needed_offsets]
    dynamic_entries.extend([(5, base_address + string_offset), (10, len(strings)), (0, 0)])
    dynamic_size = len(dynamic_entries) * 16
    program_header(0, 1, 0, base_address, len(image))
    program_header(1, 3, interpreter_offset, base_address + interpreter_offset, len(interpreter))
    program_header(2, 2, dynamic_offset, base_address + dynamic_offset, dynamic_size)
    image[interpreter_offset:interpreter_offset + len(interpreter)] = interpreter
    for index, (tag, value) in enumerate(dynamic_entries):
        start = dynamic_offset + index * 16
        image[start:start + 8] = tag.to_bytes(8, byteorder)
        image[start + 8:start + 16] = value.to_bytes(8, byteorder)
    image[string_offset:string_offset + len(strings)] = strings
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(image)
    path.chmod(0o755)


def test_emulation_workflow_config_has_bounded_react_defaults():
    config = AppConfig().emulation

    assert config.backend == "qemu-user"
    assert config.max_targets == 5
    assert config.max_iterations_per_agent == 8
    assert config.timeout_seconds == 15
    assert config.sandbox_command == ["bwrap"]
    assert config.qemu_commands["arm"] == ["qemu-arm-static"]
    assert config.qemu_commands["mipsel"] == ["qemu-mipsel-static"]


def test_discover_emulation_targets_profiles_scores_and_bounds_elfs(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    _write_elf(rootfs / "bin" / "helper", 8, little_endian=True)
    _write_elf(rootfs / "usr" / "lib" / "libcrypto.so", 62)
    inventory = InventoryScanner(max_file_size_mb=1).scan(rootfs)

    targets = discover_emulation_targets(rootfs, inventory.assets, max_targets=1)

    assert len(targets) == 1
    assert targets[0].relative_path == "usr/sbin/httpd"
    assert targets[0].architecture == "arm"
    assert "service_name" in targets[0].reasons


def test_elf_preflight_classifies_required_interpreter_inside_rootfs(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    interpreter = "/lib64/ld-linux-x86-64.so.2"
    _write_elf(binary, 62, interpreter=interpreter)
    inventory = InventoryScanner(max_file_size_mb=1).scan(rootfs)
    target = discover_emulation_targets(rootfs, inventory.assets, max_targets=1)[0]

    profile = profile_elf(binary)
    missing = preflight_emulation_target(rootfs, target)
    loader = rootfs / interpreter.lstrip("/")
    loader.parent.mkdir(parents=True, exist_ok=True)
    loader.write_bytes(b"loader")
    ready = preflight_emulation_target(rootfs, target)

    assert profile is not None
    assert profile.interpreter == interpreter
    assert missing.status == "missing_interpreter"
    assert missing.interpreter_path == loader
    assert ready.status == "ready"
    assert ready.interpreter_path == loader


def test_profile_elf_rejects_header_without_loadable_segment(tmp_path):
    binary = tmp_path / "truncated-elf"
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = (62).to_bytes(2, "little")
    binary.write_bytes(header)

    assert profile_elf(binary) is None


def test_workflow_records_missing_interpreter_without_creating_probe_agent(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    _write_elf(binary, 62, interpreter="/lib64/ld-linux-x86-64.so.2")
    backend_marker = tmp_path / "backend-called"
    backend = tmp_path / "fake_qemu.py"
    backend.write_text(
        f"from pathlib import Path\nPath({backend_marker.as_posix()!r}).write_text('called')\n",
        encoding="utf-8",
    )
    config = AppConfig()
    config.emulation.max_targets = 1
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["x86_64"] = [sys.executable, backend.as_posix()]
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")
    roles: list[str] = []

    class FakeReactAgent:
        def __init__(self, role, tools):
            self.role = role
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            roles.append(self.role)
            self.tools["list_emulation_targets"].execute()
            return self.tools["read_emulation_evidence"].execute()

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=lambda role, context, tools, max_iterations: FakeReactAgent(role, tools),
    )

    assert result.status == "unsupported_targets"
    assert roles == ["master"]
    assert result.preflight[0].status == "missing_interpreter"
    assert result.preflight[0].interpreter == "/lib64/ld-linux-x86-64.so.2"
    master_payload = json.loads(result.agents[0].output)
    assert master_payload["preflight"][0]["status"] == "missing_interpreter"
    assert not backend_marker.exists()


def test_workflow_records_discovered_target_without_configured_backend(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 62)
    config = AppConfig()
    config.emulation.qemu_commands.pop("x86_64")
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")

    class FakeReactAgent:
        def __init__(self, role, tools):
            self.role = role
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            self.tools["list_emulation_targets"].execute()
            return self.tools["read_emulation_evidence"].execute()

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=lambda role, context, tools, max_iterations: FakeReactAgent(role, tools),
    )

    assert result.status == "unsupported_targets"
    assert len(result.targets) == 1
    assert result.preflight[0].status == "unsupported_backend"


def test_elf_preflight_resolves_dt_needed_without_section_headers(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    _write_dynamic_elf(binary, ["libc.so.6"])
    loader = rootfs / "lib64" / "ld-linux-x86-64.so.2"
    loader.parent.mkdir(parents=True)
    loader.write_bytes(b"loader")
    inventory = InventoryScanner(max_file_size_mb=1).scan(rootfs)
    target = discover_emulation_targets(rootfs, inventory.assets, max_targets=1)[0]

    missing = preflight_emulation_target(rootfs, target)
    libc = rootfs / "lib" / "libc.so.6"
    libc.parent.mkdir(parents=True)
    libc.write_bytes(b"libc")
    ready = preflight_emulation_target(rootfs, target)

    assert missing.needed_libraries == ["libc.so.6"]
    assert missing.status == "missing_libraries"
    assert missing.missing_libraries == ["libc.so.6"]
    assert ready.status == "ready"
    assert ready.library_paths == {"libc.so.6": libc}


def test_emulation_master_and_probe_are_independent_react_agents(tmp_path):
    target = EmulationTarget(
        path=tmp_path / "rootfs" / "usr" / "sbin" / "httpd",
        relative_path="usr/sbin/httpd",
        architecture="arm",
        sha256="a" * 64,
        score=10,
        reasons=["service_name"],
    )
    evidence_dir = tmp_path / "evidence"
    context = FlexibleContext(
        base_path=(tmp_path / "rootfs").as_posix(),
        current_dir=(tmp_path / "rootfs").as_posix(),
        output=(tmp_path / "output").as_posix(),
        agent_log_dir=(tmp_path / "logs").as_posix(),
        llm_overrides={},
    )
    fake_llm = object()

    master = build_emulation_agent(
        "master",
        context,
        [EmulationInventoryTool([target]), EmulationEvidenceTool(evidence_dir)],
        max_iterations=8,
        llm_client=fake_llm,
    )
    probe = build_emulation_agent(
        "probe",
        context.child_context(file_path=target.path.as_posix()),
        [EmulationProbeTool(
            rootfs=target.path.parents[2],
            target=target,
            command=["qemu-arm-static"],
            timeout_seconds=2,
            evidence_dir=evidence_dir,
            attempts_dir=tmp_path / "attempts",
            sandbox_command=[],
        )],
        max_iterations=8,
        llm_client=fake_llm,
    )
    assert isinstance(master, BaseAgent)
    assert isinstance(probe, BaseAgent)
    assert master is not probe
    assert set(master.tools) == {"list_emulation_targets", "read_emulation_evidence"}
    assert set(probe.tools) == {"emulate_target"}
    assert "natural-language runtime goal" in master.system_prompt
    assert "observation objective and constraints" in master.system_prompt
    assert "do not prescribe a fixed argv sequence" in master.system_prompt
    assert "target-scoped emulation probe" in probe.system_prompt
    assert "nonzero or timed-out attempt" in probe.system_prompt
    assert "use the observed output" in probe.system_prompt
    assert master.output_schema["required"] == ["thought", "action"]


def test_natural_language_master_selects_tools_and_delegates_target_probe(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    backend = tmp_path / "fake_qemu.py"
    backend.write_text("print('bounded runtime evidence')\n", encoding="utf-8")
    config = AppConfig()
    config.emulation.max_targets = 1
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["arm"] = [sys.executable, backend.as_posix()]
    config.emulation.user_input = "Inspect the selected service executable and collect bounded startup evidence."
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")
    calls: list[tuple[str, str, list[str]]] = []

    class FakeReactAgent:
        def __init__(self, role, context, tools):
            self.role = role
            self.context = context
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            calls.append((self.role, user_input, sorted(self.tools)))
            if self.role == "master":
                inventory = json.loads(self.tools["list_emulation_targets"].execute())
                target = inventory["targets"][0]["relative_path"]
                self.tools["delegate_emulation_task"].execute(
                    target=target,
                    task="Choose a harmless argument and collect process startup evidence.",
                )
                self.tools["read_emulation_evidence"].execute()
                return "The requested bounded startup probe completed."
            return self.tools["emulate_target"].execute(argv=["--help"])

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=lambda role, context, tools, max_iterations: FakeReactAgent(role, context, tools),
    )

    assert result.status == "completed"
    assert result.user_input == config.emulation.user_input
    assert [record.role for record in result.agents] == ["master", "probe"]
    assert calls[0] == (
        "master",
        config.emulation.user_input,
        [
            "delegate_emulation_task",
            "delegate_emulation_tasks",
            "list_emulation_targets",
            "read_emulation_evidence",
        ],
    )
    assert calls[1][0] == "probe"
    assert "Choose a harmless argument" in calls[1][1]
    assert calls[1][2] == ["emulate_target"]
    assert result.agents[1].task == "Choose a harmless argument and collect process startup evidence."
    assert len(result.evidence) == 1
    assert result.evidence[0]["result"]["payload"]["status"] == "completed"
    assert result.manifest.is_file()


def test_standalone_emulation_workflow_runs_react_agents_and_writes_manifest(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    backend = tmp_path / "fake_qemu.py"
    backend.write_text(
        "import json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n",
        encoding="utf-8",
    )
    config = AppConfig()
    config.emulation.max_targets = 1
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["arm"] = [sys.executable, backend.as_posix()]
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")
    calls: list[tuple[str, list[str]]] = []

    class FakeReactAgent:
        def __init__(self, role, tools):
            self.role = role
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            calls.append((self.role, sorted(self.tools)))
            if self.role == "probe":
                return self.tools["emulate_target"].execute(argv=["--help"])
            inventory = json.loads(self.tools["list_emulation_targets"].execute())
            self.tools["delegate_emulation_task"].execute(
                target=inventory["targets"][0]["relative_path"],
                task="Collect bounded help output.",
            )
            self.tools["read_emulation_evidence"].execute()
            return "Runtime evidence collected."

    def agent_factory(role, context, tools, max_iterations):
        assert max_iterations == 8
        return FakeReactAgent(role, tools)

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=agent_factory,
    )

    assert result.status == "completed"
    assert [record.role for record in result.agents] == ["master", "probe"]
    assert calls == [
        (
            "master",
            [
                "delegate_emulation_task",
                "delegate_emulation_tasks",
                "list_emulation_targets",
                "read_emulation_evidence",
            ],
        ),
        ("probe", ["emulate_target"]),
    ]
    assert result.manifest.is_file()
    assert len(result.evidence) == 1
    assert result.evidence[0]["result"]["ok"] is True


def test_emulation_workflow_is_partial_when_probe_process_fails(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    backend = tmp_path / "failing_qemu.py"
    backend.write_text("raise SystemExit(7)\n", encoding="utf-8")
    config = AppConfig()
    config.emulation.max_targets = 1
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["arm"] = [sys.executable, backend.as_posix()]
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")

    class FakeReactAgent:
        def __init__(self, role, tools):
            self.role = role
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            if self.role == "probe":
                return self.tools["emulate_target"].execute(argv=[])
            inventory = json.loads(self.tools["list_emulation_targets"].execute())
            self.tools["delegate_emulation_task"].execute(
                target=inventory["targets"][0]["relative_path"],
                task="Collect process exit evidence.",
            )
            self.tools["read_emulation_evidence"].execute()
            return "Probe reviewed."

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=lambda role, context, tools, max_iterations: FakeReactAgent(role, tools),
    )

    assert result.status == "partial"
    assert result.evidence[0]["result"]["payload"]["status"] == "failed"
    assert result.evidence[0]["result"]["payload"]["exit_code"] == 7


def test_emulation_workflow_marks_react_role_incomplete_without_required_tool_use(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    backend = tmp_path / "fake_qemu.py"
    backend.write_text("print('ok')\n", encoding="utf-8")
    config = AppConfig()
    config.emulation.max_targets = 1
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["arm"] = [sys.executable, backend.as_posix()]
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")

    class FakeReactAgent:
        def __init__(self, role, tools):
            self.role = role
            self.tools = {tool.name: tool for tool in tools}

        def run(self, user_input):
            if self.role == "probe":
                return self.tools["emulate_target"].execute(argv=[])
            self.tools["delegate_emulation_task"].execute(
                target="usr/sbin/httpd",
                task="Collect bounded startup evidence.",
            )
            self.tools["read_emulation_evidence"].execute()
            return "Finished without inventory action."

    result = run_emulation_workflow(
        rootfs,
        config,
        workspace,
        agent_factory=lambda role, context, tools, max_iterations: FakeReactAgent(role, tools),
    )

    assert result.status == "partial"
    assert result.agents[0].role == "master"
    assert result.agents[0].status == "incomplete"
    assert result.agents[0].error == "master agent finished without using list_emulation_targets"


def test_sandboxed_probe_reports_missing_qemu_backend_as_tool_error(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    _write_elf(binary, 40)
    target = EmulationTarget(
        path=binary,
        relative_path="usr/sbin/httpd",
        architecture="arm",
        sha256="b" * 64,
        score=10,
        reasons=["service_name"],
    )
    probe = EmulationProbeTool(
        rootfs=rootfs,
        target=target,
        command=[(tmp_path / "missing-qemu").as_posix()],
        timeout_seconds=2,
        evidence_dir=tmp_path / "evidence",
        attempts_dir=tmp_path / "attempts",
        sandbox_command=["bwrap"],
    )

    result = json.loads(probe.execute(argv=[]))

    assert result["ok"] is False
    assert "QEMU executable is unavailable" in result["error"]


def test_sandboxed_probe_uses_immutable_firmware_mount_and_controlled_runtime_dirs(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    _write_elf(binary, 40)
    sandbox = tmp_path / "fake_sandbox.py"
    sandbox.write_text("import sys\nprint(' '.join(sys.argv[1:]))\n", encoding="utf-8")
    target = EmulationTarget(
        path=binary,
        relative_path="usr/sbin/httpd",
        architecture="arm",
        sha256="c" * 64,
        score=10,
        reasons=["service_name"],
    )
    probe = EmulationProbeTool(
        rootfs=rootfs,
        target=target,
        command=[sys.executable],
        timeout_seconds=2,
        evidence_dir=tmp_path / "evidence",
        attempts_dir=tmp_path / "attempts",
        sandbox_command=[sys.executable, sandbox.as_posix()],
    )

    result = json.loads(probe.execute(argv=[]))
    command = result["payload"]["command"]

    assert result["ok"] is True
    assert result["payload"]["filesystem_isolation"] is True
    assert ["--tmpfs", "/"] == command[2:4]
    assert ["--ro-bind", rootfs.as_posix(), "/firmware"] == command[6:9]
    assert ["--symlink", "firmware/usr", "/usr"] in [command[index:index + 3] for index in range(len(command) - 2)]


def test_probe_normalizes_duplicate_target_path_and_appends_attempts(tmp_path):
    rootfs = tmp_path / "rootfs"
    binary = rootfs / "usr" / "sbin" / "httpd"
    _write_elf(binary, 40)
    backend = tmp_path / "fake_qemu.py"
    backend.write_text("import sys\nprint(' '.join(sys.argv[1:]))\n", encoding="utf-8")
    target = EmulationTarget(
        path=binary,
        relative_path="usr/sbin/httpd",
        architecture="arm",
        sha256="d" * 64,
        score=10,
        reasons=["service_name"],
    )
    probe = EmulationProbeTool(
        rootfs=rootfs,
        target=target,
        command=[sys.executable, backend.as_posix()],
        timeout_seconds=2,
        evidence_dir=tmp_path / "evidence",
        attempts_dir=tmp_path / "attempts",
        sandbox_command=[],
    )

    first = json.loads(probe.execute(argv=["usr/sbin/httpd", "--help"]))
    second = json.loads(probe.execute(argv=["--version"]))
    record = json.loads((tmp_path / "evidence" / ("d" * 64 + ".json")).read_text(encoding="utf-8"))

    assert first["payload"]["requested_argv"] == ["usr/sbin/httpd", "--help"]
    assert first["payload"]["effective_argv"] == ["--help"]
    assert first["payload"]["argv_normalizations"]
    assert second["payload"]["effective_argv"] == ["--version"]
    assert len(record["attempts"]) == 2
    assert record["attempts"][0]["effective_argv"] == ["--help"]
    assert record["attempts"][1]["effective_argv"] == ["--version"]


def test_evidence_tool_compacts_retained_attempts_within_history_budget(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    record = {
        "target": {
            "path": (tmp_path / "rootfs" / "usr" / "sbin" / "httpd").as_posix(),
            "relative_path": "usr/sbin/httpd",
            "architecture": "arm",
            "sha256": "e" * 64,
        },
        "result": {"ok": True, "payload": {"status": "failed", "exit_code": 7}},
        "attempts": [
            {
                "attempt": index,
                "requested_argv": [f"--attempt-{index}"],
                "effective_argv": [f"--attempt-{index}"],
                "result": {
                    "ok": True,
                    "payload": {
                        "status": "failed" if index < 10 else "completed",
                        "exit_code": 7 if index < 10 else 0,
                        "stdout_excerpt": "stdout " * 100,
                        "stderr_excerpt": "stderr " * 100,
                    },
                },
            }
            for index in range(1, 11)
        ],
    }
    (evidence_dir / "e.json").write_text(json.dumps(record), encoding="utf-8")
    context = FlexibleContext(history_tool_keep_chars=900)
    tool = EmulationEvidenceTool(evidence_dir, context=context)

    result = tool.execute()
    payload = json.loads(result)

    assert len(result) <= 720
    assert payload["record_count"] == 1
    assert payload["records"][0]["target"] == "usr/sbin/httpd"
    assert payload["records"][0]["omitted_attempts"] == 2
    assert payload["records"][0]["attempts"][-1]["status"] == "completed"


def test_bounded_evidence_fallback_drops_long_detail_path(tmp_path):
    payload = {
        "records": [{
            "target": "usr/sbin/httpd",
            "attempts": [{"attempt": 1, "status": "failed", "exit_code": 7}],
            "omitted_attempts": 4,
        }],
        "record_count": 1,
        "full_records_dir": (tmp_path / ("deep-" * 100)).as_posix(),
    }

    result = _bounded_json(payload, 96)
    parsed = json.loads(result)

    assert len(result) <= 96
    assert parsed["record_count"] == 1
    assert parsed["targets"][0]["omitted_attempts"] == 4


def test_evidence_tool_honors_tiny_history_budget(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "e.json").write_text(
        json.dumps({"target": {"relative_path": "bin/app"}, "result": {"ok": True}}),
        encoding="utf-8",
    )
    tool = EmulationEvidenceTool(evidence_dir, context=FlexibleContext(history_tool_keep_chars=4))

    result = tool.execute()

    assert len(result) <= 4
    assert result == "{}"


def test_master_parallel_delegation_creates_independent_target_tasks(tmp_path):
    rootfs = tmp_path / "rootfs"
    _write_elf(rootfs / "usr" / "sbin" / "httpd", 40)
    _write_elf(rootfs / "usr" / "sbin" / "dropbear", 40)
    dropbear_bytes = rootfs.joinpath("usr", "sbin", "dropbear").read_bytes()
    rootfs.joinpath("usr", "sbin", "dropbear").write_bytes(dropbear_bytes + b"dropbear")
    backend = tmp_path / "fake_qemu.py"
    backend.write_text("print('ok')\n", encoding="utf-8")
    config = AppConfig()
    config.emulation.max_targets = 2
    config.emulation.sandbox_command = []
    config.emulation.qemu_commands["arm"] = [sys.executable, backend.as_posix()]
    workspace = WorkspaceManager(tmp_path).prepare(tmp_path / "run")
    probe_contexts: list[FlexibleContext] = []
    probe_prompts: list[str] = []
    delegation_results: list[dict] = []
    delegation_timeouts: dict[str, int] = {}

    class FakeReactAgent:
        def __init__(self, role, context, tools):
            self.role = role
            self.context = context
            self.tools = {tool.name: tool for tool in tools}
            if role == "probe":
                probe_contexts.append(context)
            else:
                delegation_timeouts.update({
                    name: self.tools[name].timeout
                    for name in ("delegate_emulation_task", "delegate_emulation_tasks")
                })

        def run(self, user_input):
            if self.role == "probe":
                probe_prompts.append(user_input)
                return self.tools["emulate_target"].execute(argv=[])
            inventory = json.loads(self.tools["list_emulation_targets"].execute())
            paths = {item["relative_path"] for item in inventory["targets"]}
            delegation_results.append(json.loads(self.tools["delegate_emulation_tasks"].execute(tasks=[
                {
                    "target": "usr/sbin/dropbear",
                    "task": "Collect bounded command-line option evidence.",
                },
                {
                    "target": "usr/sbin/httpd",
                    "task": "Collect bounded startup argument evidence.",
                },
            ])))
            assert paths == {"usr/sbin/dropbear", "usr/sbin/httpd"}
            self.tools["read_emulation_evidence"].execute()
            return "Independent runtime tasks reviewed."

    def agent_factory(role, context, tools, max_iterations):
        return FakeReactAgent(role, context, tools)

    result = run_emulation_workflow(rootfs, config, workspace, agent_factory=agent_factory)

    assert result.status == "completed"
    assert {context.file_path for context in probe_contexts} == {
        (rootfs / "usr" / "sbin" / "dropbear").as_posix(),
        (rootfs / "usr" / "sbin" / "httpd").as_posix(),
    }
    assert len(probe_contexts) == 2
    assert {context.get("delegated_task") for context in probe_contexts} == {
        "Collect bounded command-line option evidence.",
        "Collect bounded startup argument evidence.",
    }
    assert all(config.emulation.user_input in prompt for prompt in probe_prompts)
    assert all("observation objective, not an argv contract" in prompt for prompt in probe_prompts)
    assert all("choose the smallest sufficient argv subset" in prompt for prompt in probe_prompts)
    assert len({context.get("agent_instance_name") for context in probe_contexts}) == 2
    assert delegation_results[0]["delegation_limit"] == {
        "requested_task_count": 2,
        "accepted_task_count": 2,
        "omitted_task_count": 0,
        "max_parallel_tasks": 3,
    }
    minimum_child_budget = config.emulation.max_iterations_per_agent * (
        config.llm.timeout_seconds + config.emulation.timeout_seconds
    )
    assert set(delegation_timeouts) == {"delegate_emulation_task", "delegate_emulation_tasks"}
    assert all(timeout >= minimum_child_budget for timeout in delegation_timeouts.values())
    assert [record.role for record in result.agents] == ["master", "probe", "probe"]
    assert {record.task for record in result.agents[1:]} == {
        "Collect bounded command-line option evidence.",
        "Collect bounded startup argument evidence.",
    }
    assert len(result.evidence) == 2


def test_emulation_cli_dispatches_only_standalone_workflow(tmp_path, monkeypatch):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    config_path = tmp_path / "config.yaml"
    config_path.write_text("tools: {}\n", encoding="utf-8")
    output = tmp_path / "emulation-run"
    seen = {}

    def fake_run(firmware_path, config, workspace):
        manifest = workspace.artifacts_dir / "emulation" / "manifest.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        result = EmulationWorkflowResult(
            status="no_targets",
            rootfs=firmware_path,
            targets=[],
            agents=[],
            evidence=[],
            limitations=["no targets"],
            manifest=manifest,
        )
        manifest.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        seen["firmware_path"] = firmware_path
        seen["workspace"] = workspace.run_dir
        seen["token_usage_path"] = config.llm.token_usage_path
        return result

    monkeypatch.setattr("auto_firm_agent.emulation.cli.run_emulation_workflow", fake_run)

    result = CliRunner().invoke(emulation_app, [
        rootfs.as_posix(),
        "--config", config_path.as_posix(),
        "--output", output.as_posix(),
    ])

    assert result.exit_code == 0, result.output
    assert seen == {
        "firmware_path": rootfs.resolve(),
        "workspace": output.resolve(),
        "token_usage_path": None,
    }
    assert "Emulation Summary" in result.output


def test_emulation_cli_accepts_natural_language_task(tmp_path, monkeypatch):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    config_path = tmp_path / "config.yaml"
    config_path.write_text("tools: {}\n", encoding="utf-8")
    output = tmp_path / "emulation-run"
    requested_task = "Run bounded probes for the command-line behavior most relevant to service startup."
    seen = {}

    def fake_run(firmware_path, config, workspace):
        seen["task"] = config.emulation.user_input
        manifest = workspace.artifacts_dir / "emulation" / "manifest.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        result = EmulationWorkflowResult(
            status="no_targets",
            rootfs=firmware_path,
            targets=[],
            agents=[],
            evidence=[],
            limitations=[],
            manifest=manifest,
        )
        manifest.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        return result

    monkeypatch.setattr("auto_firm_agent.emulation.cli.run_emulation_workflow", fake_run)

    result = CliRunner().invoke(emulation_app, [
        rootfs.as_posix(),
        "--config", config_path.as_posix(),
        "--output", output.as_posix(),
        "--task", requested_task,
    ])

    assert result.exit_code == 0, result.output
    assert seen["task"] == requested_task


def test_emulation_cli_preserves_explicit_token_usage_path(tmp_path, monkeypatch):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    explicit_token_path = tmp_path / "shared" / "emulation-usage.jsonl"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"llm:\n  token_usage_path: {explicit_token_path.as_posix()}\ntools: {{}}\n",
        encoding="utf-8",
    )
    output = tmp_path / "emulation-run"
    seen = {}

    def fake_run(firmware_path, config, workspace):
        seen["token_usage_path"] = config.llm.token_usage_path
        manifest = workspace.artifacts_dir / "emulation" / "manifest.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        result = EmulationWorkflowResult(
            status="no_targets",
            rootfs=firmware_path,
            targets=[],
            agents=[],
            evidence=[],
            limitations=[],
            manifest=manifest,
        )
        manifest.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        return result

    monkeypatch.setattr("auto_firm_agent.emulation.cli.run_emulation_workflow", fake_run)

    result = CliRunner().invoke(emulation_app, [
        rootfs.as_posix(),
        "--config", config_path.as_posix(),
        "--output", output.as_posix(),
    ])

    assert result.exit_code == 0, result.output
    assert seen["token_usage_path"] == explicit_token_path
