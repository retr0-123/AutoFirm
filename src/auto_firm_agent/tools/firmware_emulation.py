import hashlib
import os
import signal
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Sequence

from auto_firm_agent.analysis.models import Finding
from auto_firm_agent.tools.base import AgentToolCard, observation


class QemuUserEmulationTool:
    name = "firmware-emulation"
    capabilities = {"qemu_user_emulation"}

    def __init__(
        self,
        command: Sequence[str],
        timeout_seconds: int,
        output_dir: Path,
        sandbox_command: Sequence[str] | None = None,
    ) -> None:
        if not command:
            raise ValueError("QEMU command must not be empty")
        self.command = [str(part) for part in command]
        self.timeout_seconds = timeout_seconds
        self.output_dir = output_dir
        self.sandbox_command = [str(part) for part in (sandbox_command or [])]
        self.agent_tool_cards = [
            AgentToolCard(
                name="qemu_run_binary",
                when_to_use="Use after static analysis identifies one firmware binary whose startup or bounded runtime behavior answers a concrete evidence question.",
                input_schema={
                    "action": "qemu_run_binary",
                    "rootfs": "/absolute/extracted/rootfs",
                    "binary": "/absolute/extracted/rootfs/path/to/binary",
                    "argv": ["optional", "arguments"],
                },
                guidance="Run one binary per action. Treat filesystem isolation as unavailable until a sandbox backend is configured.",
            )
        ]
        self.agent_action_handlers = {"qemu_run_binary": self._handle_action}

    def _handle_action(self, finding: Finding, action: dict[str, object]) -> dict[str, object]:
        rootfs = _allowed_rootfs(finding, str(action.get("rootfs", "")))
        if rootfs is None:
            return observation("qemu_run_binary", error="requested rootfs is outside the authorized firmware scope")
        binary = _contained_binary(rootfs, str(action.get("binary", "")))
        if binary is None:
            return observation("qemu_run_binary", error="requested binary is outside rootfs or is not a file")
        argv = _bounded_argv(action.get("argv", []))
        if argv is None:
            return observation("qemu_run_binary", error="argv must contain at most 32 bounded strings")
        if self.sandbox_command and _resolve_executable(self.command[0]) is None:
            return observation("qemu_run_binary", error=f"QEMU executable is unavailable: {self.command[0]}")

        self.output_dir.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix="qemu-user-", dir=self.output_dir))
        stdout_path = run_dir / "stdout.log"
        stderr_path = run_dir / "stderr.log"
        command, isolated = _execution_command(self.command, self.sandbox_command, rootfs, binary, argv)
        timed_out, exit_code, start_error = _run_process(
            command,
            rootfs,
            stdout_path,
            stderr_path,
            self.timeout_seconds,
        )
        if start_error is not None:
            return observation("qemu_run_binary", error=f"QEMU could not start: {start_error}")
        status = "timed_out" if timed_out else ("completed" if exit_code == 0 else "failed")
        payload = {
            "status": status,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "command": command,
            "rootfs": rootfs.as_posix(),
            "binary": binary.as_posix(),
            "target_sha256": _sha256(binary),
            "stdout_log": stdout_path.as_posix(),
            "stderr_log": stderr_path.as_posix(),
            "stdout_excerpt": _excerpt(stdout_path),
            "stderr_excerpt": _excerpt(stderr_path),
            "filesystem_isolation": isolated,
            "network_isolation": isolated,
            "limitations": [] if isolated else [
                "QEMU user-mode -L redirects the ELF loader prefix but does not isolate host filesystem or network access",
            ],
        }
        return observation("qemu_run_binary", payload)


def _allowed_rootfs(finding: Finding, requested: str) -> Path | None:
    if not requested:
        return None
    try:
        rootfs = Path(requested).resolve()
    except OSError:
        return None
    if not rootfs.is_dir():
        return None
    allowed = [path.resolve() for path in finding.affected_files if path.is_dir()]
    allowed.extend(Path(path).resolve() for path in finding.route if Path(path).is_dir())
    return rootfs if any(_is_within(rootfs, parent) for parent in allowed) else None


def _contained_binary(rootfs: Path, requested: str) -> Path | None:
    if not requested:
        return None
    try:
        binary = Path(requested).resolve()
    except OSError:
        return None
    return binary if binary.is_file() and _is_within(binary, rootfs) else None


def _bounded_argv(value: object) -> list[str] | None:
    if not isinstance(value, list) or len(value) > 32:
        return None
    if any(not isinstance(item, str) or len(item) > 4096 for item in value):
        return None
    return list(value)


def _run_process(
    command: list[str],
    rootfs: Path,
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: int,
) -> tuple[bool, int | None, str | None]:
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        try:
            process = subprocess.Popen(
                command,
                cwd=rootfs,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
        except OSError as exc:
            message = str(exc)
            stderr.write((message + "\n").encode("utf-8", errors="replace"))
            return False, None, message
        try:
            return False, process.wait(timeout=timeout_seconds), None
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            return True, process.returncode, None


def _execution_command(
    qemu_command: list[str],
    sandbox_command: list[str],
    rootfs: Path,
    binary: Path,
    argv: list[str],
) -> tuple[list[str], bool]:
    if not sandbox_command:
        return [*qemu_command, "-L", rootfs.as_posix(), binary.as_posix(), *argv], False
    qemu_executable = _resolve_executable(qemu_command[0])
    if qemu_executable is None:
        raise FileNotFoundError(qemu_command[0])
    guest_binary = "/firmware/" + binary.relative_to(rootfs).as_posix()
    top_level_links: list[str] = []
    controlled_paths = {"afa", "dev", "firmware", "proc", "tmp"}
    for entry in sorted(rootfs.iterdir(), key=lambda path: path.name):
        if entry.name in controlled_paths:
            continue
        top_level_links.extend(["--symlink", f"firmware/{entry.name}", f"/{entry.name}"])
    return [
        *sandbox_command,
        "--tmpfs", "/",
        "--dir", "/firmware",
        "--ro-bind", rootfs.as_posix(), "/firmware",
        *top_level_links,
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--dir", "/afa",
        "--ro-bind", qemu_executable, "/afa/qemu",
        "--chdir", "/",
        "--",
        "/afa/qemu",
        *qemu_command[1:],
        "-L", "/firmware",
        guest_binary,
        *argv,
    ], True


def _resolve_executable(value: str) -> str | None:
    resolved = shutil.which(value)
    if resolved is not None:
        return Path(resolved).resolve().as_posix()
    path = Path(value)
    return path.resolve().as_posix() if path.is_file() and os.access(path, os.X_OK) else None


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _excerpt(path: Path, limit: int = 4000) -> str:
    with path.open("rb") as stream:
        return stream.read(limit).decode("utf-8", errors="replace")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
