import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Sequence

from auto_firm_agent.tools.base import InputPreparationResult


class UnblobFirmwareTool:
    name = "firmware-unpack"
    capabilities = {"firmware_unpack"}

    def __init__(
        self,
        command: Sequence[str],
        timeout_seconds: int = 900,
        max_depth: int = 10,
        process_num: int = 2,
    ) -> None:
        if not command:
            raise ValueError("unblob command must not be empty")
        self.command = [str(part) for part in command]
        self.timeout_seconds = timeout_seconds
        self.max_depth = max_depth
        self.process_num = process_num

    def supports(self, source: Path) -> bool:
        return source.is_file()

    def prepare(self, source: Path, output_dir: Path) -> InputPreparationResult:
        if output_dir.exists() and any(output_dir.iterdir()):
            raise FileExistsError(f"unpacking output is not empty: {output_dir}")
        output_dir.mkdir(parents=True, exist_ok=True)
        extracted_dir = output_dir / "extracted"
        report_path = output_dir / "unblob-report.json"
        log_path = output_dir / "unblob.log"
        stdout_path = output_dir / "stdout.log"
        stderr_path = output_dir / "stderr.log"
        command = [
            *self.command,
            "-e", extracted_dir.as_posix(),
            "-d", str(self.max_depth),
            "-p", str(self.process_num),
            "--report", report_path.as_posix(),
            "--log", log_path.as_posix(),
            source.as_posix(),
        ]

        timed_out = False
        start_error: str | None = None
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            try:
                completed = subprocess.run(
                    command,
                    stdout=stdout,
                    stderr=stderr,
                    timeout=self.timeout_seconds,
                    check=False,
                )
                exit_code: int | None = completed.returncode
            except subprocess.TimeoutExpired:
                exit_code = None
                timed_out = True
            except OSError as exc:
                exit_code = None
                start_error = str(exc)
                stderr.write((start_error + "\n").encode("utf-8", errors="replace"))

        prepared_path, candidates = _select_rootfs(extracted_dir, self.max_depth)
        limitations: list[str] = []
        if start_error is not None:
            limitations.append(f"unblob could not start: {start_error}")
        elif timed_out:
            limitations.append(f"unblob timed out after {self.timeout_seconds} seconds")
        elif exit_code != 0:
            limitations.append(f"unblob exited with code {exit_code}")
        status = "ready" if prepared_path is not None else ("failed" if timed_out or start_error else "partial")
        manifest_path = output_dir / "manifest.json"
        evidence: dict[str, object] = {
            "source_sha256": _sha256(source),
            "backend_command": command,
            "backend_exit_code": exit_code,
            "timed_out": timed_out,
            "start_error": start_error,
            "rootfs_candidates": candidates,
            "stdout_log": stdout_path.as_posix(),
            "stderr_log": stderr_path.as_posix(),
            "backend_log": log_path.as_posix(),
            "backend_report": report_path.as_posix(),
        }
        manifest = {
            "tool": self.name,
            "source": source.as_posix(),
            "prepared_path": prepared_path.as_posix() if prepared_path else None,
            "status": status,
            "evidence": evidence,
            "limitations": limitations,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return InputPreparationResult(
            tool=self.name,
            source=source,
            prepared_path=prepared_path,
            status=status,
            evidence=evidence,
            limitations=limitations,
            artifact=manifest_path,
        )


def _select_rootfs(extracted_dir: Path, max_depth: int) -> tuple[Path | None, list[dict[str, object]]]:
    if not extracted_dir.is_dir():
        return None, []
    candidates: list[tuple[int, Path, list[str]]] = []
    root_depth = len(extracted_dir.parts)
    for current, directories, _ in os.walk(extracted_dir, followlinks=False):
        path = Path(current)
        depth = len(path.parts) - root_depth
        if depth >= max_depth:
            directories.clear()
        names = set(directories)
        indicators = [name for name in ("bin", "sbin", "etc", "lib", "usr", "www") if name in names]
        score = sum(2 if name in {"bin", "etc", "lib"} else 1 for name in indicators)
        if score >= 5 and _is_within(path, extracted_dir):
            candidates.append((score, path, indicators))
    candidates.sort(key=lambda item: (-item[0], len(item[1].parts), item[1].as_posix()))
    records = [
        {"path": path.as_posix(), "score": score, "indicators": indicators}
        for score, path, indicators in candidates
    ]
    return (candidates[0][1] if candidates else None), records


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
