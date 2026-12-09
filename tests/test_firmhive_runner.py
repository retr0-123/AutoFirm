import os
import subprocess
from pathlib import Path


def test_firmware20_firmhive_runner_delegates_to_canonical_benchmark(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"schema_version": 1}\n', encoding="utf-8")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_poetry = fake_bin / "poetry"
    fake_poetry.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    fake_poetry.chmod(0o755)

    env = os.environ.copy()
    env.update(
        {
            "AFA_FIRMWARE_ROOT": (tmp_path / "firmware").as_posix(),
            "AFA_EXPERIMENT_OUT": (tmp_path / "out").as_posix(),
            "PATH": f"{fake_bin}:{env['PATH']}",
        }
    )

    result = subprocess.run(
        ["bash", (repo_root / "scripts" / "run_firmware20_firmhive.sh").as_posix(), manifest.as_posix()],
        cwd=repo_root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0
    assert "auto-firm-agent\nbenchmark\n" in result.stdout
    assert f"--manifest\n{manifest}\n" in result.stdout
    assert "--firmhive-command" in result.stdout
    assert f"Canonical run summary: {tmp_path / 'out'}/summary.jsonl" in result.stdout
