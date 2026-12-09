from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Workspace:
    project_root: Path
    run_dir: Path
    logs_dir: Path
    artifacts_dir: Path
    reports_dir: Path


class WorkspaceManager:
    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root.resolve()

    def prepare(self, output_dir: Path) -> Workspace:
        run_dir = output_dir.resolve()

        logs_dir = run_dir / "logs"
        artifacts_dir = run_dir / "artifacts"
        reports_dir = run_dir / "reports"
        for directory in (logs_dir, artifacts_dir, reports_dir):
            directory.mkdir(parents=True, exist_ok=True)

        return Workspace(
            project_root=self.project_root,
            run_dir=run_dir,
            logs_dir=logs_dir,
            artifacts_dir=artifacts_dir,
            reports_dir=reports_dir,
        )
