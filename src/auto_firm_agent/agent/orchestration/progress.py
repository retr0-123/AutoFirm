from typing import Any


def progress_update(progress: Any | None, phase: str, status: str, **counts: int | str) -> None:
    if progress is not None:
        progress.update(phase, status, **counts)


def firmhive_progress_callback(progress: Any | None):
    return lambda phase, status: progress_update(progress, phase, status)


def report_firmhive_completion(progress: Any | None, findings: int) -> None:
    progress_update(progress, "firmhive_analysis", "complete", findings=findings)
    progress_update(progress, "llm", "complete")
