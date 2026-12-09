from collections.abc import Callable

from auto_firm_agent.config.schema import AppConfig
from auto_firm_agent.agent.orchestration.progress import progress_update
from auto_firm_agent.agent.runtime.master_factory import FirmHiveRuntimeComponents

ProgressUpdate = Callable[[str, str], None]


def run_firmhive_agent_phases(
    components: FirmHiveRuntimeComponents,
    config: AppConfig,
    progress: ProgressUpdate | None = None,
) -> None:
    mode = config.firmhive.mode
    progress_callback = _ProgressCallback(progress)
    if mode in {"analyze", "all"}:
        progress_update(progress_callback, "firmhive_analysis", "running")
        components.analysis.run()
    if mode in {"verify", "all"} and not config.ablation.disable_verification:
        progress_update(progress_callback, "firmhive_verification", "running")
        verify_workers = max(1, min(config.firmhive.max_workers, config.firmhive.verification_max_workers))
        if verify_workers > 1:
            components.verification.verify_concurrently(max_workers=verify_workers)
        else:
            components.verification.verify()
        progress_update(progress_callback, "firmhive_verification", "complete")


class _ProgressCallback:
    def __init__(self, progress: ProgressUpdate | None) -> None:
        self.progress = progress

    def update(self, phase: str, status: str, **counts: int | str) -> None:
        if self.progress is not None:
            self.progress(phase, status)
