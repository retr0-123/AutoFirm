from pathlib import Path

from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase
from auto_firm_agent.agent.runtime.artifacts import write_normalized_artifacts
from auto_firm_agent.agent.runtime.kb.merge import merge_runtime_kb
from auto_firm_agent.agent.state.schema import FirmwareGraphState


def merge_and_write_firmhive_state(
    state: FirmwareGraphState,
    runtime_kb: FirmKnowledgeBase,
    artifacts_dir: Path,
) -> FirmwareGraphState:
    state.firm_kb = merge_runtime_kb(runtime_kb, state.firm_kb)
    write_normalized_artifacts(state, artifacts_dir)
    return state
