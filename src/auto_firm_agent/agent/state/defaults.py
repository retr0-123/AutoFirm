from __future__ import annotations

from typing import TYPE_CHECKING

from auto_firm_agent.agent.state.kb import default_firm_kb, ensure_firm_kb

if TYPE_CHECKING:
    from auto_firm_agent.agent.state.schema import FirmwareGraphState


def ensure_graph_state_defaults(state: FirmwareGraphState) -> None:
    state.firm_kb = ensure_firm_kb(state.firmware_path, state.firm_kb)
