from auto_firm_agent.agent.state.defaults import default_firm_kb
from auto_firm_agent.agent.state.defaults import ensure_graph_state_defaults
from auto_firm_agent.agent.state.kb import ensure_firm_kb
from auto_firm_agent.agent.state.schema import FirmwareGraphState, FirmwareGraphState as SchemaFirmwareGraphState


def test_firmware_graph_state_has_exact_active_contract():
    assert set(FirmwareGraphState.model_fields) == {
        "firmware_path",
        "inventory",
        "findings",
        "firm_kb",
        "agent_trace",
        "firmhive_trace",
        "verification_results",
        "evidence_graph",
        "hypotheses",
        "gap_tasks",
        "limitations",
        "artifacts",
    }


def test_graph_state_import_paths_are_available_after_package_restructure():
    from auto_firm_agent.agent.state.defaults import ensure_graph_state_defaults as packaged_ensure_defaults
    from auto_firm_agent.agent.state.kb import ensure_firm_kb as packaged_ensure_firm_kb
    from auto_firm_agent.agent.state.schema import FirmwareGraphState as PackagedFirmwareGraphState

    assert ensure_graph_state_defaults is packaged_ensure_defaults
    assert ensure_firm_kb is packaged_ensure_firm_kb
    assert FirmwareGraphState is PackagedFirmwareGraphState


def test_firmware_graph_state_initializes_default_firm_kb(tmp_path):
    state = FirmwareGraphState(firmware_path=tmp_path)

    assert state.firm_kb is not None
    assert state.firm_kb.firmware_root == tmp_path


def test_default_firm_kb_uses_firmware_path(tmp_path):
    kb = default_firm_kb(tmp_path)

    assert kb.firmware_root == tmp_path


def test_ensure_graph_state_defaults_preserves_existing_firm_kb(tmp_path):
    existing = default_firm_kb(tmp_path / "existing")
    state = FirmwareGraphState(firmware_path=tmp_path, firm_kb=existing)

    ensure_graph_state_defaults(state)

    assert state.firm_kb is existing


def test_ensure_graph_state_defaults_adds_missing_firm_kb(tmp_path):
    state = FirmwareGraphState.model_construct(firmware_path=tmp_path, firm_kb=None)

    ensure_graph_state_defaults(state)

    assert state.firm_kb is not None
    assert state.firm_kb.firmware_root == tmp_path


def test_ensure_firm_kb_preserves_existing_or_creates_default(tmp_path):
    existing = default_firm_kb(tmp_path / "existing")

    assert ensure_firm_kb(tmp_path, existing) is existing
    created = ensure_firm_kb(tmp_path, None)
    assert created.firmware_root == tmp_path


def test_graph_state_reexports_schema_model(tmp_path):
    state = SchemaFirmwareGraphState(firmware_path=tmp_path)

    assert FirmwareGraphState is SchemaFirmwareGraphState
    assert state.firm_kb is not None
    assert state.firm_kb.firmware_root == tmp_path
