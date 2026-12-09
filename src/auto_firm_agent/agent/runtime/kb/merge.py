from auto_firm_agent.agent.knowledge.schema import FirmKnowledgeBase, KnowledgePatch


def merge_runtime_kb(runtime_kb: FirmKnowledgeBase, output_kb: FirmKnowledgeBase | None) -> FirmKnowledgeBase:
    if output_kb is None:
        return runtime_kb
    output_kb.apply_patch(KnowledgePatch(
        firmware_structure=runtime_kb.firmware_structure,
        external_entries=runtime_kb.layer_1_surface.external_entries,
        protocol_facts=runtime_kb.layer_1_surface.protocol_facts,
        connectivity_facts=runtime_kb.layer_2_connectivity.connectivity_facts,
        handoff_facts=runtime_kb.layer_2_connectivity.handoff_facts,
        dataflow_facts=runtime_kb.layer_3_dataflow.dataflow_facts,
        agent_observations=runtime_kb.layer_5_agent_memory.observations,
    ))
    return output_kb
