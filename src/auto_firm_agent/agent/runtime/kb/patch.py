from auto_firm_agent.agent.knowledge.schema import KnowledgePatch


def knowledge_patch_has_updates(patch: KnowledgePatch) -> bool:
    return bool(
        patch.firmware_structure
        or patch.external_entries
        or patch.vulnerability_points
        or patch.confirmed_findings
        or patch.protocol_facts
        or patch.connectivity_facts
        or patch.handoff_facts
        or patch.dataflow_facts
        or patch.vulnerability_effects
        or patch.agent_observations
    )
