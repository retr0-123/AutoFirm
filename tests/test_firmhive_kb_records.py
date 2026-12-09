from pathlib import Path

from auto_firm_agent.agent.knowledge.query import rank_records_by_agent_relation
from auto_firm_agent.agent_core.firmware.tools.kb_query_cache import (
    cached_query_result,
    ensure_query_cache,
    query_cache_key,
)
from auto_firm_agent.agent_core.firmware.tools.kb_query_result import (
    disabled_query_result,
    flat_query_result,
    layered_query_payload,
    layered_query_result,
)
from auto_firm_agent.agent_core.firmware.tools.kb_records import matched_records_for_query, paths_for_query, record_matches
from auto_firm_agent.agent_core.firmware.tools.kb_record_builder import kb_from_records


def test_disabled_query_result_shape():
    assert disabled_query_result("file_path", "www/apply.cgi") == {
        "query_agent": "DisabledKnowledgeBase",
        "query": {"key": "file_path", "value": "www/apply.cgi"},
        "matched_count": 0,
        "payload": {},
    }


def test_flat_query_result_shape():
    records = [{"file_path": "www/apply.cgi"}]

    assert flat_query_result("file_path", "www/apply.cgi", records) == {
        "query_agent": "FlatMemoryQuery",
        "query": {"key": "file_path", "value": "www/apply.cgi"},
        "matched_count": 1,
        "payload": {"flat_records": records},
    }


def test_layered_query_result_shape():
    payload = {"matching_records": [{"id": "record"}]}

    assert layered_query_result("notes", "command sink", 2, payload) == {
        "query_agent": "FirmKbQueryAgent",
        "query": {"key": "notes", "value": "command sink"},
        "matched_count": 2,
        "payload": payload,
    }


def test_rank_records_by_agent_relation_uses_stable_tree_priority():
    records = [
        {"agent_id": "other", "parent_agent_id": "other-root"},
        {"agent_id": "sibling", "parent_agent_id": "parent"},
        {"agent_id": "child-agent", "parent_agent_id": "child"},
        {"agent_id": "parent", "parent_agent_id": "root"},
    ]

    ranked = rank_records_by_agent_relation(
        records,
        {"agent_id": "child", "parent_agent_id": "parent"},
    )

    assert [record["agent_id"] for record in ranked] == [
        "parent",
        "child-agent",
        "sibling",
        "other",
    ]


def test_layered_query_payload_builds_context_and_compact_matching_records_by_default(tmp_path):
    records = [
        {
            "record_type": "external_entry",
            "id": "entry-apply",
            "kind": "cgi",
            "asset": "www/apply.cgi",
        },
        {
            "record_type": "dataflow_fact",
            "id": "flow-apply",
            "source": {"file": "www/apply.cgi"},
            "sink": {"file": "bin/sh"},
        },
    ]
    matched_records = [records[0]]

    payload = layered_query_payload(tmp_path, records, "file_path", "www/apply.cgi", matched_records)

    assert payload["external_entries"][0]["id"] == "entry-apply"
    assert payload["dataflow_facts"][0]["id"] == "flow-apply"
    assert payload["matching_records"] == [{
        "record_type": "external_entry",
        "kind": "cgi",
        "id": "entry-apply",
        "finding_id": "entry-apply",
    }]


def test_layered_query_payload_compact_exposure_suppresses_raw_observations_and_snippets(tmp_path):
    records = [
        {
            "record_type": "agent_observation",
            "kind": "firmhive_finding",
            "record": {
                "name": "apply-command-injection",
                "location": "www/apply.cgi:12",
                "description": "QUERY_STRING reaches a shell sink",
                "code_snippet": "system(user_input)",
                "notes": "raw exploit notes",
                "risk_score": 9,
                "confidence": 8,
                "file_path": "www/apply.cgi",
            },
            "file_path": "www/apply.cgi",
        },
        {
            "record_type": "handoff_fact",
            "id": "handoff-apply",
            "source": "www/apply.cgi",
            "target": "bin/sh",
            "evidence": ["system(user_input)", "QUERY_STRING reaches a shell sink"],
        },
    ]
    matched_records = records[:1]

    payload = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        matched_records,
        exposure="compact",
    )

    assert payload["agent_observations"] == []
    assert payload["matching_records"][0] == {
        "record_type": "agent_observation",
        "kind": "firmhive_finding",
        "file_path": "www/apply.cgi",
        "finding_id": "apply-command-injection",
        "location": "www/apply.cgi:12",
        "risk_score": 9,
        "confidence": 8,
        "name": "apply-command-injection",
    }
    assert payload["handoff_facts"][0]["evidence"] == ["system(user_input)", "QUERY_STRING reaches a shell sink"]


def test_layered_query_payload_full_exposure_keeps_raw_observations_and_matching_records(tmp_path):
    records = [
        {
            "record_type": "agent_observation",
            "kind": "firmhive_finding",
            "record": {
                "name": "apply-command-injection",
                "code_snippet": "system(user_input)",
                "file_path": "www/apply.cgi",
            },
            "file_path": "www/apply.cgi",
        },
    ]

    payload = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        exposure="full",
    )

    assert payload["agent_observations"][0]["record"]["code_snippet"] == "system(user_input)"
    assert payload["matching_records"] == records


def test_layered_query_payload_preserves_tree_order_across_exposure_modes(tmp_path):
    records = [
        {
            "record_type": "agent_observation",
            "kind": "peer",
            "agent_id": "peer",
            "parent_agent_id": "other",
            "file_path": "www/apply.cgi",
        },
        {
            "record_type": "agent_observation",
            "kind": "parent",
            "agent_id": "parent",
            "parent_agent_id": "root",
            "file_path": "www/apply.cgi",
        },
    ]
    agent_context = {"agent_id": "child", "parent_agent_id": "parent"}

    compact = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        agent_context=agent_context,
        exposure="compact",
    )
    full = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        agent_context=agent_context,
        exposure="full",
    )

    assert compact["agent_observations"] == []
    assert [record["agent_id"] for record in compact["matching_records"]] == ["parent", "peer"]
    assert [record["agent_id"] for record in full["matching_records"]] == ["parent", "peer"]


def test_query_cache_key_includes_query_mode_and_agent_id():
    class Context:
        def get(self, key, default=None):
            return {
                "knowledge_mode": "layered",
                "agent_id": "agent-1",
                "kb_query_exposure": "compact",
            }.get(key, default)

    assert query_cache_key(Context(), "file_path", Path("www/apply.cgi")) == query_cache_key(
        Context(), "file_path", Path("www/apply.cgi")
    )
    assert query_cache_key(Context(), "file_path", "www/apply.cgi") != query_cache_key(
        Context(), "notes", "www/apply.cgi"
    )
    assert query_cache_key(Context(), "file_path", "www/apply.cgi", exposure="compact") != query_cache_key(
        Context(), "file_path", "www/apply.cgi", exposure="full"
    )


def test_ensure_query_cache_uses_context_store_when_available():
    class Context:
        def __init__(self):
            self.values = {}

        def get(self, key, default=None):
            return self.values.get(key, default)

        def set(self, key, value):
            self.values[key] = value

    context = Context()

    cache = ensure_query_cache(context)

    assert cache == {}
    assert context.values["kb_query_cache"] is cache


def test_ensure_query_cache_uses_owner_fallback_when_context_has_no_store():
    class Context:
        def get(self, key, default=None):
            return default

    class Owner:
        context = Context()

    owner = Owner()

    cache = ensure_query_cache(owner.context, owner=owner)

    assert cache == {}
    assert owner._kb_query_cache is cache
    assert ensure_query_cache(owner.context, owner=owner) is cache


def test_cached_query_result_returns_tagged_copy():
    cache = {"key": {"payload": {"records": []}}}

    result = cached_query_result(cache, "key")

    assert result == {"payload": {"records": []}, "cached": True}
    assert cache["key"] == {"payload": {"records": []}}
    assert cached_query_result(cache, "missing") is None


def test_record_matches_file_path_by_exact_value():
    assert record_matches({"file_path": "www/apply.cgi"}, "file_path", "www/apply.cgi") is True
    assert record_matches({"file_path": "www/apply.cgi"}, "file_path", "www/status.cgi") is False


def test_record_matches_link_identifier_membership():
    record = {"link_identifiers": ["QUERY_STRING", "system"]}

    assert record_matches(record, "link_identifiers", "system") is True
    assert record_matches(record, "link_identifiers", "execve") is False


def test_record_matches_notes_case_insensitive_substring():
    record = {"notes": "Service restart reaches shell command"}

    assert record_matches(record, "notes", "restart") is True
    assert record_matches(record, "notes", "RESTART") is True
    assert record_matches(record, "notes", "uci commit") is False


def test_record_matches_nested_flat_observation_values():
    record = {
        "record_type": "flat_observation",
        "finding": {
            "file_path": "www/apply.cgi",
            "notes": "QUERY_STRING reaches system",
            "link_identifiers": ["QUERY_STRING", "system"],
        },
    }

    assert record_matches(record, "file_path", "www/apply.cgi") is True
    assert record_matches(record, "notes", "reaches system") is True
    assert record_matches(record, "link_identifiers", "QUERY_STRING") is True


def test_matched_records_for_query_filters_records_with_existing_match_rules():
    records = [
        {"file_path": "www/apply.cgi", "notes": "command sink"},
        {"file_path": "www/status.cgi", "notes": "status page"},
        {"record_type": "flat_observation", "finding": {"notes": "QUERY_STRING reaches system"}},
    ]

    assert matched_records_for_query(records, "notes", "system") == [records[2]]
    assert matched_records_for_query(records, "file_path", "www/apply.cgi") == [records[0]]


def test_paths_for_query_uses_direct_file_path_or_matched_record_paths():
    records = [
        {"location": "etc/init.d/openvpn:42"},
        {"record_type": "flat_observation", "finding": {"file_path": "usr/lib/lua/openvpn.lua"}},
    ]

    assert paths_for_query("file_path", "www/apply.cgi", records) == [Path("www/apply.cgi")]
    assert paths_for_query("notes", "service restart", records) == [
        Path("etc/init.d/openvpn"),
        Path("usr/lib/lua/openvpn.lua"),
    ]


def test_kb_from_records_builds_layered_kb_from_structured_records(tmp_path):
    kb = kb_from_records(tmp_path, [
        {
            "record_type": "firmware_structure",
            "runtime_stack": ["uhttpd"],
            "interesting_assets": ["www/apply.cgi"],
        },
        {
            "record_type": "external_entry",
            "id": "entry-apply",
            "kind": "cgi",
            "asset": "www/apply.cgi",
            "evidence": ["route table"],
        },
        {
            "record_type": "dataflow_fact",
            "id": "flow-apply",
            "source": {"file": "www/apply.cgi"},
            "sink": {"file": "bin/sh"},
            "evidence": ["cmd reaches system"],
        },
    ])

    assert kb.firmware_root == tmp_path
    assert kb.firmware_structure.runtime_stack == ["uhttpd"]
    assert kb.external_entries[0].id == "entry-apply"
    assert kb.layer_3_dataflow.dataflow_facts[0].id == "flow-apply"


def test_kb_from_records_derives_layers_from_flat_findings(tmp_path):
    kb = kb_from_records(tmp_path, [
        {
            "location": "etc/init.d/openvpn:12",
            "description": "service restart passes config into shell command",
            "link_identifiers": ["etc/init.d/openvpn", "/etc/config/openvpn", "system"],
            "risk_score": 8.0,
            "confidence": 7.0,
        }
    ])

    assert kb.layer_2_connectivity.handoff_facts
    assert kb.layer_3_dataflow.dataflow_facts
    assert kb.layer_4_vulnerability.vulnerability_effects
    assert kb.layer_5_agent_memory.observations[0]["kind"] == "firmhive_kb_record"


def test_legacy_kb_query_private_builder_alias_matches_public_builder(tmp_path):
    from auto_firm_agent.agent_core.firmware.tools.kb_query import _kb_from_records

    records = [{"record_type": "protocol_fact", "id": "proto", "protocol": "http", "endpoint": "/apply.cgi"}]

    assert _kb_from_records(Path(tmp_path), records).model_dump() == kb_from_records(Path(tmp_path), records).model_dump()
