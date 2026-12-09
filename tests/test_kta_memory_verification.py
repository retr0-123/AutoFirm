import json
from pathlib import Path

import pytest

from auto_firm_agent.agent.knowledge.identity import ensure_finding_identifiers, estimated_record_tokens
from auto_firm_agent.agent.runtime.verification import verification_result_for_record
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.firmware.tools.kb_list import ListUniqueValuesTool
from auto_firm_agent.agent_core.firmware.tools.kb_normalize import layered_records_from_finding
from auto_firm_agent.agent_core.firmware.tools.kb_query import QueryFindingsTool
from auto_firm_agent.agent_core.firmware.tools.kb_query_result import layered_query_payload
from auto_firm_agent.agent_core.firmware.tools.kb_record_builder import kb_from_records
from auto_firm_agent.agent_core.firmware.tools.kb_store import StoreFindingsTool


def _finding(**updates):
    finding = {
        "name": "apply-command-injection",
        "location": "www/apply.cgi:12",
        "description": "QUERY_STRING reaches a command sink",
        "link_identifiers": ["www/helper.lua", "QUERY_STRING"],
        "risk_score": 8.0,
        "confidence": 7.0,
    }
    finding.update(updates)
    return finding


def test_layered_records_have_stable_ids_and_measurable_role_derivation():
    first = layered_records_from_finding(_finding())
    second = layered_records_from_finding(_finding())

    assert [record["record_id"] for record in first] == [record["record_id"] for record in second]
    assert {record["candidate_id"] for record in first} == {first[0]["candidate_id"]}
    assert {record["chain_id"] for record in first} == {first[0]["chain_id"]}
    derived = [record for record in first if record["record_type"] != "agent_observation"]
    assert derived
    assert all(record["role_source"] == "heuristic" for record in derived)
    assert all(record["derivation_rule"] for record in derived)


def test_explicit_role_records_are_validated_and_skip_heuristic_expansion():
    records = layered_records_from_finding(_finding(role_records=[{
        "record_type": "handoff_fact",
        "id": "handoff-explicit",
        "source": "www/apply.cgi",
        "target": "www/helper.lua",
        "channel": "lua",
        "evidence": ["require helper"],
    }]))

    assert [record["record_type"] for record in records] == ["agent_observation", "handoff_fact"]
    assert records[1]["id"] == "handoff-explicit"
    assert records[1]["role_source"] == "explicit"
    assert records[1]["derivation_rule"] is None


def test_conflict_relations_create_append_only_decision_events(tmp_path):
    candidate = ensure_finding_identifiers(_finding())
    supported = layered_records_from_finding({**candidate, "supports": ["record-entry"], "notes": "entry supports chain"})
    rejected = layered_records_from_finding({
        **candidate,
        "refutes": ["record-sink"],
        "supersedes": ["record-old-chain"],
        "evidence_status": "rejected",
        "notes": "guard blocks attacker input",
    })

    kb = kb_from_records(tmp_path, [*supported, *rejected])
    events = kb.layer_5_agent_memory.decision_events

    assert [event.decision for event in events] == ["support", "refute", "supersede", "reject"]
    assert events[1].related_record_ids == ["record-sink"]
    assert events[2].related_record_ids == ["record-old-chain"]
    assert all(event.candidate_id == candidate["candidate_id"] for event in events)


def test_compact_and_full_use_same_bounded_tree_ranked_set(tmp_path):
    records = [
        {
            "record_type": "agent_observation",
            "record_id": f"record-{agent_id}",
            "candidate_id": f"candidate-{agent_id}",
            "agent_id": agent_id,
            "parent_agent_id": parent_id,
            "file_path": "www/apply.cgi",
        }
        for agent_id, parent_id in (
            ("unrelated", "other"),
            ("sibling", "parent"),
            ("child-agent", "child"),
            ("parent", "root"),
        )
    ]
    context = {"agent_id": "child", "parent_agent_id": "parent"}
    budget = estimated_record_tokens(records[-1]) + estimated_record_tokens(records[-2]) + 2

    compact = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        agent_context=context,
        exposure="compact",
        top_k=2,
        token_budget=budget,
    )
    full = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        agent_context=context,
        exposure="full",
        top_k=2,
        token_budget=budget,
    )

    compact_ids = [record["record_id"] for record in compact["matching_records"]]
    full_ids = [record["record_id"] for record in full["matching_records"]]
    assert compact_ids == full_ids == ["record-parent", "record-child-agent"]
    metadata = full["retrieval"]["matching_records"]
    assert metadata["returned_count"] == 2
    assert metadata["truncated"] is True
    assert metadata["truncated_by"] == ["top_k"]
    assert [record["agent_relation"] for record in metadata["records"]] == ["parent", "direct_child"]

    token_bounded = layered_query_payload(
        tmp_path,
        records,
        "file_path",
        "www/apply.cgi",
        records,
        agent_context=context,
        exposure="full",
        top_k=10,
        token_budget=estimated_record_tokens(records[-1]),
    )
    assert [record["record_id"] for record in token_bounded["matching_records"]] == ["record-parent"]
    assert token_bounded["retrieval"]["matching_records"]["truncated_by"] == ["token_budget"]


def test_pkh_backend_is_structured_but_has_no_role_expansion_or_tree_ranking(tmp_path):
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        base_path=tmp_path.as_posix(),
        knowledge_mode="pkh",
        tree_aware_retrieval=True,
        agent_id="worker",
        parent_agent_id="parent",
    )

    stored = StoreFindingsTool(context).execute([_finding(semantic_type="command_injection")])
    result = QueryFindingsTool(context).execute("link_identifiers", "QUERY_STRING")
    records = [json.loads(line) for line in (tmp_path / "knowledge_base.jsonl").read_text(encoding="utf-8").splitlines()]

    assert stored["stored_count"] == 1
    assert [record["record_type"] for record in records] == ["pkh_finding"]
    assert records[0]["semantic_type"] == "command_injection"
    assert result["query_agent"] == "PkhStructuredQuery"
    assert result["payload"]["records"][0]["finding"]["description"] == _finding()["description"]
    assert result["payload"]["retrieval"]["ordering"] == "append_order"
    assert result["payload"]["retrieval"]["records"][0]["agent_relation"] == "not_applied"
    metrics = [json.loads(line) for line in (tmp_path / "knowledge_metrics.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [metric["operation"] for metric in metrics] == ["store", "query"]
    assert all(metric["record_count"] == 1 for metric in metrics)
    assert all(metric["byte_count"] > 0 and metric["latency_ms"] >= 0 for metric in metrics)
    query_metric = metrics[1]
    assert query_metric["consumer_agent_id"] == "worker"
    assert query_metric["returned_records"] == [{
        "record_id": records[0]["record_id"],
        "candidate_id": records[0]["candidate_id"],
        "chain_id": records[0]["chain_id"],
        "record_type": "pkh_finding",
        "producer_agent_id": "worker",
    }]
    assert "payload" not in query_metric


@pytest.mark.parametrize("knowledge_mode", ["flat", "pkh", "layered"])
def test_query_lineage_is_compact_and_complete_for_all_memory_modes(tmp_path, knowledge_mode):
    producer = FlexibleContext(
        output=tmp_path.as_posix(),
        base_path=tmp_path.as_posix(),
        knowledge_mode=knowledge_mode,
        agent_id="producer",
        agent_name="producer-agent",
    )
    StoreFindingsTool(producer).execute([_finding()])
    consumer = FlexibleContext(
        output=tmp_path.as_posix(),
        base_path=tmp_path.as_posix(),
        knowledge_mode=knowledge_mode,
        agent_id="consumer",
        agent_name="consumer-agent",
        stage="verification",
        llm_overrides={"token_run_id": "run-001"},
    )

    QueryFindingsTool(consumer).execute("link_identifiers", "QUERY_STRING")

    metrics = [
        json.loads(line)
        for line in (tmp_path / "knowledge_metrics.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    store_metric = metrics[0]
    query_metric = metrics[-1]
    assert store_metric["stored_records"]
    assert all(reference["record_id"] for reference in store_metric["stored_records"])
    assert all(reference["producer_agent_id"] == "producer" for reference in store_metric["stored_records"])
    assert query_metric["run_id"] == "run-001"
    assert query_metric["stage"] == "verification"
    assert query_metric["query_key"] == "link_identifiers"
    assert query_metric["query_value"] == "QUERY_STRING"
    assert query_metric["consumer_agent_id"] == "consumer"
    assert query_metric["returned_records"]
    assert all(reference["record_id"] for reference in query_metric["returned_records"])
    assert all(reference["candidate_id"] for reference in query_metric["returned_records"])
    assert all(reference["producer_agent_id"] == "producer" for reference in query_metric["returned_records"])
    assert "payload" not in query_metric


def test_none_mode_list_cannot_leak_existing_kb_values(tmp_path):
    (tmp_path / "knowledge_base.jsonl").write_text(
        json.dumps({"file_path": "secret/path"}) + "\n",
        encoding="utf-8",
    )
    context = FlexibleContext(output=tmp_path.as_posix(), knowledge_mode="none")

    result = ListUniqueValuesTool(context).execute("file_path")

    assert result["values"] == []


def test_read_only_verifier_context_prevents_kb_mutation(tmp_path):
    context = FlexibleContext(
        output=tmp_path.as_posix(),
        base_path=tmp_path.as_posix(),
        knowledge_mode="layered",
        kb_read_only=True,
    )

    result = StoreFindingsTool(context).execute([_finding()])

    assert result["stored_count"] == 0
    assert result["reason"] == "kb_read_only"
    assert not (tmp_path / "knowledge_base.jsonl").exists()


def test_verifier_association_uses_candidate_id_when_text_is_identical():
    first = {"candidate_id": "candidate-first", "location": "same:1", "description": "same claim"}
    second = {"candidate_id": "candidate-second", "location": "same:1", "description": "same claim"}
    verification = {
        "verification_task": {"findings": [first, second]},
        "verification_result": {"results": [
            {"candidate_id": "candidate-first", "index": 1, "status": "rejected"},
            {"candidate_id": "candidate-second", "index": 0, "status": "confirmed"},
        ]},
        "verification_kind": "internal_agent_confirmation",
        "independent_correctness": False,
    }

    assert verification_result_for_record(first, [verification])["status"] == "rejected"
    assert verification_result_for_record(second, [verification])["status"] == "confirmed"
