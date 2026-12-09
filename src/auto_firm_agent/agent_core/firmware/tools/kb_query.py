from pathlib import Path
import time
from typing import Any, Dict

from auto_firm_agent.agent.knowledge.query import retrieve_records
from auto_firm_agent.agent_core.basetool import ExecutableTool
from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.firmware.kb_schema import KnowledgeBaseMixin
from auto_firm_agent.agent_core.firmware.tools.kb_record_builder import kb_from_records
from auto_firm_agent.agent_core.firmware.tools.kb_query_cache import cached_query_result, ensure_query_cache, query_cache_key
from auto_firm_agent.agent_core.firmware.tools.kb_metrics import record_kb_metric
from auto_firm_agent.agent_core.firmware.tools.kb_query_result import (
    disabled_query_result,
    flat_query_result,
    layered_query_payload,
    layered_query_result,
    pkh_query_result,
)
from auto_firm_agent.agent_core.firmware.tools.kb_records import matched_records_for_query


class QueryFindingsTool(ExecutableTool, KnowledgeBaseMixin):
    name: str = "QueryKnowledgeBase"
    description: str = "Queries the knowledge base through a relevance agent and returns related layered records for the requested file path, identifier, or notes."
    parameters: Dict = {
        "type": "object",
        "properties": {
            "query_key": {
                "type": "string",
                "enum": ["file_path", "link_identifiers", "notes", "semantic_type"],
                "description": "The field to search on. The query tool keeps this interface stable, then internally expands the query into related layered KB context."
            },
            "query_value": {
                "description": "The value to match or use as a relevance seed. Paths return related entries, handoffs, dataflow, observations, and findings."
            },
            "exposure": {
                "type": "string",
                "enum": ["compact", "full"],
                "description": "Use compact for normal retrieval. Use full only when raw observations, notes, and code snippets are required for verification."
            },
            "top_k": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum records returned per layered section. Defaults to the configured bounded retrieval limit."
            },
            "token_budget": {
                "type": "integer",
                "minimum": 1,
                "description": "Approximate token budget per layered section, estimated deterministically at four characters per token."
            }
        },
        "required": ["query_key", "query_value"]
    }

    def __init__(self, context: FlexibleContext):
        ExecutableTool.__init__(self, context)
        KnowledgeBaseMixin._initialize_kb(self, context)

    def execute(
        self,
        query_key: str,
        query_value: Any,
        exposure: str | None = None,
        top_k: int | None = None,
        token_budget: int | None = None,
    ) -> Dict[str, Any]:
        started = time.perf_counter()
        exposure = _query_exposure(self.context, exposure)
        top_k = _query_limit(top_k, self.context.get("kb_query_top_k"), 24)
        token_budget = _query_limit(token_budget, self.context.get("kb_query_token_budget"), 6000)
        cache_key = query_cache_key(
            self.context,
            query_key,
            query_value,
            exposure=exposure,
            top_k=top_k,
            token_budget=token_budget,
            kb_file_path=self.kb_file_path,
        )
        cache = ensure_query_cache(self.context, owner=self)
        cached = cached_query_result(cache, cache_key)
        if cached is not None:
            return _query_result_with_metrics(
                self.context, started, cached, query_key, query_value, cache_hit=True
            )

        knowledge_mode = self.context.get("knowledge_mode", "layered")
        if knowledge_mode == "none":
            result = disabled_query_result(query_key, query_value)
            cache[cache_key] = result
            return _query_result_with_metrics(self.context, started, result, query_key, query_value)

        with open(self.kb_file_path, 'ab+') as lock_file:
            all_data = self._load_kb_data(lock_file)

        matched_records = matched_records_for_query(all_data, query_key, query_value)
        if knowledge_mode == "flat":
            matched_records, _ = retrieve_records(
                matched_records,
                agent_context=None,
                top_k=top_k,
                token_budget=token_budget,
            )
            print(f"QueryKnowledgeBase returned flat context for {query_key}={query_value}")
            result = flat_query_result(query_key, query_value, matched_records)
            cache[cache_key] = result
            return _query_result_with_metrics(self.context, started, result, query_key, query_value)
        if knowledge_mode == "pkh":
            selected, retrieval = retrieve_records(
                matched_records,
                agent_context=None,
                top_k=top_k,
                token_budget=token_budget,
            )
            retrieval["ordering"] = "append_order"
            for record_metadata in retrieval["records"]:
                record_metadata["agent_relation"] = "not_applied"
                record_metadata["relation_priority"] = None
            print(f"QueryKnowledgeBase returned PKH structured context for {query_key}={query_value}")
            result = pkh_query_result(query_key, query_value, len(matched_records), selected, retrieval)
            cache[cache_key] = result
            return _query_result_with_metrics(self.context, started, result, query_key, query_value)

        payload = layered_query_payload(
            Path(self.kb_file_path).parent,
            all_data,
            query_key,
            query_value,
            matched_records,
            agent_context=_agent_context(self.context) if self.context.get("tree_aware_retrieval", False) else None,
            exposure=exposure,
            top_k=top_k,
            token_budget=token_budget,
        )

        print(f"QueryKnowledgeBase query agent returned {exposure} layered context for {query_key}={query_value}")
        result = layered_query_result(query_key, query_value, len(matched_records), payload)
        cache[cache_key] = result
        return _query_result_with_metrics(self.context, started, result, query_key, query_value)


_kb_from_records = kb_from_records


def _agent_context(context: FlexibleContext) -> dict[str, Any]:
    return {
        "agent_id": context.get("agent_id"),
        "parent_agent_id": context.get("parent_agent_id"),
        "agent_name": context.get("agent_name"),
    }


def _query_exposure(context: FlexibleContext, requested: str | None) -> str:
    value = requested or context.get("kb_query_exposure", "compact")
    return value if value in {"compact", "full"} else "compact"


def _query_limit(requested: int | None, configured: object, default: int) -> int:
    value = requested if requested is not None else configured
    try:
        parsed = int(value if value is not None else default)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _query_result_with_metrics(
    context: FlexibleContext,
    started: float,
    result: Dict[str, Any],
    query_key: str,
    query_value: Any,
    *,
    cache_hit: bool = False,
) -> Dict[str, Any]:
    measured = dict(result)
    payload = measured.get("payload")
    record_count = _returned_record_count(payload)
    measured["metrics"] = record_kb_metric(
        context,
        operation="query",
        started=started,
        record_count=record_count,
        payload=payload,
        cache_hit=cache_hit,
        query_key=query_key,
        query_value=_metric_query_value(query_value),
        consumer_agent_id=context.get("agent_id"),
        consumer_agent_name=context.get("agent_name"),
        returned_records=_returned_record_references(payload),
    )
    return measured


def _metric_query_value(value: Any, max_chars: int = 512) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= max_chars else text[:max_chars]


def _returned_record_count(payload: object) -> int:
    return len(_returned_records(payload))


def _returned_records(payload: object) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    for key in ("matching_records", "records", "flat_records"):
        records = payload.get(key)
        if isinstance(records, list):
            return [record for record in records if isinstance(record, dict)]
    return []


def _returned_record_references(payload: object) -> list[dict[str, Any]]:
    references: list[dict[str, Any]] = []
    for record in _returned_records(payload):
        source = record.get("record")
        if not isinstance(source, dict):
            source = record.get("finding")
        if not isinstance(source, dict):
            source = {}
        reference = {
            "record_id": record.get("record_id") or source.get("record_id"),
            "candidate_id": record.get("candidate_id") or source.get("candidate_id"),
            "chain_id": record.get("chain_id") or source.get("chain_id"),
            "record_type": record.get("record_type") or source.get("record_type"),
            "producer_agent_id": record.get("agent_id") or source.get("agent_id"),
            "producer_task_id": record.get("task_id") or source.get("task_id"),
            "producer_stage": record.get("stage") or source.get("stage"),
        }
        references.append({key: value for key, value in reference.items() if value not in (None, "")})
    return references
