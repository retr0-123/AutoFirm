import json
from pathlib import Path
from typing import Any


def query_cache_key(
    context: Any,
    query_key: str,
    query_value: Any,
    exposure: str | None = None,
    top_k: int | None = None,
    token_budget: int | None = None,
    kb_file_path: object | None = None,
) -> str:
    return json.dumps(
        [
            query_key,
            query_value,
            context.get("knowledge_mode", "layered"),
            context.get("agent_id"),
            exposure or context.get("kb_query_exposure", "compact"),
            top_k,
            token_budget,
            bool(context.get("tree_aware_retrieval", False)),
            context.get("parent_agent_id"),
            _file_fingerprint(kb_file_path),
        ],
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )


def _file_fingerprint(path_value: object | None) -> tuple[str, int, int] | None:
    if not path_value:
        return None
    path = Path(str(path_value))
    try:
        stat = path.stat()
    except OSError:
        return (path.as_posix(), -1, -1)
    return (path.as_posix(), stat.st_mtime_ns, stat.st_size)


def ensure_query_cache(context: Any, owner: Any | None = None) -> dict[str, dict[str, Any]]:
    cache = context.get("kb_query_cache")
    if isinstance(cache, dict):
        return cache
    if owner is not None:
        cache = getattr(owner, "_kb_query_cache", None)
        if isinstance(cache, dict):
            return cache
    cache = {}
    if hasattr(context, "set"):
        context.set("kb_query_cache", cache)
    elif owner is not None:
        owner._kb_query_cache = cache
    return cache


def cached_query_result(cache: dict[str, dict[str, Any]], cache_key: str) -> dict[str, Any] | None:
    if cache_key not in cache:
        return None
    cached = dict(cache[cache_key])
    cached["cached"] = True
    return cached
