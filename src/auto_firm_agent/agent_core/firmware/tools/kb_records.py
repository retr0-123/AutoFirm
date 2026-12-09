from pathlib import Path
from typing import Any

def source_finding_record(record: dict[str, Any]) -> dict[str, Any]:
    raw_record = record.get("record")
    if record.get("record_type") == "agent_observation" and isinstance(raw_record, dict):
        return raw_record
    finding = record.get("finding")
    if record.get("record_type") in {"flat_observation", "pkh_finding"} and isinstance(finding, dict):
        return finding
    return record


def record_values(record: dict[str, Any], key: str) -> list[Any]:
    values: list[Any] = []
    if key in record:
        values.append(record[key])
    for nested_key in ("record", "finding"):
        nested = record.get(nested_key)
        if isinstance(nested, dict) and key in nested:
            values.append(nested[key])
    return values


def record_matches(record: dict[str, Any], query_key: str, query_value: Any) -> bool:
    return any(_value_matches(value, query_value, query_key) for value in record_values(record, query_key))


def matched_records_for_query(
    records: list[dict[str, Any]],
    query_key: str,
    query_value: Any,
) -> list[dict[str, Any]]:
    return [record for record in records if record_matches(record, query_key, query_value)]


def paths_for_query(query_key: str, query_value: Any, matched_records: list[dict[str, Any]]) -> list[Path]:
    if query_key == "file_path":
        return [Path(str(query_value))]
    return paths_from_records(matched_records)


def _value_matches(record_value: Any, query_value: Any, query_key: str) -> bool:
    if query_key == "link_identifiers":
        if isinstance(record_value, list):
            return query_value in record_value
        return False
    if query_key == "notes":
        if isinstance(record_value, str):
            return str(query_value).lower() in record_value.lower()
        return False
    return record_value == query_value


def paths_from_records(records: list[dict[str, Any]]) -> list[Path]:
    paths: list[Path] = []
    for record in records:
        source = record.get("source")
        target = record.get("target")
        for value in (record.get("file_path"), record.get("location"), source, target):
            if isinstance(value, str) and value:
                paths.append(Path(value.split(":", 1)[0]))
        for nested_key in ("record", "finding"):
            nested = record.get(nested_key)
            if isinstance(nested, dict):
                paths.extend(paths_from_records([nested]))
    return paths
