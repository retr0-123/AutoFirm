import hashlib
import json
from typing import Any


IDENTITY_FIELDS = (
    "location",
    "description",
)


def ensure_finding_identifiers(record: dict[str, Any]) -> dict[str, Any]:
    """Return a finding copy with deterministic candidate and chain identifiers."""
    enriched = dict(record)
    candidate_id = _nonempty_string(enriched.get("candidate_id"))
    if candidate_id is None:
        identity = {key: enriched.get(key) for key in IDENTITY_FIELDS if enriched.get(key) not in (None, "", [])}
        if not identity:
            identity = {
                key: enriched.get(key)
                for key in ("file_path", "id", "name")
                if enriched.get(key) not in (None, "", [])
            }
        candidate_id = f"candidate-{_stable_digest(identity)}"
    source_finding_id = _nonempty_string(enriched.get("source_finding_id"))
    if source_finding_id is None:
        source_finding_id = (
            _nonempty_string(enriched.get("id"))
            or _nonempty_string(enriched.get("name"))
            or candidate_id
        )
    chain_id = _nonempty_string(enriched.get("chain_id")) or f"chain-{_stable_digest(candidate_id)}"
    enriched.update(
        candidate_id=candidate_id,
        chain_id=chain_id,
        source_finding_id=source_finding_id,
    )
    return enriched


def stable_record_id(record_type: str, record: dict[str, Any], discriminator: object | None = None) -> str:
    existing = _nonempty_string(record.get("record_id"))
    if existing is not None:
        return existing
    candidate_id = ensure_finding_identifiers(record)["candidate_id"]
    return f"record-{record_type}-{_stable_digest([candidate_id, discriminator])}"


def record_identity(record: dict[str, Any]) -> str:
    """Return a stable tie-break identity without depending on record text matching."""
    for key in ("record_id", "id", "candidate_id", "source_finding_id"):
        value = _nonempty_string(record.get(key))
        if value is not None:
            return value
    return f"anonymous-{_stable_digest(record)}"


def estimated_record_tokens(record: dict[str, Any]) -> int:
    """Use a deterministic four-characters-per-token estimate for retrieval budgets."""
    encoded = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return max(1, (len(encoded) + 3) // 4)


def _stable_digest(value: object) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _nonempty_string(value: object) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None
