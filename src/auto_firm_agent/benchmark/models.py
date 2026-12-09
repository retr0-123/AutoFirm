from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


BENCHMARK_SCHEMA_VERSION = "afa.benchmark.v1"


@dataclass(frozen=True)
class FirmwareSubject:
    firmware_id: str
    firmware_dir: Path
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def subject_id(self) -> str:
        return self.firmware_id


@dataclass(frozen=True)
class BenchmarkVariant:
    name: str
    runner: str
    ablation: dict[str, bool | str] = field(default_factory=dict)


@dataclass(frozen=True)
class BenchmarkRepetition:
    trial: int
    seed: int


@dataclass(frozen=True)
class ExperimentManifest:
    experiment_id: str
    subjects: tuple[FirmwareSubject, ...]
    variants: tuple[BenchmarkVariant, ...]
    repetitions: tuple[BenchmarkRepetition, ...]
    schema_version: str = BENCHMARK_SCHEMA_VERSION
    price_table: Path | None = None


@dataclass(frozen=True)
class BenchmarkRunSpec:
    run_id: str
    firmware: FirmwareSubject
    runner: str
    output_dir: Path
    ablation: dict[str, bool | str] = field(default_factory=dict)
    variant: str = ""
    trial: int = 1
    seed: int = 42
    experiment_id: str = "benchmark"
    schema_version: str = BENCHMARK_SCHEMA_VERSION
    price_table: Path | None = None


@dataclass(frozen=True)
class BenchmarkMetrics:
    run_id: str
    firmware_id: str
    runner: str
    exit_code: int
    elapsed_seconds: float
    findings: int
    confirmed: int
    probable: int
    triage: int
    total_tokens: int | None
    error: str = ""
    firmware_sha256: str | None = None
    variant: str = ""
    trial: int = 1
    seed: int = 42
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cached_tokens: int | None = None
    llm_calls: int | None = None
    llm_cache_hits: int | None = None
    llm_transport_errors: int | None = None
    llm_circuit_open_events: int | None = None
    llm_saved_tokens: int | None = None
    duplicate_llm_submissions: int | None = None
    llm_latency_seconds: float | None = None
    tool_invocations: int | None = None
    tool_cache_hits: int | None = None
    tool_latency_seconds: float | None = None
    agent_count: int | None = None
    max_agent_depth: int | None = None
    analysis_seconds: float | None = None
    verification_seconds: float | None = None
    kb_writes: int | None = None
    kb_records_written: int | None = None
    kb_queries: int | None = None
    kb_records: int | None = None
    kb_storage_bytes: int | None = None
    artifact_storage_bytes: int | None = None
    kb_query_latency_p50_ms: float | None = None
    kb_query_latency_p95_ms: float | None = None
    monetary_cost_usd: float | None = None
    potential: int | None = None


@dataclass(frozen=True)
class TokenUsage:
    prompt_tokens: int | None
    completion_tokens: int | None
    total_tokens: int | None
    source: str


@dataclass(frozen=True)
class FindingLedgerRecord:
    run_id: str
    firmware_id: str
    variant: str
    trial: int
    seed: int
    candidate_id: str
    source_finding_id: str
    source_index: int
    agent_status: str
    agent_confirmed: bool
    canonical_vulnerability_id: str
    dedup_basis: str
    source_artifact: str
    finding: dict[str, Any]
    artifact_path_checks: tuple[dict[str, Any], ...] = ()
    schema_version: str = BENCHMARK_SCHEMA_VERSION


@dataclass(frozen=True)
class ManualAuditDecision:
    candidate_id: str
    auditor_id: str
    decision: str
    reason: str
    canonical_vulnerability_id: str | None = None
    checklist: dict[str, bool | None] = field(default_factory=dict)
    validated_artifacts: tuple[str, ...] = ()
    schema_version: str = BENCHMARK_SCHEMA_VERSION
