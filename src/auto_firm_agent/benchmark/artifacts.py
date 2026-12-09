from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from auto_firm_agent.benchmark.models import (
    BENCHMARK_SCHEMA_VERSION,
    BenchmarkMetrics,
    BenchmarkRunSpec,
    FindingLedgerRecord,
)


RUN_MANIFEST_NAME = "run_manifest.json"
METRICS_NAME = "metrics.json"
FINDINGS_NAME = "findings.jsonl"
COMPLETE_MARKER_NAME = "complete.json"
FAILED_MARKER_NAME = "failed.json"


def make_run_id(firmware_id: str, variant: str, trial: int, seed: int) -> str:
    return f"{firmware_id}--{variant}--trial-{trial:03d}--seed-{seed}"


def canonical_run_dir(root: Path, firmware_id: str, variant: str, trial: int, seed: int) -> Path:
    return root / "runs" / firmware_id / variant / f"trial-{trial:03d}" / f"seed-{seed}"


def initialize_run(spec: BenchmarkRunSpec, command: list[str], config_path: Path, repo_root: Path) -> None:
    """Create an immutable run identity before starting external work."""
    if spec.output_dir.exists():
        raise FileExistsError(f"run directory already exists: {spec.output_dir}")
    spec.output_dir.mkdir(parents=True)
    repository = _repository_state(repo_root)
    payload = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "experiment_id": spec.experiment_id,
        "run_id": spec.run_id,
        "firmware_id": spec.firmware.firmware_id,
        "firmware_sha256": spec.firmware.metadata.get("sha256"),
        "variant": spec.variant,
        "runner": spec.runner,
        "trial": spec.trial,
        "seed": spec.seed,
        "ablation": spec.ablation,
        "subject_metadata": spec.firmware.metadata,
        "command": command,
        "config_sha256": _sha256_file(config_path) if config_path.is_file() else None,
        "price_table_sha256": _sha256_file(spec.price_table) if spec.price_table else None,
        "repository": repository,
        "started_at": _utc_now(),
    }
    _write_json_exclusive(spec.output_dir / RUN_MANIFEST_NAME, payload)


def finalize_run(
    spec: BenchmarkRunSpec,
    metrics: BenchmarkMetrics,
    findings: Iterable[dict[str, Any]],
    source_artifact: str,
) -> list[FindingLedgerRecord]:
    """Normalize a successful run and write the completion marker last."""
    if metrics.exit_code != 0:
        raise ValueError("only successful runs can receive a completion marker")
    records = normalize_findings(spec, findings, source_artifact)
    _write_json_exclusive(spec.output_dir / METRICS_NAME, {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        **asdict(metrics),
    })
    _write_jsonl_exclusive(spec.output_dir / FINDINGS_NAME, (asdict(item) for item in records))
    marker = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "run_id": spec.run_id,
        "completed_at": _utc_now(),
        "run_tree_sha256": _tree_sha256(spec.output_dir, {COMPLETE_MARKER_NAME}),
        "artifacts": {
            RUN_MANIFEST_NAME: _sha256_file(spec.output_dir / RUN_MANIFEST_NAME),
            METRICS_NAME: _sha256_file(spec.output_dir / METRICS_NAME),
            FINDINGS_NAME: _sha256_file(spec.output_dir / FINDINGS_NAME),
        },
    }
    _write_json_exclusive(spec.output_dir / COMPLETE_MARKER_NAME, marker)
    return records


def record_failed_run(spec: BenchmarkRunSpec, metrics: BenchmarkMetrics) -> None:
    if metrics.exit_code == 0:
        raise ValueError("successful runs must use finalize_run")
    _write_json_exclusive(spec.output_dir / METRICS_NAME, {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        **asdict(metrics),
    })
    _write_json_exclusive(spec.output_dir / FAILED_MARKER_NAME, {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "run_id": spec.run_id,
        "exit_code": metrics.exit_code,
        "failed_at": _utc_now(),
        "metrics_sha256": _sha256_file(spec.output_dir / METRICS_NAME),
    })


def completed_run_metrics(run_dir: Path, expected_run_id: str | None = None) -> BenchmarkMetrics | None:
    marker_path = run_dir / COMPLETE_MARKER_NAME
    if not marker_path.is_file():
        return None
    marker = _read_json_object(marker_path)
    if marker.get("schema_version") != BENCHMARK_SCHEMA_VERSION:
        raise ValueError(f"unsupported completion marker: {marker_path}")
    if expected_run_id is not None and marker.get("run_id") != expected_run_id:
        raise ValueError(f"completion marker run_id mismatch: {marker_path}")
    artifacts = marker.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError(f"completion marker has no artifact hashes: {marker_path}")
    for name in (RUN_MANIFEST_NAME, METRICS_NAME, FINDINGS_NAME):
        expected = artifacts.get(name)
        actual = _sha256_file(run_dir / name)
        if expected != actual:
            raise ValueError(f"completed run artifact changed: {run_dir / name}")
    expected_tree = marker.get("run_tree_sha256")
    actual_tree = _tree_sha256(run_dir, {COMPLETE_MARKER_NAME})
    if not isinstance(expected_tree, str) or expected_tree != actual_tree:
        raise ValueError(f"completed run artifact tree changed: {run_dir}")
    return load_stored_metrics(run_dir)


def load_stored_metrics(run_dir: Path) -> BenchmarkMetrics:
    data = _read_json_object(run_dir / METRICS_NAME)
    data.pop("schema_version", None)
    return BenchmarkMetrics(**data)


def load_finding_ledger(run_dir: Path) -> list[FindingLedgerRecord]:
    completed_run_metrics(run_dir)
    records: list[FindingLedgerRecord] = []
    for line_number, row in _read_jsonl(run_dir / FINDINGS_NAME):
        try:
            row["artifact_path_checks"] = tuple(row.get("artifact_path_checks") or ())
            records.append(FindingLedgerRecord(**row))
        except TypeError as exc:
            raise ValueError(f"invalid finding ledger row {line_number}: {run_dir / FINDINGS_NAME}") from exc
    return records


def normalize_findings(
    spec: BenchmarkRunSpec,
    findings: Iterable[dict[str, Any]],
    source_artifact: str,
) -> list[FindingLedgerRecord]:
    records: list[FindingLedgerRecord] = []
    seen_candidates: set[str] = set()
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            raise ValueError(f"finding {index} for {spec.run_id} must be an object")
        raw_id = str(finding.get("candidate_id") or finding.get("id") or finding.get("name") or index)
        fingerprint = _finding_fingerprint(spec.firmware.firmware_id, finding)
        candidate_id = "cand-" + _sha256_text(
            f"{spec.run_id}\n{index}\n{raw_id}\n{_canonical_json(finding)}"
        )[:20]
        if candidate_id in seen_candidates:
            raise ValueError(f"duplicate normalized candidate_id: {candidate_id}")
        seen_candidates.add(candidate_id)
        explicit_vulnerability_id = str(finding.get("canonical_vulnerability_id") or "").strip()
        canonical_id = explicit_vulnerability_id or "vuln-" + _sha256_text(fingerprint)[:20]
        status = _finding_status(finding)
        records.append(FindingLedgerRecord(
            run_id=spec.run_id,
            firmware_id=spec.firmware.firmware_id,
            variant=spec.variant,
            trial=spec.trial,
            seed=spec.seed,
            candidate_id=candidate_id,
            source_finding_id=raw_id,
            source_index=index,
            agent_status=status,
            agent_confirmed=status == "confirmed",
            canonical_vulnerability_id=canonical_id,
            dedup_basis=fingerprint,
            source_artifact=source_artifact,
            finding=finding,
            artifact_path_checks=_artifact_path_checks(spec.firmware.firmware_dir, finding),
        ))
    return records


def extract_auto_findings(run_dir: Path) -> tuple[list[dict[str, Any]], str]:
    path = run_dir / "reports" / "report.json"
    data = _read_json_object(path)
    findings = data.get("findings")
    if not isinstance(findings, list) or any(not isinstance(item, dict) for item in findings):
        raise ValueError(f"report findings must be a list of objects: {path}")
    return list(findings), path.relative_to(run_dir).as_posix()


def extract_firmhive_findings(run_dir: Path) -> tuple[list[dict[str, Any]], str]:
    path = run_dir / "knowledge_base.jsonl"
    if not path.is_file():
        raise FileNotFoundError(f"FirmHive knowledge base is missing: {path}")
    findings: list[dict[str, Any]] = []
    for _, row in _read_jsonl(path):
        nested = row.get("record") if row.get("record_type") == "agent_observation" else None
        if not isinstance(nested, dict):
            nested = row.get("finding") if row.get("record_type") == "flat_observation" else None
        finding = nested if isinstance(nested, dict) else row
        if _numeric_score(finding.get("risk_score")) > 0.5:
            findings.append(finding)
    return findings, path.relative_to(run_dir).as_posix()


def sha256_path(path: Path) -> str:
    return _sha256_file(path)


def _finding_fingerprint(firmware_id: str, finding: dict[str, Any]) -> str:
    route = finding.get("route") if isinstance(finding.get("route"), list) else []
    sinks = finding.get("sinks") if isinstance(finding.get("sinks"), list) else []
    affected = finding.get("affected_files") if isinstance(finding.get("affected_files"), list) else []
    entry = finding.get("entry") or finding.get("entry_point") or (route[0] if route else "")
    sink = finding.get("sink") or (route[-1] if route else "") or (sinks[0] if sinks else "")
    basis = {
        "firmware_id": firmware_id,
        "type": finding.get("cwe") or finding.get("type") or finding.get("vulnerability_class"),
        "root_cause": finding.get("root_cause") or finding.get("name") or finding.get("description"),
        "entry": entry,
        "sink": sink,
        "effect": finding.get("impact") or finding.get("effect"),
        "affected_files": affected,
    }
    return _normalize_text(_canonical_json(basis))


def _finding_status(finding: dict[str, Any]) -> str:
    status = str(finding.get("status") or "triage").strip().lower()
    return status if status in {"confirmed", "probable", "potential", "triage", "rejected", "open"} else "triage"


def _artifact_path_checks(
    firmware_root: Path,
    finding: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    raw_paths = finding.get("affected_files")
    if not isinstance(raw_paths, list):
        return ()
    root = firmware_root.resolve()
    checks: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_path in raw_paths:
        reported = str(raw_path).strip()
        if not reported or reported in seen:
            continue
        seen.add(reported)
        normalized = _firmware_relative_path(root, reported)
        if normalized is None:
            checks.append({
                "reported_path": reported,
                "normalized_path": None,
                "exists": False,
                "kind": "invalid",
            })
            continue
        candidate = root / normalized
        exists = candidate.exists() or candidate.is_symlink()
        kind = "missing"
        if candidate.is_symlink():
            kind = "symlink"
        elif candidate.is_file():
            kind = "file"
        elif candidate.is_dir():
            kind = "directory"
        elif exists:
            kind = "other"
        checks.append({
            "reported_path": reported,
            "normalized_path": normalized,
            "exists": exists,
            "kind": kind,
        })
    return tuple(checks)


def _firmware_relative_path(root: Path, reported: str) -> str | None:
    path = Path(reported)
    if path.is_absolute():
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = Path(*path.parts[1:])
    else:
        relative = path
    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        return None
    return relative.as_posix()


def _repository_state(repo_root: Path) -> dict[str, Any]:
    commit = _git_output(repo_root, ["rev-parse", "HEAD"])
    status = _git_output(repo_root, ["status", "--porcelain=v1", "--untracked-files=all"])
    return {
        "commit": commit or None,
        "dirty": bool(status),
        "dirty_state_sha256": _dirty_repository_sha256(repo_root) if status else None,
    }


def _dirty_repository_sha256(repo_root: Path) -> str:
    digest = hashlib.sha256()
    diff = subprocess.run(
        ["git", "diff", "--binary", "HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
    ).stdout
    digest.update(b"tracked-diff\0")
    digest.update(diff)
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=repo_root,
        check=False,
        capture_output=True,
    ).stdout
    for raw_path in sorted(item for item in untracked.split(b"\0") if item):
        digest.update(b"untracked\0")
        digest.update(raw_path)
        path = repo_root / raw_path.decode("utf-8", errors="surrogateescape")
        if path.is_symlink():
            digest.update(path.readlink().as_posix().encode("utf-8"))
        elif path.is_file():
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
    return digest.hexdigest()


def _git_output(repo_root: Path, args: list[str]) -> str:
    result = subprocess.run(["git", *args], cwd=repo_root, check=False, capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def _write_json_exclusive(path: Path, payload: dict[str, Any]) -> None:
    with path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def _write_jsonl_exclusive(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    with path.open("x", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON object: {path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object: {path}")
    return data


def _read_jsonl(path: Path) -> list[tuple[int, dict[str, Any]]]:
    rows: list[tuple[int, dict[str, Any]]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSONL row {line_number}: {path}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"JSONL row {line_number} must be an object: {path}")
        rows.append((line_number, row))
    return rows


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _tree_sha256(root: Path, excluded_names: set[str]) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if path.name in excluded_names or (not path.is_file() and not path.is_symlink()):
            continue
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        if path.is_symlink():
            payload = path.readlink().as_posix().encode("utf-8")
            digest.update(b"symlink\0")
            digest.update(payload)
            continue
        digest.update(b"file\0")
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _normalize_text(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def _numeric_score(value: object) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
