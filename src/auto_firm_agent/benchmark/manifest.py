from __future__ import annotations

import csv
import json
import os
import re
from pathlib import Path
from typing import Any

from auto_firm_agent.benchmark.models import (
    BENCHMARK_SCHEMA_VERSION,
    BenchmarkRepetition,
    BenchmarkVariant,
    ExperimentManifest,
    FirmwareSubject,
)


_RESERVED_KEYS = {"firmware_id", "subject_id", "firmware_dir", "path"}
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def load_experiment_manifest(
    path: Path,
    *,
    dataset_root: Path | None = None,
    require_paths: bool = True,
) -> ExperimentManifest:
    """Load the canonical, versioned paper-experiment manifest."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("experiment manifest must be a JSON object")
    if data.get("schema_version") != BENCHMARK_SCHEMA_VERSION:
        raise ValueError(f"experiment manifest schema_version must be {BENCHMARK_SCHEMA_VERSION!r}")

    experiment_id = _required_identifier(data, "experiment_id", "experiment manifest")
    resolved_root = dataset_root
    if resolved_root is None:
        root_env = str(data.get("dataset_root_env") or "").strip()
        if root_env:
            root_value = os.environ.get(root_env)
            if root_value:
                resolved_root = Path(root_value).expanduser().resolve()

    raw_subjects = data.get("subjects")
    if not isinstance(raw_subjects, list) or not raw_subjects:
        raise ValueError("experiment manifest subjects must be a non-empty list")
    subjects = tuple(
        _subject_from_mapping(item, path, resolved_root, require_paths, index)
        for index, item in enumerate(raw_subjects, start=1)
    )
    _require_unique((item.firmware_id for item in subjects), "subject_id")

    raw_variants = data.get("variants")
    if not isinstance(raw_variants, list) or not raw_variants:
        raise ValueError("experiment manifest variants must be a non-empty list")
    variants = tuple(_variant_from_mapping(item, index) for index, item in enumerate(raw_variants, start=1))
    _require_unique((item.name for item in variants), "variant name")

    raw_repetitions = data.get("repetitions")
    if not isinstance(raw_repetitions, list) or not raw_repetitions:
        raise ValueError("experiment manifest repetitions must be a non-empty list")
    repetitions = tuple(
        _repetition_from_mapping(item, index)
        for index, item in enumerate(raw_repetitions, start=1)
    )
    _require_unique(((item.trial, item.seed) for item in repetitions), "trial/seed identity")
    raw_price_table = str(data.get("price_table") or "").strip()
    price_table = (path.parent / raw_price_table).resolve() if raw_price_table else None
    if price_table is not None and not price_table.is_file():
        raise ValueError(f"experiment price_table does not exist: {price_table}")
    return ExperimentManifest(experiment_id, subjects, variants, repetitions, price_table=price_table)


def load_manifest(path: Path) -> list[FirmwareSubject]:
    """Load legacy JSONL/CSV subject lists or subjects from the canonical manifest."""
    if path.suffix.lower() == ".csv":
        return _load_csv_subjects(path)
    text = path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return _load_jsonl_subjects(path)
    if isinstance(parsed, dict) and "schema_version" in parsed:
        return list(load_experiment_manifest(path).subjects)
    return _load_jsonl_subjects(path)


def _load_jsonl_subjects(path: Path) -> list[FirmwareSubject]:
    subjects: list[FirmwareSubject] = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        data = json.loads(line)
        subjects.append(_legacy_subject(data, path, line_number))
    _require_unique((item.firmware_id for item in subjects), "firmware_id")
    return subjects


def _load_csv_subjects(path: Path) -> list[FirmwareSubject]:
    subjects: list[FirmwareSubject] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for line_number, data in enumerate(csv.DictReader(handle), start=2):
            subjects.append(_legacy_subject(data, path, line_number))
    _require_unique((item.firmware_id for item in subjects), "firmware_id")
    return subjects


def _legacy_subject(data: object, manifest_path: Path, line_number: int) -> FirmwareSubject:
    if not isinstance(data, dict):
        raise ValueError(f"manifest line {line_number} must be an object")
    vendor = str(data.get("vendor_group") or "").strip()
    firmware_id = str(data.get("subject_id") or data.get("firmware_id") or "").strip()
    if vendor and not data.get("subject_id"):
        firmware_id = f"{vendor}-{firmware_id}"
    _validate_identifier(firmware_id, f"manifest line {line_number} firmware_id")
    raw_dir = str(data.get("firmware_dir") or data.get("path") or "").strip()
    if not raw_dir:
        raise ValueError(f"manifest line {line_number} missing firmware_dir")
    firmware_dir = Path(raw_dir).expanduser()
    if not firmware_dir.is_absolute():
        firmware_dir = (Path.cwd() / firmware_dir).resolve()
    if not firmware_dir.is_dir():
        raise ValueError(f"manifest line {line_number} firmware_dir does not exist: {firmware_dir}")
    metadata: dict[str, Any] = {
        key: value for key, value in data.items() if key not in _RESERVED_KEYS and value not in (None, "")
    }
    _validate_optional_sha256(metadata.get("sha256"), f"manifest line {line_number}")
    _validate_optional_sha256(metadata.get("tree_sha256"), f"manifest line {line_number} tree")
    return FirmwareSubject(firmware_id, firmware_dir, metadata)


def _subject_from_mapping(
    data: object,
    manifest_path: Path,
    dataset_root: Path | None,
    require_paths: bool,
    index: int,
) -> FirmwareSubject:
    if not isinstance(data, dict):
        raise ValueError(f"subject {index} must be an object")
    subject_id = _required_identifier(data, "subject_id", f"subject {index}")
    raw_dir = str(data.get("firmware_dir") or "").strip()
    if not raw_dir:
        raise ValueError(f"subject {index} missing firmware_dir")
    firmware_dir = Path(raw_dir).expanduser()
    if not firmware_dir.is_absolute():
        if dataset_root is None:
            if require_paths:
                raise ValueError(
                    f"subject {subject_id!r} uses a relative firmware_dir; provide dataset_root "
                    "or set the manifest dataset_root_env"
                )
            firmware_dir = manifest_path.parent / firmware_dir
        else:
            firmware_dir = dataset_root / firmware_dir
    firmware_dir = firmware_dir.resolve()
    if require_paths and not firmware_dir.is_dir():
        raise ValueError(f"subject {subject_id!r} firmware_dir does not exist: {firmware_dir}")
    metadata = {key: value for key, value in data.items() if key not in _RESERVED_KEYS}
    _validate_optional_sha256(metadata.get("sha256"), f"subject {subject_id!r}")
    _validate_optional_sha256(metadata.get("tree_sha256"), f"subject {subject_id!r} tree")
    return FirmwareSubject(subject_id, firmware_dir, metadata)


def _variant_from_mapping(data: object, index: int) -> BenchmarkVariant:
    if not isinstance(data, dict):
        raise ValueError(f"variant {index} must be an object")
    name = _required_identifier(data, "name", f"variant {index}")
    runner = str(data.get("runner") or "").strip()
    if runner not in {"auto", "firmhive"}:
        raise ValueError(f"variant {name!r} runner must be 'auto' or 'firmhive'")
    ablation = data.get("ablation") or {}
    if not isinstance(ablation, dict) or any(not isinstance(value, (bool, str)) for value in ablation.values()):
        raise ValueError(f"variant {name!r} ablation must contain only bool/string values")
    return BenchmarkVariant(name, runner, dict(ablation))


def _repetition_from_mapping(data: object, index: int) -> BenchmarkRepetition:
    if not isinstance(data, dict):
        raise ValueError(f"repetition {index} must be an object")
    trial = data.get("trial")
    seed = data.get("seed")
    if not isinstance(trial, int) or isinstance(trial, bool) or trial < 1:
        raise ValueError(f"repetition {index} trial must be a positive integer")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError(f"repetition {index} seed must be an integer")
    return BenchmarkRepetition(trial, seed)


def _required_identifier(data: dict[str, Any], key: str, context: str) -> str:
    value = str(data.get(key) or "").strip()
    _validate_identifier(value, f"{context} {key}")
    return value


def _validate_identifier(value: str, context: str) -> None:
    if not value or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{context} must match {_IDENTIFIER.pattern}")


def _validate_optional_sha256(value: object, context: str) -> None:
    if value in (None, ""):
        return
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{context} sha256 must be 64 hexadecimal characters")


def _require_unique(values: object, label: str) -> None:
    seen: set[object] = set()
    for value in values:  # type: ignore[union-attr]
        if value in seen:
            raise ValueError(f"duplicate {label}: {value!r}")
        seen.add(value)
