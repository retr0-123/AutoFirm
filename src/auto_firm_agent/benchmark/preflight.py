from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auto_firm_agent.benchmark.manifest import load_experiment_manifest
from auto_firm_agent.benchmark.pricing import load_price_table
from auto_firm_agent.agent_core.request_cache import JsonCache
from auto_firm_agent.config import load_config


REQUIRED_SUBJECT_METADATA = (
    "device_model",
    "firmware_version",
    "release_date",
    "sha256",
    "architecture",
    "firmware_family",
)


def build_preflight_report(
    manifest_path: Path,
    config_path: Path,
    *,
    dataset_root: Path | None = None,
    output_root: Path | None = None,
    repo_root: Path | None = None,
    formal: bool = False,
    verify_hashes: bool = False,
    check_balance: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    repo_root = (repo_root or Path(__file__).resolve().parents[3]).resolve()
    config = load_config(config_path)
    manifest_without_paths = load_experiment_manifest(manifest_path, dataset_root=dataset_root, require_paths=False)
    errors: list[str] = []
    warnings: list[str] = []
    try:
        manifest = load_experiment_manifest(manifest_path, dataset_root=dataset_root, require_paths=True)
        dataset_paths_ready = True
    except ValueError as error:
        manifest = manifest_without_paths
        dataset_paths_ready = False
        errors.append(str(error))

    missing_metadata = {
        subject.firmware_id: [
            field for field in REQUIRED_SUBJECT_METADATA if subject.metadata.get(field) in (None, "")
        ]
        for subject in manifest.subjects
    }
    missing_metadata = {subject: fields for subject, fields in missing_metadata.items() if fields}

    hash_mismatches: list[dict[str, str]] = []
    missing_tree_hashes: list[str] = []
    if verify_hashes and dataset_paths_ready:
        for subject in manifest.subjects:
            expected = str(subject.metadata.get("tree_sha256") or "").lower()
            if not expected:
                missing_tree_hashes.append(subject.firmware_id)
                continue
            actual = tree_sha256(subject.firmware_dir)
            if actual != expected:
                hash_mismatches.append({
                    "subject_id": subject.firmware_id,
                    "expected": expected,
                    "actual": actual,
                })

    prices = load_price_table(manifest.price_table)
    model_priced = config.llm.model in prices
    credential_source = _credential_source(config.llm.api_key)
    timeout_path = shutil.which("timeout")
    ida_ready = not config.ida.enabled or bool(config.ida.install_dir and Path(config.ida.install_dir).is_dir())
    output_exists = bool(output_root and output_root.exists())
    canary_report = _canary_report(output_root / "canary" / "canary.json" if output_root else None)
    budget_configured = config.llm.budget_usd is not None
    budget_price_path = (
        config.llm.budget_price_table
        if config.llm.budget_price_table is not None
        else manifest.price_table
    )
    budget_prices_ready = False
    if budget_price_path is not None:
        try:
            budget_prices_ready = config.llm.model in load_price_table(budget_price_path)
        except (OSError, ValueError):
            budget_prices_ready = False
    balance_check = _balance_check(config.llm.base_url, config.llm.api_key) if check_balance else None
    shared_cache_state = _shared_cache_state(config.llm.request_cache_dir)

    if not config.llm.model:
        errors.append("LLM model is empty")
    if not config.llm.base_url:
        errors.append("LLM base_url is empty")
    if credential_source is None:
        errors.append("LLM credential is not configured")
    if not model_priced:
        errors.append(f"price table has no entry for model {config.llm.model!r}")
    if timeout_path is None:
        errors.append("GNU timeout command is unavailable")
    if not ida_ready:
        errors.append("IDA is enabled but install_dir is unavailable")
    if output_exists:
        warnings.append(f"output root already exists: {output_root}")
    if formal and not budget_configured:
        errors.append("formal experiment requires llm.budget_usd")
    if formal and (not config.llm.request_cache_enabled or config.llm.request_cache_dir is None):
        errors.append("formal experiment requires a persistent shared llm.request_cache_dir")
    if formal and not budget_prices_ready:
        errors.append("formal experiment requires a priced llm.budget_price_table")
    if formal and not canary_report.get("ready"):
        errors.append("formal experiment requires a successful canary report")
    if formal and shared_cache_state["budget"] is not None:
        budget = shared_cache_state["budget"]
        if config.llm.budget_usd is not None:
            if float(budget.get("spent_usd", 0) or 0) >= config.llm.budget_usd:
                errors.append("shared LLM budget is already exhausted")
            if budget.get("cap_usd") is not None and abs(
                float(budget.get("cap_usd", 0) or 0) - config.llm.budget_usd
            ) > 1e-9:
                errors.append("shared LLM budget cap does not match llm.budget_usd")
        if len(budget.get("reservations", {})) > 0:
            errors.append("shared LLM budget still has active reservations")
    if formal and shared_cache_state["circuit"].get("permanent") is True:
        errors.append("shared LLM circuit is permanently open")
    if formal and not check_balance:
        errors.append("formal experiment requires an LLM balance check")
    if check_balance and balance_check is not None and not balance_check.get("is_available"):
        errors.append("LLM balance endpoint reports unavailable funds")
    if formal and missing_metadata:
        errors.append(f"{len(missing_metadata)} subjects have incomplete formal metadata")
    if hash_mismatches:
        errors.append(f"{len(hash_mismatches)} subject tree hashes do not match the manifest")
    if missing_tree_hashes:
        errors.append(f"{len(missing_tree_hashes)} subjects have no extracted tree hash")

    report = {
        "schema_version": "afa.preflight.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "formal" if formal else "pilot",
        "ready": not errors,
        "experiment_id": manifest.experiment_id,
        "planned_runs": len(manifest.subjects) * len(manifest.variants) * len(manifest.repetitions),
        "checks": {
            "dataset_paths_ready": dataset_paths_ready,
            "subject_count": len(manifest.subjects),
            "subjects_missing_metadata": missing_metadata,
            "hashes_verified": verify_hashes,
            "hash_mismatches": hash_mismatches,
            "subjects_missing_tree_hash": missing_tree_hashes,
            "llm_model": config.llm.model,
            "llm_base_url": config.llm.base_url,
            "credential_configured": credential_source is not None,
            "credential_source": credential_source,
            "budget_configured": budget_configured,
            "budget_usd": config.llm.budget_usd,
            "budget_price_table": budget_price_path.as_posix() if budget_price_path else None,
            "budget_prices_ready": budget_prices_ready,
            "canary": canary_report,
            "balance_check_performed": check_balance,
            "balance_check": balance_check,
            "shared_cache": shared_cache_state,
            "model_priced": model_priced,
            "ida_ready": ida_ready,
            "timeout_path": timeout_path,
            "output_root_exists": output_exists,
        },
        "errors": errors,
        "warnings": warnings,
    }
    environment = build_environment_snapshot(
        manifest_path,
        config_path,
        manifest.price_table,
        repo_root=repo_root,
        provider=config.llm.base_url,
        model=config.llm.model,
        credential_configured=credential_source is not None,
        ida_path=Path(config.ida.install_dir) if config.ida.install_dir else None,
    )
    return report, environment


def build_environment_snapshot(
    manifest_path: Path,
    config_path: Path,
    price_table_path: Path | None,
    *,
    repo_root: Path,
    provider: str,
    model: str,
    credential_configured: bool,
    ida_path: Path | None,
) -> dict[str, Any]:
    ida_executable = ida_path / "ida" if ida_path and (ida_path / "ida").is_file() else None
    return {
        "schema_version": "afa.environment.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "manifest_sha256": file_sha256(manifest_path),
            "config_sha256": file_sha256(config_path),
            "price_table_sha256": file_sha256(price_table_path) if price_table_path else None,
            "repository_commit": _git_output(repo_root, "rev-parse", "HEAD"),
            "repository_dirty": bool(_git_output(repo_root, "status", "--porcelain=v1")),
        },
        "runtime": {
            "os": platform.system(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpu": platform.processor(),
            "cpu_count": os.cpu_count(),
            "memory_bytes": _memory_bytes(),
            "python": sys.version.split()[0],
            "packages": {
                name: _package_version(name)
                for name in ("auto-firm-agent", "openai", "pydantic", "pandas")
            },
            "ida_path": ida_path.as_posix() if ida_path else None,
            "ida_executable": ida_executable.as_posix() if ida_executable else None,
            "ida_executable_sha256": file_sha256(ida_executable) if ida_executable else None,
            "timeout_path": shutil.which("timeout"),
            "timeout_version": _command_version("timeout", "--version"),
            "git_version": _command_version("git", "--version"),
        },
        "llm": {
            "provider": provider,
            "model": model,
            "credential_configured": credential_configured,
        },
    }


def write_preflight_reports(
    output_dir: Path,
    report: dict[str, Any],
    environment: dict[str, Any],
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    _atomic_json(output_dir / "preflight.json", report)
    _atomic_json(output_dir / "environment.json", environment)


def tree_sha256(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted((item for item in root.rglob("*") if item.is_file() or item.is_symlink()), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        if path.is_symlink():
            digest.update(b"symlink\0")
            digest.update(path.readlink().as_posix().encode("utf-8"))
            continue
        digest.update(b"file\0")
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _credential_source(config_key: str) -> str | None:
    if config_key.strip():
        return "config:llm.api_key"
    for name in ("OPENAI_API_KEY",):
        if os.environ.get(name, "").strip():
            return f"env:{name}"
    return None


def _canary_report(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {"ready": False, "path": path.as_posix() if path else None}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ready": False, "path": path.as_posix()}
    if not isinstance(value, dict):
        return {"ready": False, "path": path.as_posix()}
    return {
        **value,
        "ready": value.get("ready") is True and value.get("exit_code") == 0,
        "path": path.as_posix(),
    }


def _shared_cache_state(cache_dir: Path | None) -> dict[str, Any]:
    if cache_dir is None:
        return {"budget": None, "circuit": {}}
    path = cache_dir / "llm_request_cache.sqlite"
    if not path.is_file():
        return {"budget": None, "circuit": {}}
    return {
        "budget": JsonCache(path, namespace="llm:circuit").get({"kind": "experiment_budget"}),
        "circuit": JsonCache(path, namespace="llm:circuit").get({"kind": "circuit_breaker"}) or {},
    }


def _balance_check(base_url: str, api_key: str) -> dict[str, Any]:
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    request = urllib.request.Request(
        f"{root.rstrip('/')}/user/balance",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as error:
        return {"is_available": False, "error": f"{type(error).__name__}: {error}"}
    if not isinstance(payload, dict):
        return {"is_available": False, "error": "balance endpoint returned a non-object response"}
    return {
        "is_available": payload.get("is_available") is True,
        "balance_infos": payload.get("balance_infos", []),
    }


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _memory_bytes() -> int | None:
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        pages = os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        return None
    return int(page_size * pages)


def _git_output(repo_root: Path, *args: str) -> str | None:
    result = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    value = result.stdout.strip()
    return value or None


def _command_version(command: str, argument: str) -> str | None:
    try:
        result = subprocess.run(
            [command, argument],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (result.stdout or result.stderr).splitlines()
    return output[0].strip() if output else None


def _atomic_json(path: Path, payload: object) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate paper-experiment inputs and capture a secret-free environment snapshot.")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dataset-root", type=Path, default=None)
    parser.add_argument("--output-root", type=Path, default=None)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--formal", action="store_true")
    parser.add_argument("--verify-hashes", action="store_true")
    parser.add_argument("--check-balance", action="store_true")
    args = parser.parse_args()
    report, environment = build_preflight_report(
        args.manifest,
        args.config,
        dataset_root=args.dataset_root,
        output_root=args.output_root,
        formal=args.formal,
        verify_hashes=args.verify_hashes,
        check_balance=args.check_balance,
    )
    write_preflight_reports(args.report_dir, report, environment)
    print(json.dumps({
        "ready": report["ready"],
        "errors": report["errors"],
        "preflight": (args.report_dir / "preflight.json").as_posix(),
        "environment": (args.report_dir / "environment.json").as_posix(),
    }, indent=2, sort_keys=True))
    raise SystemExit(0 if report["ready"] else 2)


if __name__ == "__main__":
    main()
