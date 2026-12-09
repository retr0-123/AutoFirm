"""Summarize matched RQ3 runs without publishing subject identifiers."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path


VARIANTS = {
    "pkh_memory": ("pkh", False),
    "layered_kb_only": ("layered", False),
    "full": ("layered", True),
}


def read_json(path):
    return json.loads(path.read_text())


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def command_signature(command):
    variable_options = {"--output", "--token-run-id", "--knowledge-mode"}
    signature = []
    arguments = iter(command)
    for argument in arguments:
        if argument in variable_options:
            next(arguments)
        elif argument != "--tree-aware-retrieval":
            signature.append(argument)
    return tuple(signature)


def fingerprint(manifest):
    repository = manifest["repository"]
    return (
        manifest["firmware_sha256"], manifest["config_sha256"],
        manifest["price_table_sha256"], repository["commit"],
        repository.get("dirty_state_sha256"), manifest["trial"],
        manifest["seed"], command_signature(manifest["command"]),
    )


def measure(root, metrics):
    findings = read_jsonl(root / "findings.jsonl")
    if len(findings) != metrics["findings"]:
        raise ValueError("Finding rows and recorded finding count disagree")
    full_chain_ids = set()
    for row in findings:
        if row["finding"]["full_chain"] is True:
            identifier = row["canonical_vulnerability_id"]
            if not identifier:
                raise ValueError("Full-chain report lacks a canonical vulnerability identifier")
            full_chain_ids.add(identifier)
    return Counter(
        runs=1, findings=len(findings),
        full_chain_vulnerabilities=len(full_chain_ids),
    )


def summarize(runs_root):
    candidates = defaultdict(dict)
    available = Counter()
    for path in sorted(runs_root.glob("*/*/trial-*/seed-*/run_manifest.json")):
        manifest = read_json(path)
        variant = manifest["variant"]
        if variant not in VARIANTS or not (path.parent / "complete.json").exists():
            continue
        metrics = read_json(path.parent / "metrics.json")
        if metrics.get("exit_code") != 0 or metrics.get("error"):
            continue
        mode, tree_order = VARIANTS[variant]
        if manifest["ablation"] != {"knowledge_mode": mode, "tree_aware_retrieval": tree_order}:
            raise ValueError("Unexpected ablation configuration")
        command = manifest["command"]
        if command[command.index("--knowledge-mode") + 1] != mode or ("--tree-aware-retrieval" in command) != tree_order:
            raise ValueError("Command and ablation metadata disagree")
        identity = (manifest["firmware_id"], manifest["trial"], manifest["seed"])
        candidates[identity][variant] = (path.parent, manifest, metrics)
        available[variant] += 1

    totals = {variant: Counter() for variant in VARIANTS}
    exclusion_counts = Counter()
    digest = hashlib.sha256()
    paired = []
    for identity, group in sorted(candidates.items()):
        if set(group) != set(VARIANTS):
            exclusion_counts["incomplete_configuration_set"] += 1
            continue
        if len({fingerprint(entry[1]) for entry in group.values()}) != 1:
            exclusion_counts["configuration_or_code_state_mismatch"] += 1
            continue
        paired.append(identity)
        for variant, (root, manifest, metrics) in group.items():
            totals[variant].update(measure(root, metrics))
            for relative in ["run_manifest.json", "complete.json", "metrics.json", "findings.jsonl"]:
                path = root / relative
                digest.update(str(path.relative_to(runs_root)).encode())
                digest.update(path.read_bytes())
    outcome_keys = ("findings", "full_chain_vulnerabilities")
    return {
        "source_batch": runs_root.parent.name,
        "metric_definitions": {
            "findings": "All normalized report rows, including confirmed, potential, and rejected reports",
            "full_chain_vulnerabilities": "Distinct canonical_vulnerability_id values per run among reports with finding.full_chain=true; automated report labels, not independent artifact-audit decisions",
            "full_chain_ratio": "Aggregate reported full-chain vulnerabilities divided by aggregate findings; null when there are no findings",
        },
        "available_completed_runs": dict(available),
        "paired_firmware_count": len({identity[0] for identity in paired}),
        "paired_trial_count": len(paired), "run_count": len(paired) * len(VARIANTS),
        "trials": sorted({identity[1] for identity in paired}),
        "seeds": sorted({identity[2] for identity in paired}),
        "excluded_sets": dict(exclusion_counts),
        "aggregates": {
            variant: {
                **dict(counts),
                "full_chain_ratio": counts["full_chain_vulnerabilities"] / counts["findings"] if counts["findings"] else None,
            }
            for variant, counts in totals.items()
        },
        "changes_from_pkh": {
            variant: {key: totals[variant][key] - totals["pkh_memory"][key] for key in outcome_keys}
            for variant in ("layered_kb_only", "full")
        },
        "full_vs_layered_changes": {
            key: totals["full"][key] - totals["layered_kb_only"][key] for key in outcome_keys
        },
        "input_digest_sha256": digest.hexdigest(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs_root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    summary = summarize(args.runs_root)
    args.output.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
