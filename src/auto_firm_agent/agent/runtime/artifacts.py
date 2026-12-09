import json
from pathlib import Path

from auto_firm_agent.agent.state.schema import FirmwareGraphState


NORMALIZED_ARTIFACTS = [
    "artifacts/firm_kb.json",
    "artifacts/agent_trace.json",
    "artifacts/firmhive_trace.json",
    "artifacts/evidence.json",
    "artifacts/evidence_fragments.jsonl",
    "artifacts/evidence_edges.jsonl",
    "artifacts/hypotheses.jsonl",
    "artifacts/gap_queue.jsonl",
    "artifacts/evidence_pipeline_summary.json",
]


def write_normalized_artifacts(state: FirmwareGraphState, artifacts_dir: Path) -> None:
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    _write_json(artifacts_dir / "firm_kb.json", state.firm_kb.model_dump(mode="json") if state.firm_kb else {})
    _write_json(artifacts_dir / "agent_trace.json", state.agent_trace)
    _write_json(artifacts_dir / "firmhive_trace.json", state.firmhive_trace)
    _write_json(artifacts_dir / "evidence.json", [finding.model_dump(mode="json") for finding in state.findings])
    _write_jsonl(artifacts_dir / "evidence_fragments.jsonl", [fragment.model_dump(mode="json") for fragment in state.evidence_graph.fragments])
    _write_jsonl(artifacts_dir / "evidence_edges.jsonl", [edge.model_dump(mode="json") for edge in state.evidence_graph.edges])
    _write_jsonl(artifacts_dir / "hypotheses.jsonl", [hypothesis.model_dump(mode="json") for hypothesis in state.hypotheses])
    _write_jsonl(artifacts_dir / "gap_queue.jsonl", [task.model_dump(mode="json") for task in state.gap_tasks])
    _write_json(artifacts_dir / "evidence_pipeline_summary.json", {
        "fragment_count": state.evidence_graph.fragment_count,
        "edge_count": state.evidence_graph.edge_count,
        "hypothesis_count": len(state.hypotheses),
        "gap_task_count": len(state.gap_tasks),
    })
    for artifact in NORMALIZED_ARTIFACTS:
        if artifact not in state.artifacts:
            state.artifacts.append(artifact)


def _write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
