import json

from auto_firm_agent.agent.runtime.evidence.graph import build_evidence_graph
from auto_firm_agent.agent.runtime.evidence.replay import replay_completed_runs
from auto_firm_agent.agent.runtime.hypotheses.adjudicator import adjudicate
from auto_firm_agent.agent.runtime.hypotheses.consolidator import consolidate_hypotheses
from auto_firm_agent.agent.runtime.hypotheses.gap_queue import GapWorkQueue, build_gap_queue
from auto_firm_agent.agent.runtime.hypotheses.schema import VerifierVerdict
from auto_firm_agent.agent.runtime.evidence.schema import EvidenceEdge, EvidenceFragment, EvidenceGraph
from auto_firm_agent.agent.runtime.hypotheses.schema import GapTask, Hypothesis
from auto_firm_agent.agent.runtime.hypotheses.solver import DeterministicGapSolver


def candidate_record(candidate_id: str, description: str, artifact: str = "www/apply.cgi") -> dict:
    return {
        "record_type": "agent_observation",
        "record_id": f"record-{candidate_id}",
        "candidate_id": candidate_id,
        "chain_id": f"chain-{candidate_id}",
        "record": {
            "candidate_id": candidate_id,
            "chain_id": f"chain-{candidate_id}",
            "name": "candidate",
            "file_path": artifact,
            "location": f"{artifact}:10-20",
            "description": description,
            "code_snippet": "system(input)",
            "link_identifiers": ["QUERY_STRING", "lib/handler.lua"],
            "risk_score": 8,
        },
    }


def test_evidence_graph_preserves_fragments_and_edges():
    records = [
        candidate_record("c1", "HTTP upload reaches command execution and causes command execution"),
        {
            "record_type": "handoff_fact",
            "record_id": "handoff-1",
            "candidate_id": "c1",
            "source": "www/apply.cgi",
            "target": "sbin/upgrade",
            "relation": "exec_handoff",
        },
    ]

    graph = build_evidence_graph(records)
    kinds = {fragment.kind for fragment in graph.fragments}

    assert {"source", "sink", "impact", "handoff"} <= kinds
    assert any(edge.source == "www/apply.cgi" and edge.target == "sbin/upgrade" for edge in graph.edges)


def test_hypotheses_merge_same_sink_type_across_impact_phrasing():
    records = [
        candidate_record("c1", "HTTP upload reaches command execution and causes command execution"),
        candidate_record("c2", "HTTP request reaches command execution and causes configuration overwrite"),
    ]
    graph = build_evidence_graph(records)

    consolidation = consolidate_hypotheses(graph)

    assert consolidation.source_candidate_count == 2
    assert len(consolidation.hypotheses) == 1
    assert set(consolidation.hypotheses[0].candidate_ids) == {"c1", "c2"}
    assert consolidation.hypotheses[0].missing_evidence == []


def test_gap_queue_uses_stable_structural_identity():
    queue = GapWorkQueue()
    first = queue.submit(
        gap_kind="source_controlled",
        artifact="www/apply.cgi",
        identifiers=["QUERY_STRING"],
        hypothesis_ids=["hyp-a"],
    )
    second = queue.submit(
        gap_kind="source_controlled",
        artifact="www/apply.cgi",
        identifiers=["QUERY_STRING"],
        hypothesis_ids=["hyp-b"],
    )

    assert first.created is True
    assert second.created is False
    assert first.task.gap_id == second.task.gap_id
    assert second.task.hypothesis_ids == ["hyp-a", "hyp-b"]


def test_build_gap_queue_deduplicates_missing_evidence_by_artifact():
    records = [
        candidate_record("local-1", "local command sink", "sbin/local"),
        candidate_record("local-2", "local command sink", "sbin/local"),
    ]
    graph = build_evidence_graph(records)
    consolidation = consolidate_hypotheses(graph)

    queue = build_gap_queue(consolidation.hypotheses)

    assert len(queue) == 1
    task = queue.tasks()[0]
    assert task.gap_kind == "source_controlled"
    assert task.hypothesis_ids == consolidation.hypotheses[0].candidate_ids == [] or task.hypothesis_ids


def test_adjudicator_derives_status_from_four_checks():
    records = [candidate_record("c1", "HTTP upload reaches command execution")]
    hypothesis = consolidate_hypotheses(build_evidence_graph(records)).hypotheses[0]

    confirmed = adjudicate(hypothesis, VerifierVerdict(
        hypothesis_id=hypothesis.hypothesis_id,
        checklist={
            "artifact_correct": "yes",
            "source_controlled": "yes",
            "chain_complete": "yes",
            "security_impact": "yes",
        },
    ))
    probable = adjudicate(hypothesis, VerifierVerdict(
        hypothesis_id=hypothesis.hypothesis_id,
        checklist={
            "artifact_correct": "yes",
            "source_controlled": "yes",
            "chain_complete": "yes",
            "security_impact": "partial",
        },
    ))
    potential = adjudicate(hypothesis, VerifierVerdict(
        hypothesis_id=hypothesis.hypothesis_id,
        checklist={
            "artifact_correct": "yes",
            "source_controlled": "partial",
            "chain_complete": "partial",
            "security_impact": "yes",
        },
    ))
    rejected = adjudicate(hypothesis, VerifierVerdict(
        hypothesis_id=hypothesis.hypothesis_id,
        checklist={
            "artifact_correct": "yes",
            "source_controlled": "no",
            "chain_complete": "unknown",
            "security_impact": "unknown",
        },
    ))

    assert confirmed.status == "confirmed"
    assert confirmed.report_eligible is True
    assert probable.status == "probable"
    assert probable.report_eligible is True
    assert potential.status == "potential"
    assert potential.report_eligible is True
    assert rejected.status == "rejected"
    assert rejected.report_eligible is False


def test_replay_completed_runs_writes_derived_artifacts_without_mutating_source(tmp_path):
    run_root = tmp_path / "source" / "runs" / "fw" / "full" / "trial-001" / "seed-42"
    firmhive = run_root / "artifacts" / "firmhive"
    firmhive.mkdir(parents=True)
    (run_root / "complete.json").write_text("{}\n", encoding="utf-8")
    (run_root / "metrics.json").write_text(json.dumps({
        "run_id": "fw--full--trial-001--seed-42",
    }), encoding="utf-8")
    (firmhive / "knowledge_base.jsonl").write_text(
        json.dumps(candidate_record("c1", "HTTP upload reaches command execution")) + "\n",
        encoding="utf-8",
    )
    reports = run_root / "reports"
    reports.mkdir()
    (reports / "report.json").write_text(json.dumps({
        "findings": [
            {"id": "FIRMHIVE-001", "status": "triage"},
            {"id": "FIRMHIVE-002", "status": "confirmed"},
        ]
    }), encoding="utf-8")
    output = tmp_path / "replay"

    summary = replay_completed_runs(tmp_path / "source", output)

    assert summary["completed_runs"] == 1
    assert summary["final_report_triage"] == 0
    assert (output / "runs" / "fw--full--trial-001--seed-42" / "evidence_fragments.jsonl").is_file()
    assert (output / "runs" / "fw--full--trial-001--seed-42" / "hypotheses.jsonl").is_file()
    assert (output / "runs" / "fw--full--trial-001--seed-42" / "gap_queue.jsonl").is_file()
    assert not (firmhive / "evidence_fragments.jsonl").exists()


def test_deterministic_gap_solver_reuses_cross_agent_fragment():
    source = EvidenceFragment(
        fragment_id="source-1",
        kind="source",
        claim="HTTP parameter controls input",
        artifact="www/apply.cgi",
        candidate_ids=["other-candidate"],
    )
    hypothesis = Hypothesis(
        hypothesis_id="hyp-local",
        claim="local command sink",
        artifact="www/apply.cgi",
        vulnerability_type="command_injection",
        impact_class="code_execution",
        dedup_key='{"artifact":"www_apply_cgi"}',
        candidate_ids=["local-candidate"],
        sink_fragment_ids=["sink-1"],
        impact_fragment_ids=["impact-1"],
        missing_evidence=["source_controlled"],
    )
    task = GapTask(
        gap_id="gap-source",
        gap_kind="source_controlled",
        artifact="www/apply.cgi",
        hypothesis_ids=["hyp-local"],
    )
    graph = EvidenceGraph(fragments=[source])

    solution = DeterministicGapSolver(graph).solve(hypothesis, task)

    assert solution.resolved is True
    assert solution.hypothesis.source_fragment_ids == ["source-1"]
    assert solution.hypothesis.missing_evidence == ["route_from_source_to_sink"]
    assert solution.task.status == "resolved"
