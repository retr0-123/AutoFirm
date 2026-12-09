from __future__ import annotations

from dataclasses import dataclass

from auto_firm_agent.agent.runtime.evidence.schema import EvidenceGraph
from auto_firm_agent.agent.runtime.hypotheses.schema import GapTask, Hypothesis


@dataclass(frozen=True)
class GapSolution:
    hypothesis: Hypothesis
    task: GapTask
    resolved: bool


class DeterministicGapSolver:
    def __init__(self, graph: EvidenceGraph) -> None:
        self.graph = graph

    def solve(self, hypothesis: Hypothesis, task: GapTask) -> GapSolution:
        updates: dict[str, list[str]] = {}
        kind = task.gap_kind
        if kind == "source_controlled":
            updates["source_fragment_ids"] = hypothesis.source_fragment_ids + _fragment_ids(
                self.graph,
                "source",
                hypothesis.artifact,
                hypothesis.candidate_ids,
            )
        elif kind == "sink_artifact":
            updates["sink_fragment_ids"] = hypothesis.sink_fragment_ids + _fragment_ids(
                self.graph,
                "sink",
                hypothesis.artifact,
                hypothesis.candidate_ids,
            )
        elif kind == "security_impact":
            updates["impact_fragment_ids"] = hypothesis.impact_fragment_ids + _fragment_ids(
                self.graph,
                "impact",
                hypothesis.artifact,
                hypothesis.candidate_ids,
            )
        elif kind == "route_from_source_to_sink":
            route_ids = [
                *hypothesis.route_fragment_ids,
                *_fragment_ids(self.graph, "route", hypothesis.artifact, hypothesis.candidate_ids),
                *_fragment_ids(self.graph, "handoff", hypothesis.artifact, hypothesis.candidate_ids),
                *_edge_ids(self.graph, hypothesis.candidate_ids),
            ]
            updates["route_fragment_ids"] = list(dict.fromkeys(route_ids))
        else:
            return GapSolution(hypothesis, task, False)
        updated = hypothesis.model_copy(update=updates)
        updated = updated.model_copy(update={
            "missing_evidence": _missing_evidence(updated),
        })
        resolved = kind not in updated.missing_evidence
        status = "resolved" if resolved else "pending"
        return GapSolution(updated, task.model_copy(update={"status": status}), resolved)

    def solve_queue(
        self,
        hypotheses: list[Hypothesis],
        tasks: list[GapTask],
    ) -> tuple[list[Hypothesis], list[GapTask]]:
        hypothesis_by_id = {hypothesis.hypothesis_id: hypothesis for hypothesis in hypotheses}
        task_by_id = {task.gap_id: task for task in tasks}
        for original_task in tasks:
            for hypothesis_id in original_task.hypothesis_ids:
                hypothesis = hypothesis_by_id.get(hypothesis_id)
                if hypothesis is None:
                    continue
                solution = self.solve(hypothesis, original_task)
                hypothesis_by_id[hypothesis.hypothesis_id] = solution.hypothesis
                task_by_id[original_task.gap_id] = solution.task
        updated_hypotheses = [
            hypothesis_by_id[hypothesis.hypothesis_id]
            for hypothesis in hypotheses
        ]
        updated_tasks = [task_by_id[key] for key in sorted(task_by_id)]
        return updated_hypotheses, updated_tasks


def solve_deterministic_gaps(
    hypotheses: list[Hypothesis],
    graph: EvidenceGraph,
) -> tuple[list[Hypothesis], list[GapTask]]:
    solver = DeterministicGapSolver(graph)
    solved_hypotheses: list[Hypothesis] = []
    tasks: list[GapTask] = []
    task_by_id = {
        task.gap_id: task
        for hypothesis in hypotheses
        for task in _tasks_for_hypothesis(hypothesis)
    }
    hypothesis_by_id = {hypothesis.hypothesis_id: hypothesis for hypothesis in hypotheses}
    for task in list(task_by_id.values()):
        for hypothesis_id in task.hypothesis_ids:
            hypothesis = hypothesis_by_id.get(hypothesis_id)
            if hypothesis is None:
                continue
            solution = solver.solve(hypothesis, task)
            hypothesis_by_id[hypothesis.hypothesis_id] = solution.hypothesis
            task_by_id[task.gap_id] = solution.task
    for hypothesis in hypotheses:
        solved_hypotheses.append(hypothesis_by_id[hypothesis.hypothesis_id])
    tasks = [task_by_id[key] for key in sorted(task_by_id)]
    return solved_hypotheses, tasks


def _tasks_for_hypothesis(hypothesis: Hypothesis) -> list[GapTask]:
    return [
        GapTask(
            gap_id=f"{hypothesis.hypothesis_id}:{kind}",
            gap_kind=kind,
            artifact=hypothesis.artifact,
            hypothesis_ids=[hypothesis.hypothesis_id],
        )
        for kind in hypothesis.missing_evidence
    ]


def _fragment_ids(
    graph: EvidenceGraph,
    kind: str,
    artifact: str,
    candidate_ids: list[str],
) -> list[str]:
    return [
        fragment.fragment_id
        for fragment in graph.fragments
        if fragment.kind == kind
        and (
            fragment.artifact == artifact
            or set(fragment.candidate_ids) & set(candidate_ids)
        )
    ]


def _edge_ids(graph: EvidenceGraph, candidate_ids: list[str]) -> list[str]:
    return [
        edge.edge_id
        for edge in graph.edges
        if set(edge.candidate_ids) & set(candidate_ids)
    ]


def _missing_evidence(hypothesis: Hypothesis) -> list[str]:
    missing: list[str] = []
    if not hypothesis.source_fragment_ids:
        missing.append("source_controlled")
    if not hypothesis.sink_fragment_ids:
        missing.append("sink_artifact")
    if hypothesis.source_fragment_ids and hypothesis.sink_fragment_ids and not hypothesis.route_fragment_ids:
        missing.append("route_from_source_to_sink")
    if not hypothesis.impact_fragment_ids:
        missing.append("security_impact")
    return missing
