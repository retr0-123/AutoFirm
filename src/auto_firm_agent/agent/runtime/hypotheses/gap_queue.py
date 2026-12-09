from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass

from auto_firm_agent.agent.runtime.hypotheses.schema import GapTask, Hypothesis


@dataclass(frozen=True)
class QueueSubmission:
    task: GapTask
    created: bool


class GapWorkQueue:
    def __init__(self) -> None:
        self._tasks: dict[str, GapTask] = {}

    def submit(
        self,
        *,
        gap_kind: str,
        artifact: str,
        identifiers: list[str] | None = None,
        hypothesis_ids: list[str] | None = None,
    ) -> QueueSubmission:
        identifiers = sorted(set(identifiers or []))
        hypothesis_ids = sorted(set(hypothesis_ids or []))
        identity = {
            "gap_kind": gap_kind,
            "artifact": artifact,
            "identifiers": identifiers,
        }
        gap_id = "gap-" + hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        existing = self._tasks.get(gap_id)
        if existing is not None:
            merged_hypotheses = sorted(set(existing.hypothesis_ids) | set(hypothesis_ids))
            if merged_hypotheses != existing.hypothesis_ids:
                existing = existing.model_copy(update={"hypothesis_ids": merged_hypotheses})
                self._tasks[gap_id] = existing
            return QueueSubmission(existing, False)
        task = GapTask(
            gap_id=gap_id,
            gap_kind=gap_kind,
            artifact=artifact,
            identifiers=identifiers,
            hypothesis_ids=hypothesis_ids,
        )
        self._tasks[gap_id] = task
        return QueueSubmission(task, True)

    def tasks(self) -> list[GapTask]:
        return [self._tasks[key] for key in sorted(self._tasks)]

    def __len__(self) -> int:
        return len(self._tasks)


def build_gap_queue(hypotheses: list[Hypothesis]) -> GapWorkQueue:
    queue = GapWorkQueue()
    by_kind: dict[str, list[Hypothesis]] = defaultdict(list)
    for hypothesis in hypotheses:
        for missing in hypothesis.missing_evidence:
            by_kind[missing].append(hypothesis)
    for gap_kind, group in by_kind.items():
        by_artifact: dict[str, list[Hypothesis]] = defaultdict(list)
        for hypothesis in group:
            by_artifact[hypothesis.artifact].append(hypothesis)
        for artifact, artifact_group in by_artifact.items():
            queue.submit(
                gap_kind=gap_kind,
                artifact=artifact,
                identifiers=sorted(
                    identifier
                    for hypothesis in artifact_group
                    for identifier in hypothesis.candidate_ids
                ),
                hypothesis_ids=[hypothesis.hypothesis_id for hypothesis in artifact_group],
            )
    return queue
