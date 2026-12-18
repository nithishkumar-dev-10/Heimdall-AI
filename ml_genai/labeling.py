"""Per-event and per-window labeling.

Labelling contract (from docs/AI_BUILD_PLAN.md section 4, UNVERIFIED with cyber teammate):
- Event in a benign run -> label 0.
- Event in an attack run with ts < attack_start_ts -> label 0.
- Event in an attack run with ts >= attack_start_ts -> label 1.

Window label: 1 if the window contains at least one label-1 event, else 0.
Also compute frac_attack (fraction of label-1 events in the window).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Sequence

from ml_genai.schema import Event, RunMeta


@dataclass(frozen=True)
class LabeledEvent:
    event: Event
    label: int  # 0=benign/normal, 1=attack


@dataclass(frozen=True)
class WindowLabel:
    label: int  # 1 if any event is attack, else 0
    frac_attack: float  # fraction of events labeled 1
    n_events: int
    n_attack: int


def label_event(event: Event, meta: RunMeta) -> int:
    """Return 0/1 label for a single event. # UNVERIFIED rule pending teammate confirmation."""
    if event.run_id != meta.run_id:
        raise ValueError(
            f"run_id mismatch: event.run_id={event.run_id!r} meta.run_id={meta.run_id!r}"
        )
    if meta.label == "benign":
        return 0
    if meta.label == "attack":
        if meta.attack_start_ts is None:
            # UNVERIFIED: conservative fallback; real attack runs should have attack_start_ts.
            raise ValueError(
                f"Attack run {meta.run_id!r} is missing attack_start_ts; cannot label safely"
            )
        return 1 if event.ts >= meta.attack_start_ts else 0
    # Should be unreachable due to schema Literal, but keep explicit.
    raise ValueError(f"Unknown run label: {meta.label!r}")


def label_events(events: Sequence[Event], meta: RunMeta) -> List[LabeledEvent]:
    """Label all events for a run."""
    return [LabeledEvent(event=e, label=label_event(e, meta)) for e in events]


def label_window(event_labels: Sequence[int]) -> WindowLabel:
    """Compute window label and frac_attack from per-event 0/1 labels."""
    if len(event_labels) == 0:
        raise ValueError("Cannot label an empty window")
    invalid = [v for v in event_labels if v not in (0, 1)]
    if invalid:
        raise ValueError(f"Window labels must be 0/1, got invalid values: {invalid[:5]}")
    n_events = len(event_labels)
    n_attack = int(sum(event_labels))
    frac_attack = n_attack / n_events
    label = 1 if n_attack > 0 else 0
    return WindowLabel(label=label, frac_attack=frac_attack, n_events=n_events, n_attack=n_attack)


def label_windows(windows_event_labels: Sequence[Sequence[int]]) -> List[WindowLabel]:
    """Label multiple windows. Each item is a sequence of per-event 0/1 labels."""
    return [label_window(w) for w in windows_event_labels]
