"""Shared deterministic preprocessing for offline training and live inference.

Ordering, burst dedupe, dt computation and clamping MUST be identical offline
and live. Keep this as the single shared module.

`preprocess_events` accepts either raw validated Event models or already
processed ProcessedEvent items; running it twice is idempotent. Schema-level
range checks already reject bad collector lines, but clamping remains here as
defence in depth for programmatically constructed/unvalidated events and for
future schema relaxations.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

from ml_genai.schema import Event

DEFAULT_BURST_WINDOW_MS = 50.0
_ENTROPY_MIN = 0.0
_ENTROPY_MAX = 8.0
_ENTROPY_DELTA_MIN = -8.0
_ENTROPY_DELTA_MAX = 8.0

WARNING_KEYS = (
    "entropy_before_clamped",
    "entropy_after_clamped",
    "entropy_delta_clamped",
    "file_size_clamped",
    "burst_duplicates_dropped",
    "negative_dt_clamped",
)


@dataclass(frozen=True)
class ProcessedEvent:
    """A cleaned event plus ordering provenance and gap to previous kept event."""

    event: Event
    original_line_number: int
    dt: Optional[float]  # gap to previous kept event after dedupe; None for first


@dataclass(frozen=True)
class PreprocessResult:
    events: Tuple[ProcessedEvent, ...]
    warnings: Dict[str, int]


EventLike = Union[Event, ProcessedEvent]


def _empty_warnings() -> Dict[str, int]:
    return {key: 0 for key in WARNING_KEYS}


def _clamp_event(event: Event, warnings: Dict[str, int]) -> Event:
    updates = {}

    if event.entropy_before < _ENTROPY_MIN or event.entropy_before > _ENTROPY_MAX:
        updates["entropy_before"] = min(
            max(event.entropy_before, _ENTROPY_MIN), _ENTROPY_MAX
        )
        warnings["entropy_before_clamped"] += 1

    if event.entropy_after < _ENTROPY_MIN or event.entropy_after > _ENTROPY_MAX:
        updates["entropy_after"] = min(
            max(event.entropy_after, _ENTROPY_MIN), _ENTROPY_MAX
        )
        warnings["entropy_after_clamped"] += 1

    if event.entropy_delta < _ENTROPY_DELTA_MIN or event.entropy_delta > _ENTROPY_DELTA_MAX:
        updates["entropy_delta"] = min(
            max(event.entropy_delta, _ENTROPY_DELTA_MIN), _ENTROPY_DELTA_MAX
        )
        warnings["entropy_delta_clamped"] += 1

    if event.file_size < 0:
        updates["file_size"] = 0
        warnings["file_size_clamped"] += 1

    if updates:
        return event.model_copy(update=updates)
    return event


def preprocess_events(
    events: Sequence[EventLike],
    *,
    burst_window_ms: float = DEFAULT_BURST_WINDOW_MS,
) -> PreprocessResult:
    """Sort, clamp, burst-dedupe and compute dt deterministically.

    - Sort key: `(ts, original_line_number)` ascending.
    - Burst dedupe: collapse consecutive identical `(op, src_path)` events
      within `burst_window_ms` of the last kept event.
    - `dt` is computed after dedupe: None for the first event, otherwise
      `ts - previous_kept_ts`.
    """
    if burst_window_ms < 0:
        raise ValueError("burst_window_ms must be >= 0")

    warnings = _empty_warnings()
    items: List[Tuple[Event, int]] = []
    for index, item in enumerate(events, start=1):
        if isinstance(item, ProcessedEvent):
            items.append((item.event, item.original_line_number))
        else:
            items.append((item, index))

    items.sort(key=lambda pair: (pair[0].ts, pair[1]))

    burst_window_s = burst_window_ms / 1000.0
    kept: List[Tuple[Event, int]] = []
    for event, line_no in items:
        cleaned = _clamp_event(event, warnings)
        if kept:
            prev, _prev_line = kept[-1]
            same_identity = cleaned.op == prev.op and cleaned.src_path == prev.src_path
            gap = cleaned.ts - prev.ts
            if same_identity and gap <= burst_window_s:
                warnings["burst_duplicates_dropped"] += 1
                continue
        kept.append((cleaned, line_no))

    processed: List[ProcessedEvent] = []
    previous_ts: Optional[float] = None
    for event, line_no in kept:
        if previous_ts is None:
            dt: Optional[float] = None
        else:
            dt = event.ts - previous_ts
            if dt < 0.0:
                warnings["negative_dt_clamped"] += 1
                dt = 0.0
        processed.append(
            ProcessedEvent(
                event=event,
                original_line_number=line_no,
                dt=dt,
            )
        )
        previous_ts = event.ts

    return PreprocessResult(events=tuple(processed), warnings=warnings)
