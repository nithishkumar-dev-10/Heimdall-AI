"""Load and validate telemetry JSONL/meta files.

All event lines are validated with the Pydantic Event schema; bad lines raise
clear errors including file path and line number.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import pandas as pd
from pydantic import ValidationError

from ml_genai.schema import Event, RunMeta

EVENT_COLUMNS: Tuple[str, ...] = tuple(Event.model_fields.keys())


class LoaderError(ValueError):
    """Raised when an event/meta file cannot be loaded or validated."""


def _format_validation_error(err: ValidationError, path: Path, line_no: int) -> str:
    parts = []
    for e in err.errors():
        loc = ".".join(str(x) for x in e.get("loc", []))
        parts.append(f"{loc}: {e.get('msg')} ({e.get('type')})")
    detail = "; ".join(parts) if parts else str(err)
    return f"Invalid event in {path} line {line_no}: {detail}"


def load_meta(meta_path: str | Path) -> RunMeta:
    """Load and validate a run meta JSON file."""
    path = Path(meta_path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise LoaderError(f"Meta file not found: {path}") from e
    except json.JSONDecodeError as e:
        raise LoaderError(f"Invalid JSON in meta file {path}: {e}") from e
    try:
        return RunMeta.model_validate(raw)
    except ValidationError as e:
        raise LoaderError(f"Invalid meta in {path}: {e}") from e


def load_run(events_path: str | Path, meta_path: Optional[str | Path] = None) -> Tuple[List[Event], Optional[RunMeta]]:
    """Load one run's events (JSONL) and optional meta.

    Returns (events, meta). Raises LoaderError on malformed JSON or schema errors.
    """
    epath = Path(events_path)
    if not epath.exists():
        raise LoaderError(f"Events file not found: {epath}")

    events: List[Event] = []
    with epath.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue  # ignore empty lines
            try:
                raw = json.loads(stripped)
            except json.JSONDecodeError as e:
                raise LoaderError(f"Malformed JSON in {epath} line {line_no}: {e}") from e
            try:
                events.append(Event.model_validate(raw))
            except ValidationError as e:
                raise LoaderError(_format_validation_error(e, epath, line_no)) from e

    meta = load_meta(meta_path) if meta_path is not None else None
    if meta is not None:
        # sanity check: run_id consistency (warn-worthy but make it explicit)
        mismatched = [i for i, ev in enumerate(events) if ev.run_id != meta.run_id]
        if mismatched:
            raise LoaderError(
                f"run_id mismatch in {epath}: meta.run_id={meta.run_id!r} but "
                f"{len(mismatched)} event(s) have different run_id (first at line {mismatched[0]+1})"
            )
    return events, meta


def load_all(data_dir: str | Path) -> Dict[str, Tuple[List[Event], RunMeta]]:
    """Load all runs from a directory.

    Expects pairs matching *_events.jsonl and *_meta.json.
    Keys the returned dict by meta.run_id (the canonical run id).
    """
    d = Path(data_dir)
    if not d.exists():
        raise LoaderError(f"Data directory not found: {d}")

    events_files = sorted(d.glob("*_events.jsonl"))
    if not events_files:
        return {}

    runs: Dict[str, Tuple[List[Event], RunMeta]] = {}
    for ef in events_files:
        prefix = ef.name[: -len("_events.jsonl")]
        mf = d / f"{prefix}_meta.json"
        if not mf.exists():
            raise LoaderError(f"Missing meta file for events {ef.name}: expected {mf.name}")
        events, meta = load_run(ef, mf)
        assert meta is not None
        run_id = meta.run_id
        # UNVERIFIED: file prefix may differ from meta.run_id in mock/manual fixtures; key by meta.run_id.
        if run_id in runs:
            raise LoaderError(f"Duplicate run_id {run_id!r} while loading {d}")
        runs[run_id] = (events, meta)
    return runs


def events_to_dataframe(events: Sequence[Event]) -> pd.DataFrame:
    """Convert validated Event models to the analysis-facing DataFrame contract.

    Phase 1 keeps the validated list API (used by loader/labeling tests and
    Pydantic-based callers) and exposes this single conversion point so every
    downstream module sees the same stable column order.
    """
    rows = [ev.model_dump() for ev in events]
    return pd.DataFrame(rows, columns=list(EVENT_COLUMNS))


def load_run_dataframe(
    events_path: str | Path, meta_path: Optional[str | Path] = None
) -> Tuple[pd.DataFrame, Optional[RunMeta]]:
    """Validate a run from files and return (events DataFrame, meta)."""
    events, meta = load_run(events_path, meta_path)
    return events_to_dataframe(events), meta


def load_run_by_id(run_id: str, data_dir: str | Path) -> Tuple[pd.DataFrame, RunMeta]:
    """Return one validated run's (events DataFrame, meta), keyed by meta.run_id."""
    runs = load_all(data_dir)
    if run_id not in runs:
        raise LoaderError(f"Run {run_id!r} not found in {Path(data_dir)}")
    events, meta = runs[run_id]
    assert meta is not None
    return events_to_dataframe(events), meta


def load_all_dataframes(data_dir: str | Path) -> Dict[str, pd.DataFrame]:
    """Return {meta.run_id: events DataFrame} for every run in data_dir."""
    runs = load_all(data_dir)
    return {
        run_id: events_to_dataframe(events)
        for run_id, (events, _meta) in runs.items()
    }
