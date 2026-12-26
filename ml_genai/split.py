"""Strict run-level split with final-test isolation.

Policy follows docs/AI_BUILD_PLAN.md section 5:
- held-out runs (`meta.is_held_out == True`) -> final test only
- remaining benign runs -> deterministic train/val split by run_id (never event-level)
- remaining attack runs -> train
`data/splits.json` stores a direct run_id -> split mapping.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from ml_genai.schema import RunMeta

ALLOWED_SPLITS: Tuple[str, ...] = ("train", "val", "test")
DEFAULT_SPLITS_PATH = Path(__file__).resolve().parent.parent / "data" / "splits.json"
DEFAULT_VAL_FRACTION = 0.2


class SplitError(ValueError):
    """Raised when a run-level split or leakage check fails."""


def _coerce_meta(value: Any) -> RunMeta:
    if isinstance(value, RunMeta):
        return value
    if isinstance(value, Mapping):
        if "meta" in value:
            return _coerce_meta(value["meta"])
        return RunMeta.model_validate(dict(value))
    if isinstance(value, tuple) and len(value) >= 2:
        return _coerce_meta(value[1])
    if hasattr(value, "meta"):
        return _coerce_meta(value.meta)
    raise SplitError(f"Cannot extract RunMeta from {type(value).__name__}")


def _collect_metas(
    runs: Union[Mapping[str, Any], Iterable[Any]],
) -> List[RunMeta]:
    if isinstance(runs, Mapping):
        items = list(runs.items())
        result: List[RunMeta] = []
        for key, value in items:
            meta = _coerce_meta(value)
            if str(key) != meta.run_id:
                raise SplitError(
                    f"Mapping key {key!r} does not match meta.run_id {meta.run_id!r}"
                )
            result.append(meta)
    else:
        result = [_coerce_meta(item) for item in runs]

    seen: Set[str] = set()
    for meta in result:
        if meta.run_id in seen:
            raise SplitError(f"Duplicate run_id in split input: {meta.run_id!r}")
        seen.add(meta.run_id)
    return result


def split_runs(
    runs: Union[Mapping[str, Any], Iterable[Any]],
    *,
    seed: int = 42,
    val_fraction: float = DEFAULT_VAL_FRACTION,
) -> Dict[str, str]:
    """Assign every run_id to exactly one split and return a sorted mapping.

    Held-out runs always go to `test`. Remaining attack runs go to `train`.
    Remaining benign runs are shuffled deterministically by sorted run_id and a
    fixed seed; when >=2 benign runs exist at least one is reserved for `val`
    and at least one stays in `train`.
    """
    if not 0.0 <= val_fraction < 1.0:
        raise SplitError(f"val_fraction must be in [0, 1), got {val_fraction}")

    metas = _collect_metas(runs)
    splits: Dict[str, str] = {}
    benign_remaining: List[str] = []
    attack_remaining: List[str] = []

    for meta in sorted(metas, key=lambda m: m.run_id):
        if meta.is_held_out:
            splits[meta.run_id] = "test"
        elif meta.label == "benign":
            benign_remaining.append(meta.run_id)
        elif meta.label == "attack":
            attack_remaining.append(meta.run_id)
        else:
            raise SplitError(f"Unknown run label: {meta.label!r}")

    for run_id in attack_remaining:
        splits[run_id] = "train"

    rng = random.Random(seed)
    ordered_benign = sorted(benign_remaining)
    rng.shuffle(ordered_benign)
    n_benign = len(ordered_benign)
    if n_benign >= 2 and val_fraction > 0.0:
        n_val = int(round(n_benign * val_fraction))
        n_val = max(1, min(n_benign - 1, n_val))
    else:
        n_val = 0
    val_ids = set(ordered_benign[:n_val])
    for run_id in ordered_benign:
        splits[run_id] = "val" if run_id in val_ids else "train"

    check_no_leakage(splits)
    return dict(sorted(splits.items()))


def split_members(splits: Mapping[str, str]) -> Dict[str, Set[str]]:
    """Return {split: set(run_id)} after validating split names and duplicates."""
    check_no_leakage(splits)
    members: Dict[str, Set[str]] = {name: set() for name in ALLOWED_SPLITS}
    for run_id, split in splits.items():
        members[split].add(run_id)
    return members


def check_no_leakage(assignments: Union[Mapping[str, str], Iterable[Tuple[str, str]]]) -> None:
    """Raise SplitError if any run_id appears in more than one split.

    Accepts either a mapping (naturally unique keys) or a sequence of
    (run_id, split) assignments, which makes duplicate-assignment leakage
    detectable in tests and callers.
    """
    if isinstance(assignments, Mapping):
        iterable = assignments.items()
    else:
        iterable = assignments

    seen: Dict[str, str] = {}
    for run_id, split in iterable:
        if split not in ALLOWED_SPLITS:
            raise SplitError(f"Invalid split {split!r} for run_id {run_id!r}")
        if run_id in seen and seen[run_id] != split:
            raise SplitError(
                f"Leakage: run_id {run_id!r} appears in both {seen[run_id]!r} and {split!r}"
            )
        seen[run_id] = split


def write_splits(
    splits: Mapping[str, str], path: str | Path = DEFAULT_SPLITS_PATH
) -> Path:
    """Validate and write direct run_id -> split JSON (deterministic sorted keys)."""
    check_no_leakage(splits)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(dict(sorted(splits.items())), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def load_splits(path: str | Path = DEFAULT_SPLITS_PATH) -> Dict[str, str]:
    path = Path(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise SplitError(f"splits JSON must be a mapping: {path}")
    splits = {str(k): str(v) for k, v in payload.items()}
    check_no_leakage(splits)
    return dict(sorted(splits.items()))
