"""Fixed-length sliding windows over factorised token IDs.

Window contract (Phase 1 Step 2):
- length W events, stride S events
- final short window is padded with PAD ids and a boolean mask marks real events
- PAD positions are NEVER included in loss/scores (mask False)
- metadata carries run_id, start_ts, end_ts, label and frac_attack
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

import numpy as np

from ml_genai.labeling import label_window
from ml_genai.tokenizer import EncodedEvents, Tokenizer

DEFAULT_W = 32
DEFAULT_STRIDE = 8


@dataclass(frozen=True)
class WindowMetadata:
    run_id: str
    start_ts: float
    end_ts: float
    label: int
    frac_attack: float
    start_index: int
    end_index: int  # exclusive
    n_events: int


@dataclass(frozen=True)
class WindowBatch:
    tokens: np.ndarray  # (n_windows, W, n_fields), int64; pad_id at PAD positions
    mask: np.ndarray  # (n_windows, W), bool; True = real event, False = PAD
    metadata: Tuple[WindowMetadata, ...]
    field_names: Tuple[str, ...]
    W: int
    stride: int
    pad_id: int

    @property
    def lengths(self) -> np.ndarray:
        return self.mask.sum(axis=1).astype(np.int64)

    def masked_mean(self, per_position_scores: np.ndarray) -> np.ndarray:
        """Average per-window position scores, excluding PAD positions entirely."""
        scores = np.asarray(per_position_scores, dtype=np.float64)
        if scores.shape != self.mask.shape:
            raise ValueError(
                f"Expected per_position_scores shape {self.mask.shape}, got {scores.shape}"
            )
        lengths = self.lengths
        totals = (scores * self.mask).sum(axis=1)
        return np.divide(
            totals,
            lengths,
            out=np.zeros_like(totals, dtype=np.float64),
            where=lengths > 0,
        )


def make_windows(
    encoded: Union[EncodedEvents, np.ndarray],
    ts: Sequence[float],
    event_labels: Sequence[int],
    *,
    run_id: str,
    W: int = DEFAULT_W,
    stride: int = DEFAULT_STRIDE,
    pad_id: int = 0,
    field_names: Optional[Sequence[str]] = None,
) -> WindowBatch:
    """Slide windows over a run's encoded events and attach labels/metadata."""
    if W <= 0 or stride <= 0:
        raise ValueError("W and stride must be positive integers")

    if isinstance(encoded, EncodedEvents):
        ids = np.asarray(encoded.ids, dtype=np.int64)
        names = tuple(field_names) if field_names is not None else encoded.field_names
    else:
        ids = np.asarray(encoded, dtype=np.int64)
        if ids.ndim != 2:
            raise ValueError(f"Expected encoded IDs shape (n_events, n_fields), got {ids.shape}")
        names = (
            tuple(field_names)
            if field_names is not None
            else tuple(f"field_{i}" for i in range(ids.shape[1]))
        )

    if ids.ndim != 2 or ids.shape[1] == 0:
        raise ValueError(f"Expected encoded IDs shape (n_events, n_fields), got {ids.shape}")

    ts_arr = np.asarray(ts, dtype=np.float64)
    labels_arr = np.asarray(event_labels, dtype=np.int64)
    n_events, n_fields = ids.shape
    if ts_arr.shape != (n_events,):
        raise ValueError(f"ts length {ts_arr.shape} does not match events {n_events}")
    if labels_arr.shape != (n_events,):
        raise ValueError(
            f"event_labels length {labels_arr.shape} does not match events {n_events}"
        )
    if np.any((labels_arr != 0) & (labels_arr != 1)):
        raise ValueError("event_labels must contain only 0 or 1")

    if n_events == 0:
        return WindowBatch(
            tokens=np.zeros((0, W, n_fields), dtype=np.int64),
            mask=np.zeros((0, W), dtype=bool),
            metadata=(),
            field_names=names,
            W=W,
            stride=stride,
            pad_id=int(pad_id),
        )

    starts = list(range(0, n_events, stride))
    tokens = np.full((len(starts), W, n_fields), pad_id, dtype=np.int64)
    mask = np.zeros((len(starts), W), dtype=bool)
    metadata: List[WindowMetadata] = []

    for batch_index, start in enumerate(starts):
        end = min(start + W, n_events)
        length = end - start
        tokens[batch_index, :length, :] = ids[start:end, :]
        mask[batch_index, :length] = True

        window_label = label_window(labels_arr[start:end].tolist())
        metadata.append(
            WindowMetadata(
                run_id=run_id,
                start_ts=float(ts_arr[start]),
                end_ts=float(ts_arr[end - 1]),
                label=window_label.label,
                frac_attack=window_label.frac_attack,
                start_index=start,
                end_index=end,
                n_events=length,
            )
        )

    return WindowBatch(
        tokens=tokens,
        mask=mask,
        metadata=tuple(metadata),
        field_names=names,
        W=W,
        stride=stride,
        pad_id=int(pad_id),
    )


def make_windows_from_tokenizer(
    tokenizer: Tokenizer,
    events,
    ts: Sequence[float],
    event_labels: Sequence[int],
    *,
    run_id: str,
    W: Optional[int] = None,
    stride: Optional[int] = None,
    pad_id: Optional[int] = None,
) -> WindowBatch:
    """Convenience wrapper: encode events with fitted tokenizer, then window."""
    encoded = tokenizer.encode(events)
    window_cfg: Dict[str, int] = tokenizer.config.get("window", {})
    return make_windows(
        encoded,
        ts,
        event_labels,
        run_id=run_id,
        W=int(W if W is not None else window_cfg.get("W", DEFAULT_W)),
        stride=int(stride if stride is not None else window_cfg.get("stride", DEFAULT_STRIDE)),
        pad_id=int(pad_id if pad_id is not None else tokenizer.specials["PAD"]),
    )
