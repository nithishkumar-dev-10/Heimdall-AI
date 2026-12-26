from __future__ import annotations

import numpy as np
import pytest

from ml_genai.tokenizer import DEFAULT_CONFIG_PATH, EncodedEvents, Tokenizer
from ml_genai.windows import make_windows, make_windows_from_tokenizer


def test_sliding_windows_pad_mask_and_metadata():
    ids = np.array(
        [
            [3, 4, 5],
            [6, 7, 8],
            [9, 10, 11],
            [12, 13, 14],
            [15, 16, 17],
            [18, 19, 20],
        ],
        dtype=np.int64,
    )
    encoded = EncodedEvents(
        field_names=("op", "size_b", "dt_b"),
        ids=ids,
        unk_rate=0.0,
        unk_counts={"op": 0, "size_b": 0, "dt_b": 0},
        unk_rates_by_field={"op": 0.0, "size_b": 0.0, "dt_b": 0.0},
    )
    ts = [10.0, 11.0, 12.0, 13.0, 14.0, 15.0]
    labels = [0, 0, 1, 1, 0, 1]

    batch = make_windows(
        encoded,
        ts,
        labels,
        run_id="run_01",
        W=4,
        stride=2,
    )

    assert batch.tokens.shape == (3, 4, 3)
    assert batch.mask.shape == (3, 4)
    assert batch.tokens.dtype == np.int64
    assert batch.mask.dtype == bool
    assert batch.field_names == ("op", "size_b", "dt_b")
    assert batch.lengths.tolist() == [4, 4, 2]

    # Window 0: full, window 1: full, window 2: short (padded by PAD=0).
    assert np.array_equal(batch.tokens[0], ids[0:4])
    assert np.array_equal(batch.tokens[1], ids[2:6])
    assert np.array_equal(batch.tokens[2, :2], ids[4:6])
    assert np.all(batch.tokens[2, 2:, :] == 0)
    assert batch.mask[2].tolist() == [True, True, False, False]
    assert np.all(batch.tokens[~batch.mask] == 0)

    assert [m.run_id for m in batch.metadata] == ["run_01"] * 3
    assert [m.start_ts for m in batch.metadata] == [10.0, 12.0, 14.0]
    assert [m.end_ts for m in batch.metadata] == [13.0, 15.0, 15.0]
    assert [m.label for m in batch.metadata] == [1, 1, 1]
    assert [m.frac_attack for m in batch.metadata] == pytest.approx([0.5, 0.75, 0.5])
    assert [(m.start_index, m.end_index, m.n_events) for m in batch.metadata] == [
        (0, 4, 4),
        (2, 6, 4),
        (4, 6, 2),
    ]


def test_pad_positions_are_excluded_from_masked_mean_loss():
    ids = np.arange(18, dtype=np.int64).reshape(6, 3)
    batch = make_windows(
        ids,
        [1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
        [0, 0, 0, 0, 0, 0],
        run_id="r",
        W=4,
        stride=2,
    )
    # Put huge loss values on PAD positions: they must not affect the mean.
    per_position_loss = np.array(
        [
            [1.0, 2.0, 3.0, 4.0],
            [1.0, 2.0, 3.0, 4.0],
            [1.0, 2.0, 1e9, 1e9],
        ],
        dtype=np.float64,
    )
    assert np.allclose(batch.masked_mean(per_position_loss), [2.5, 2.5, 1.5])


def test_benign_window_metadata():
    ids = np.zeros((3, 2), dtype=np.int64)
    batch = make_windows(
        ids,
        [100.0, 101.0, 102.0],
        [0, 0, 0],
        run_id="benign_1",
        W=8,
        stride=4,
    )
    assert batch.tokens.shape == (1, 8, 2)
    assert batch.lengths.tolist() == [3]
    meta = batch.metadata[0]
    assert meta.run_id == "benign_1"
    assert meta.start_ts == 100.0
    assert meta.end_ts == 102.0
    assert meta.label == 0
    assert meta.frac_attack == 0.0
    assert batch.mask[0].tolist() == [True, True, True] + [False] * 5


def test_empty_run_produces_empty_window_batch():
    batch = make_windows(
        np.empty((0, 3), dtype=np.int64),
        [],
        [],
        run_id="empty",
        W=4,
        stride=2,
    )
    assert batch.tokens.shape == (0, 4, 3)
    assert batch.mask.shape == (0, 4)
    assert batch.metadata == ()


def test_windows_validates_inputs():
    ids = np.zeros((3, 2), dtype=np.int64)
    with pytest.raises(ValueError, match="ts length"):
        make_windows(ids, [1.0, 2.0], [0, 0, 0], run_id="r", W=4, stride=2)
    with pytest.raises(ValueError, match="event_labels length"):
        make_windows(ids, [1.0, 2.0, 3.0], [0, 0], run_id="r", W=4, stride=2)
    with pytest.raises(ValueError, match="only 0 or 1"):
        make_windows(ids, [1.0, 2.0, 3.0], [0, 1, 2], run_id="r", W=4, stride=2)
    with pytest.raises(ValueError, match="positive"):
        make_windows(ids, [1.0, 2.0, 3.0], [0, 0, 0], run_id="r", W=0, stride=2)
    with pytest.raises(ValueError, match="positive"):
        make_windows(ids, [1.0, 2.0, 3.0], [0, 0, 0], run_id="r", W=4, stride=0)


def test_make_windows_from_tokenizer_uses_config_window():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    events = []
    for i in range(5):
        events.append(
            {
                "ts": 1.0 + i,
                "run_id": "r",
                "pid": 1,
                "ppid": 0,
                "proc_name": "p.exe",
                "op": "CREATE" if i == 0 else "MODIFY",
                "src_path": "C:/sandbox/a.txt",
                "dst_path": "C:/sandbox/a.txt",
                "ext_before": ".txt",
                "ext_after": ".txt",
                "ext_changed": False,
                "file_size": 10 + i,
                "entropy_before": 0.0,
                "entropy_after": 1.0,
                "entropy_delta": 1.0,
                "is_canary": False,
                "dir_depth": 1,
            }
        )
    from ml_genai.schema import Event

    typed_events = [Event(**e) for e in events]
    tok.fit(typed_events)
    batch = make_windows_from_tokenizer(
        tok,
        typed_events,
        [float(e.ts) for e in typed_events],
        [0, 0, 0, 0, 1],
        run_id="r",
    )
    assert batch.tokens.shape == (1, 32, 7)
    assert batch.lengths.tolist() == [5]
    assert batch.metadata[0].label == 1
    assert batch.metadata[0].frac_attack == pytest.approx(0.2)
    assert np.all(batch.tokens[0, 5:, :] == tok.specials["PAD"])
