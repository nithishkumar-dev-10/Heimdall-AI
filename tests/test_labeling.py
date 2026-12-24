from pathlib import Path

import pytest

from ml_genai.labeling import label_event, label_events, label_window, label_windows
from ml_genai.loader import load_run
from ml_genai.schema import Event, RunMeta


FIXTURES = Path(__file__).parent / "fixtures"


def _event(ts: float, run_id: str = "r1", **overrides) -> Event:
    base = dict(
        ts=ts,
        run_id=run_id,
        pid=1,
        ppid=0,
        proc_name="python.exe",
        op="MODIFY",
        src_path="Docs/a.txt",
        dst_path="Docs/a.txt",
        ext_before=".txt",
        ext_after=".txt",
        ext_changed=False,
        file_size=100,
        entropy_before=3.0,
        entropy_after=3.1,
        entropy_delta=0.1,
        is_canary=False,
        dir_depth=1,
    )
    base.update(overrides)
    return Event(**base)


def test_benign_run_events_all_labeled_zero():
    events, meta = load_run(FIXTURES / "mock_benign_events.jsonl", FIXTURES / "mock_benign_meta.json")
    assert meta is not None
    labeled = label_events(events, meta)
    assert len(labeled) == len(events)
    assert all(le.label == 0 for le in labeled)


def test_attack_events_before_attack_start_are_zero():
    events, meta = load_run(FIXTURES / "mock_attack_events.jsonl", FIXTURES / "mock_attack_meta.json")
    assert meta is not None
    assert meta.attack_start_ts is not None
    labeled = label_events(events, meta)
    before = [le for le in labeled if le.event.ts < meta.attack_start_ts]
    after = [le for le in labeled if le.event.ts >= meta.attack_start_ts]
    assert len(before) > 0, "fixture should include pre-attack events"
    assert len(after) > 0, "fixture should include post-attack events"
    assert all(le.label == 0 for le in before)
    assert all(le.label == 1 for le in after)


def test_label_event_boundary_at_attack_start_is_attack():
    meta = RunMeta(run_id="r1", label="attack", variant="fast_full", attack_start_ts=100.0)
    assert label_event(_event(99.999999, "r1"), meta) == 0
    assert label_event(_event(100.0, "r1"), meta) == 1
    assert label_event(_event(100.000001, "r1"), meta) == 1


def test_attack_run_missing_attack_start_ts_raises():
    meta = RunMeta(run_id="r1", label="attack", variant="fast_full", attack_start_ts=None)
    with pytest.raises(ValueError) as ei:
        label_event(_event(1.0, "r1"), meta)
    assert "missing attack_start_ts" in str(ei.value)


def test_run_id_mismatch_raises():
    meta = RunMeta(run_id="r1", label="benign")
    with pytest.raises(ValueError) as ei:
        label_event(_event(1.0, run_id="OTHER"), meta)
    assert "run_id mismatch" in str(ei.value)


def test_window_label_all_benign():
    w = label_window([0, 0, 0, 0])
    assert w.label == 0
    assert w.frac_attack == 0.0
    assert w.n_attack == 0
    assert w.n_events == 4


def test_window_label_all_attack():
    w = label_window([1, 1, 1])
    assert w.label == 1
    assert w.frac_attack == 1.0
    assert w.n_attack == 3


def test_window_label_mixed():
    w = label_window([0, 1, 0, 1, 0])
    assert w.label == 1
    assert w.frac_attack == pytest.approx(0.4)
    assert w.n_attack == 2
    assert w.n_events == 5


def test_window_label_empty_raises():
    with pytest.raises(ValueError):
        label_window([])


def test_window_label_invalid_value_raises():
    with pytest.raises(ValueError):
        label_window([0, 1, 2])


def test_label_windows_batch():
    out = label_windows([[0, 0], [0, 1, 1], [1]])
    assert [w.label for w in out] == [0, 1, 1]
    assert out[1].frac_attack == pytest.approx(2 / 3)
