from pathlib import Path
import json

import pytest

from ml_genai.loader import (
    EVENT_COLUMNS,
    LoaderError,
    events_to_dataframe,
    load_all,
    load_all_dataframes,
    load_run,
    load_run_by_id,
    load_run_dataframe,
)


FIXTURES = Path(__file__).parent / "fixtures"


def test_load_mock_benign_run():
    events, meta = load_run(FIXTURES / "mock_benign_events.jsonl", FIXTURES / "mock_benign_meta.json")
    assert len(events) == 106
    assert meta is not None
    assert meta.run_id == "benign_zip_edit_mock_01"
    assert meta.label == "benign"
    assert meta.attack_start_ts is None


def test_load_mock_attack_run():
    events, meta = load_run(FIXTURES / "mock_attack_events.jsonl", FIXTURES / "mock_attack_meta.json")
    assert len(events) == 172
    assert meta is not None
    assert meta.label == "attack"
    assert meta.attack_start_ts is not None
    assert meta.variant == "fast_full_mock"


def test_load_all_returns_both_runs():
    runs = load_all(FIXTURES)
    assert set(runs.keys()) == {"benign_zip_edit_mock_01", "attack_fast_mock_01"}
    events, meta = runs["attack_fast_mock_01"]
    assert len(events) == 172
    assert meta.label == "attack"


def test_malformed_json_line_raises_clear_error(tmp_path: Path):
    p = tmp_path / "bad_events.jsonl"
    good = {
        "ts": 1.0, "run_id": "r1", "pid": 1, "ppid": 0, "proc_name": "p",
        "op": "CREATE", "src_path": "a.txt", "dst_path": "a.txt",
        "ext_before": ".txt", "ext_after": ".txt", "ext_changed": False,
        "file_size": 10, "entropy_before": 0.0, "entropy_after": 1.0,
        "entropy_delta": 1.0, "is_canary": False, "dir_depth": 0,
    }
    p.write_text(json.dumps(good) + "\n" + "{not json}\n", encoding="utf-8")
    with pytest.raises(LoaderError) as ei:
        load_run(p)
    msg = str(ei.value)
    assert "line 2" in msg
    assert "Malformed JSON" in msg


def test_schema_invalid_line_raises_clear_error(tmp_path: Path):
    p = tmp_path / "bad_events.jsonl"
    bad = {
        "ts": 1.0, "run_id": "r1", "pid": 1, "ppid": 0, "proc_name": "p",
        "op": "OPEN",  # invalid op
        "src_path": "a.txt", "dst_path": "a.txt",
        "ext_before": ".txt", "ext_after": ".txt", "ext_changed": False,
        "file_size": 10, "entropy_before": 0.0, "entropy_after": 1.0,
        "entropy_delta": 1.0, "is_canary": False, "dir_depth": 0,
    }
    p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
    with pytest.raises(LoaderError) as ei:
        load_run(p)
    msg = str(ei.value)
    assert "line 1" in msg
    assert "op" in msg


def test_missing_required_field_raises_clear_error(tmp_path: Path):
    p = tmp_path / "bad_events.jsonl"
    bad = {
        "ts": 1.0, "run_id": "r1", "pid": 1, "ppid": 0, "proc_name": "p",
        "op": "CREATE", "src_path": "a.txt", "dst_path": "a.txt",
        "ext_before": ".txt", "ext_after": ".txt", "ext_changed": False,
        # file_size missing
        "entropy_before": 0.0, "entropy_after": 1.0,
        "entropy_delta": 1.0, "is_canary": False, "dir_depth": 0,
    }
    p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
    with pytest.raises(LoaderError) as ei:
        load_run(p)
    assert "file_size" in str(ei.value)


def test_run_id_mismatch_between_meta_and_events_raises(tmp_path: Path):
    events = tmp_path / "r1_events.jsonl"
    meta = tmp_path / "r1_meta.json"
    row = {
        "ts": 1.0, "run_id": "OTHER", "pid": 1, "ppid": 0, "proc_name": "p",
        "op": "CREATE", "src_path": "a.txt", "dst_path": "a.txt",
        "ext_before": ".txt", "ext_after": ".txt", "ext_changed": False,
        "file_size": 10, "entropy_before": 0.0, "entropy_after": 1.0,
        "entropy_delta": 1.0, "is_canary": False, "dir_depth": 0,
    }
    events.write_text(json.dumps(row) + "\n", encoding="utf-8")
    meta.write_text(json.dumps({"run_id": "r1", "label": "benign"}), encoding="utf-8")
    with pytest.raises(LoaderError) as ei:
        load_run(events, meta)
    assert "run_id mismatch" in str(ei.value)


def test_dataframe_loader_contract_is_consistent():
    df, meta = load_run_by_id("attack_fast_mock_01", FIXTURES)
    assert meta.run_id == "attack_fast_mock_01"
    assert list(df.columns) == list(EVENT_COLUMNS)
    assert len(df) == 172
    assert df.iloc[0]["run_id"] == "attack_fast_mock_01"

    df2, meta2 = load_run_dataframe(
        FIXTURES / "mock_benign_events.jsonl", FIXTURES / "mock_benign_meta.json"
    )
    assert meta2 is not None
    assert meta2.run_id == "benign_zip_edit_mock_01"
    assert len(df2) == 106

    all_frames = load_all_dataframes(FIXTURES)
    assert set(all_frames) == {"benign_zip_edit_mock_01", "attack_fast_mock_01"}
    assert all(list(frame.columns) == list(EVENT_COLUMNS) for frame in all_frames.values())

    events, meta3 = load_run(
        FIXTURES / "mock_attack_events.jsonl", FIXTURES / "mock_attack_meta.json"
    )
    assert meta3 is not None
    assert events_to_dataframe(events).equals(all_frames["attack_fast_mock_01"])
