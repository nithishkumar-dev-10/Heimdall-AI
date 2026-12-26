from __future__ import annotations

import json
from pathlib import Path

import pytest

from ml_genai.schema import RunMeta
from ml_genai.split import (
    ALLOWED_SPLITS,
    SplitError,
    check_no_leakage,
    load_splits,
    split_members,
    split_runs,
    write_splits,
)


def make_meta(run_id: str, label: str = "benign", held_out: bool = False) -> RunMeta:
    return RunMeta(
        run_id=run_id,
        label=label,  # type: ignore[arg-type]
        variant="test",
        attack_start_ts=10.0 if label == "attack" else None,
        is_held_out=held_out,
    )


def test_held_out_runs_go_to_test_only_and_attacks_to_train():
    metas = [
        make_meta("b1"),
        make_meta("b2"),
        make_meta("b3"),
        make_meta("a1", "attack"),
        make_meta("a2", "attack"),
        make_meta("held_b", "benign", held_out=True),
        make_meta("held_a", "attack", held_out=True),
    ]
    splits = split_runs(metas, seed=42)

    assert set(splits) == {m.run_id for m in metas}
    assert splits["held_b"] == "test"
    assert splits["held_a"] == "test"
    assert splits["a1"] == "train"
    assert splits["a2"] == "train"
    assert sum(1 for rid in ("b1", "b2", "b3") if splits[rid] == "val") == 1
    assert sum(1 for rid in ("b1", "b2", "b3") if splits[rid] == "train") == 2
    for run_id, split in splits.items():
        assert split in ALLOWED_SPLITS
        if run_id not in ("held_b", "held_a"):
            assert split != "test"


def test_zero_run_id_overlap_across_splits():
    metas = [
        make_meta(f"b{i}") for i in range(6)
    ] + [
        make_meta(f"a{i}", "attack") for i in range(3)
    ] + [
        make_meta("h1", "benign", held_out=True),
        make_meta("h2", "attack", held_out=True),
    ]
    splits = split_runs(metas, seed=123)
    members = split_members(splits)

    assert set(members) == {"train", "val", "test"}
    all_ids = set().union(*members.values())
    assert all_ids == {m.run_id for m in metas}
    assert members["test"] == {"h1", "h2"}
    assert members["train"] & members["val"] == set()
    assert members["train"] & members["test"] == set()
    assert members["val"] & members["test"] == set()
    assert sum(len(v) for v in members.values()) == len(metas)


def test_split_is_deterministic_and_input_order_independent():
    metas = [make_meta("b1"), make_meta("b2"), make_meta("b3"), make_meta("a1", "attack")]
    mapping = {m.run_id: m for m in metas}
    first = split_runs(metas, seed=7)
    second = split_runs(list(reversed(metas)), seed=7)
    third = split_runs(mapping, seed=7)
    assert first == second == third
    assert list(first) == sorted(first)


def test_single_benign_and_attack_stay_in_train():
    metas = [make_meta("b1"), make_meta("a1", "attack")]
    splits = split_runs(metas)
    assert splits == {"a1": "train", "b1": "train"}


def test_duplicate_run_ids_or_key_mismatch_raise():
    with pytest.raises(SplitError, match="Duplicate run_id"):
        split_runs([make_meta("b1"), make_meta("b1")])

    with pytest.raises(SplitError, match="does not match"):
        split_runs({"wrong": make_meta("b1")})


def test_leakage_check_detects_same_run_id_in_two_splits():
    check_no_leakage([("r1", "train"), ("r2", "val"), ("r3", "test")])
    with pytest.raises(SplitError, match="Leakage"):
        check_no_leakage([("r1", "train"), ("r2", "val"), ("r1", "val")])
    with pytest.raises(SplitError, match="Invalid split"):
        check_no_leakage({"r1": "dev"})


def test_write_and_load_splits(tmp_path: Path):
    splits = {"b1": "train", "b2": "val", "a1": "train", "h1": "test"}
    path = tmp_path / "data" / "splits.json"
    returned = write_splits(splits, path)

    assert returned == path
    assert path.is_file()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw == dict(sorted(splits.items()))
    assert list(raw) == sorted(raw)
    assert load_splits(path) == dict(sorted(splits.items()))

    with pytest.raises(SplitError):
        write_splits({"r1": "bogus"}, tmp_path / "bad.json")
