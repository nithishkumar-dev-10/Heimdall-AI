from __future__ import annotations

import json
from pathlib import Path

import pytest

from ml_genai.preprocess import ProcessedEvent, preprocess_events
from ml_genai.schema import Event
from ml_genai.tokenizer import (
    DEFAULT_CONFIG_PATH,
    FIELD_NAMES,
    Tokenizer,
    TokenizerError,
    TokenizerHashError,
)


def make_event(**overrides) -> Event:
    data = {
        "ts": 1.0,
        "run_id": "r1",
        "pid": 100,
        "ppid": 10,
        "proc_name": "proc.exe",
        "op": "MODIFY",
        "src_path": "C:/sandbox/a.txt",
        "dst_path": "C:/sandbox/a.txt",
        "ext_before": ".txt",
        "ext_after": ".txt",
        "ext_changed": False,
        "file_size": 10,
        "entropy_before": 1.0,
        "entropy_after": 1.0,
        "entropy_delta": 0.0,
        "is_canary": False,
        "dir_depth": 1,
    }
    data.update(overrides)
    return Event(**data)


def make_processed(dt=0.05, **overrides) -> ProcessedEvent:
    ev = make_event(**overrides)
    return ProcessedEvent(event=ev, original_line_number=1, dt=dt)


def test_config_freezes_special_tokens_and_window():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    assert tok.specials == {"PAD": 0, "UNK": 1, "BOS": 2}
    assert tok.config["window"] == {"W": 32, "stride": 8}
    assert tok.config["burst_dedupe_ms"] == 50
    assert tuple(spec["name"] for spec in tok.config["fields"]) == FIELD_NAMES


def test_preprocess_sorts_dedupes_dt_and_is_idempotent():
    a = make_event(ts=2.0, op="CREATE", src_path="b")
    b = make_event(ts=1.0, op="CREATE", src_path="a")
    c = make_event(ts=1.005, op="CREATE", src_path="a")  # duplicate burst within 50ms
    d = make_event(ts=1.06, op="CREATE", src_path="a")  # 60ms after b: kept

    first = preprocess_events([a, b, c, d])
    assert [p.event.ts for p in first.events] == [1.0, 1.06, 2.0]
    assert [p.original_line_number for p in first.events] == [2, 4, 1]
    assert [p.dt for p in first.events] == [None, pytest.approx(0.06), pytest.approx(0.94)]
    assert first.warnings["burst_duplicates_dropped"] == 1

    second = preprocess_events(first.events)
    assert second.events == first.events
    assert second.warnings["burst_duplicates_dropped"] == 0
    assert all(v == 0 for v in second.warnings.values())


def test_preprocess_clamps_out_of_range_with_warning_counters():
    base = make_event()
    bad = Event.model_construct(
        **{
            **base.model_dump(),
            "entropy_before": -2.0,
            "entropy_after": 9.0,
            "entropy_delta": 20.0,
            "file_size": -5,
        }
    )
    result = preprocess_events([bad])
    cleaned = result.events[0].event
    assert cleaned.entropy_before == 0.0
    assert cleaned.entropy_after == 8.0
    assert cleaned.entropy_delta == 8.0
    assert cleaned.file_size == 0
    assert result.warnings["entropy_before_clamped"] == 1
    assert result.warnings["entropy_after_clamped"] == 1
    assert result.warnings["entropy_delta_clamped"] == 1
    assert result.warnings["file_size_clamped"] == 1


def test_size_bucket_boundaries():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    cases = [
        (0, "0"),
        (1, "<1KB"),
        (1023, "<1KB"),
        (1024, "<10KB"),
        (10239, "<10KB"),
        (10240, "<100KB"),
        (102399, "<100KB"),
        (102400, "<1MB"),
        (1048575, "<1MB"),
        (1048576, ">=1MB"),
    ]
    for size, expected in cases:
        assert tok.bucket_event(make_event(file_size=size))["size_b"] == expected


def test_entropy_bucket_boundaries():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    after_cases = [
        (0.0, "<4"),
        (3.999, "<4"),
        (4.0, "4-6"),
        (5.999, "4-6"),
        (6.0, "6-7.5"),
        (7.499, "6-7.5"),
        (7.5, ">=7.5"),
        (8.0, ">=7.5"),
    ]
    for value, expected in after_cases:
        assert tok.bucket_event(make_event(entropy_after=value))["ent_after_b"] == expected

    delta_cases = [
        (-0.5001, "<=-0.5"),
        (-0.5, "<=-0.5"),
        (-0.4999, "-0.5..0.5"),
        (0.4999, "-0.5..0.5"),
        (0.5, "0.5..2"),
        (1.999, "0.5..2"),
        (2.0, ">=2"),
    ]
    for value, expected in delta_cases:
        assert tok.bucket_event(make_event(entropy_delta=value))["ent_delta_b"] == expected


def test_dt_bucket_boundaries():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    cases = [
        (None, "first"),
        (0.0, "<10ms"),
        (0.0099, "<10ms"),
        (0.01, "<100ms"),
        (0.0999, "<100ms"),
        (0.1, "<1s"),
        (0.999, "<1s"),
        (1.0, ">=1s"),
    ]
    for value, expected in cases:
        assert tok.bucket_event(make_event(), dt=value)["dt_b"] == expected


def test_delete_maps_entropy_buckets_to_na():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    ev = make_event(op="DELETE", entropy_after=7.0, entropy_delta=1.0)
    buckets = tok.bucket_event(ev, dt=0.03)
    assert buckets["op"] == "DELETE"
    assert buckets["ent_after_b"] == "na"
    assert buckets["ent_delta_b"] == "na"


def test_ext_class_buckets():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    assert tok.bucket_event(make_event(ext_before=".txt", ext_after=".txt"))["ext_class"] == "same"
    assert tok.bucket_event(make_event(ext_before="", ext_after=""))["ext_class"] == "none"
    for ext in (".locked", ".enc", ".cry"):
        ev = make_event(
            op="RENAME",
            ext_before=".txt",
            ext_after=ext,
            ext_changed=True,
        )
        assert tok.bucket_event(ev)["ext_class"] == "to_suspicious"
    changed = make_event(
        op="RENAME", ext_before=".txt", ext_after=".bak", ext_changed=True
    )
    assert tok.bucket_event(changed)["ext_class"] == "other_change"


def test_encode_decode_round_trip_including_delete_na():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    events = [
        make_event(ts=1.0, op="CREATE", file_size=10, is_canary=False),
        make_event(
            ts=2.0,
            op="MODIFY",
            file_size=2000,
            entropy_after=5.0,
            entropy_delta=1.0,
            is_canary=True,
        ),
        make_event(
            ts=3.0,
            op="RENAME",
            ext_before=".txt",
            ext_after=".locked",
            ext_changed=True,
            file_size=20000,
            entropy_after=6.5,
            entropy_delta=0.1,
        ),
        make_event(ts=4.0, op="DELETE", file_size=0, entropy_after=7.6, entropy_delta=2.5),
    ]
    processed = preprocess_events(events).events
    tok.fit(processed)
    encoded = tok.encode(processed)
    assert encoded.ids.shape == (4, len(FIELD_NAMES))
    assert encoded.unk_rate == 0.0
    assert all(v == 0 for v in encoded.unk_counts.values())

    decoded = tok.decode(encoded.ids)
    expected = [tok.bucket_event(item.event, item.dt) for item in processed]
    assert decoded == expected
    assert decoded[3]["op"] == "DELETE"
    assert decoded[3]["ent_after_b"] == "na"
    assert decoded[3]["ent_delta_b"] == "na"
    assert decoded[0]["dt_b"] == "first"
    assert decoded[1]["dt_b"] == ">=1s"


def test_unk_rate_and_decode_for_unseen_categories():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    train = preprocess_events([make_event(ts=1.0, op="CREATE", src_path="only.txt")]).events
    tok.fit(train)
    # Opposite-class unseen buckets: DELETE and na/empty ext are absent from train.
    unseen = preprocess_events(
        [
            make_event(
                ts=5.0,
                op="DELETE",
                src_path="gone.txt",
                ext_before="",
                ext_after="",
                file_size=10,
                entropy_after=0.0,
                entropy_delta=0.0,
            )
        ]
    ).events
    encoded = tok.encode(unseen)
    assert encoded.unk_counts["op"] == 1
    assert encoded.unk_counts["ext_class"] == 1
    assert encoded.unk_counts["ent_after_b"] == 1
    assert encoded.unk_counts["ent_delta_b"] == 1
    assert encoded.unk_rate == pytest.approx(4 / len(FIELD_NAMES))
    assert encoded.unk_rates_by_field["op"] == pytest.approx(1.0)
    decoded = tok.decode(encoded.ids)
    assert decoded[0]["op"] == "UNK"
    assert decoded[0]["ent_after_b"] == "UNK"


def test_save_load_round_trip_and_hash_mismatch(tmp_path: Path):
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    events = preprocess_events(
        [make_event(ts=1.0, op="CREATE"), make_event(ts=2.0, op="DELETE")]
    ).events
    tok.fit(events)
    artifact = tmp_path / "artifacts" / "tokenizer.json"
    version_hash = tok.save(artifact)
    assert artifact.is_file()
    assert len(version_hash) == 64

    loaded = Tokenizer.load(artifact)
    assert loaded.version_hash == version_hash
    assert loaded.encode(events).ids.tolist() == tok.encode(events).ids.tolist()
    loaded.assert_version(version_hash)
    Tokenizer.load(artifact, expected_hash=version_hash)

    with pytest.raises(TokenizerHashError):
        Tokenizer.load(artifact, expected_hash="0" * 64)

    payload = json.loads(artifact.read_text(encoding="utf-8"))
    payload["version_hash"] = "tampered"
    artifact.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TokenizerHashError):
        Tokenizer.load(artifact)

    # Tamper the vocab while keeping the stored hash: content hash check must fail.
    payload["version_hash"] = version_hash
    payload["vocab"]["op"]["CREATE"] = 999
    artifact.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TokenizerHashError):
        Tokenizer.load(artifact)


def test_encode_before_fit_marks_everything_unk():
    tok = Tokenizer.from_config(DEFAULT_CONFIG_PATH)
    encoded = tok.encode([make_event()])
    assert encoded.unk_rate == 1.0
    assert all(v == 1 for v in encoded.unk_counts.values())
