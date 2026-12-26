"""Factorised per-field tokeniser for filesystem telemetry events.

Option B from docs/AI_BUILD_PLAN.md section 6.3:
- one integer ID per categorical field per event
- tiny per-field vocabularies built from training data only
- PAD/UNK/BOS reserved IDs come from configs/tokenizer.yaml
- vocab + frozen bucket config saved to artifacts/tokenizer.json with a hash
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
import yaml

from ml_genai.preprocess import EventLike, ProcessedEvent, preprocess_events
from ml_genai.schema import Event

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "configs" / "tokenizer.yaml"
DEFAULT_ARTIFACT_PATH = (
    Path(__file__).resolve().parent.parent / "artifacts" / "tokenizer.json"
)
FIELD_NAMES: Tuple[str, ...] = (
    "op",
    "ext_class",
    "size_b",
    "ent_after_b",
    "ent_delta_b",
    "canary",
    "dt_b",
)


class TokenizerError(ValueError):
    """Base error for tokenizer configuration/encoding failures."""


class TokenizerHashError(TokenizerError):
    """Raised when a saved tokenizer artifact or expected hash mismatches."""


@dataclass(frozen=True)
class EncodedEvents:
    field_names: Tuple[str, ...]
    ids: np.ndarray  # shape (n_events, n_fields), int64; special IDs where unseen
    unk_rate: float
    unk_counts: Dict[str, int]
    unk_rates_by_field: Dict[str, float]


def _canonical_hash(payload: Mapping[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "version_hash"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(blob).hexdigest()


def _ensure_processed(events: Sequence[EventLike]) -> Tuple[ProcessedEvent, ...]:
    items = list(events)
    if all(isinstance(item, ProcessedEvent) for item in items):
        return tuple(items)  # type: ignore[arg-type]
    return preprocess_events(items).events


class Tokenizer:
    """Deterministic factorised tokenizer; see module docstring."""

    ARTIFACT_VERSION = 1

    def __init__(
        self,
        config: Mapping[str, Any],
        vocab: Optional[Mapping[str, Mapping[str, int]]] = None,
        extra_suspicious_extensions: Sequence[str] = (),
    ) -> None:
        if "fields" not in config:
            raise TokenizerError("Tokenizer config missing 'fields'")
        self.config: Dict[str, Any] = copy.deepcopy(dict(config))
        self.specials: Dict[str, int] = {
            str(k): int(v) for k, v in self.config.get("special_tokens", {}).items()
        }
        for required in ("PAD", "UNK", "BOS"):
            if required not in self.specials:
                raise TokenizerError(f"Tokenizer config missing special token {required}")

        self.field_specs: Dict[str, Dict[str, Any]] = {}
        self.field_names: Tuple[str, ...] = tuple(
            str(spec["name"]) for spec in self.config["fields"]
        )
        for spec in self.config["fields"]:
            self.field_specs[str(spec["name"])] = spec
        missing = [name for name in FIELD_NAMES if name not in self.field_specs]
        if missing:
            raise TokenizerError(f"Tokenizer config missing fields: {missing}")

        self.vocab: Dict[str, Dict[str, int]] = (
            {field: dict(values) for field, values in vocab.items()}
            if vocab is not None
            else {}
        )
        self.extra_suspicious_extensions: Tuple[str, ...] = tuple(
            sorted({str(ext).strip().lower() for ext in extra_suspicious_extensions if ext})
        )
        self.version_hash: str = self._compute_version_hash()

    # ------------------------------------------------------------------ config
    @classmethod
    def from_config(cls, config_path: str | Path = DEFAULT_CONFIG_PATH) -> "Tokenizer":
        path = Path(config_path)
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise TokenizerError(f"Tokenizer config not found: {path}") from exc
        if not isinstance(raw, dict):
            raise TokenizerError(f"Tokenizer config must be a mapping: {path}")
        return cls(raw)

    def _field_spec(self, field: str) -> Dict[str, Any]:
        return self.field_specs[field]

    def _bucket_list(self, field: str) -> List[str]:
        return [str(v) for v in self._field_spec(field)["buckets"]]

    def _suspicious_extensions(self) -> Tuple[str, ...]:
        configured = self._field_spec("ext_class").get("suspicious_extensions", [])
        values = {str(e).strip().lower() for e in configured if str(e).strip()}
        values.update(self.extra_suspicious_extensions)
        return tuple(sorted(values))

    # ------------------------------------------------------------- bucketing
    def _bucket_ext_class(self, event: Event) -> str:
        buckets = self._bucket_list("ext_class")
        before = (event.ext_before or "").strip().lower()
        after = (event.ext_after or "").strip().lower()
        if not before and not after:
            return buckets[3]  # none
        if before == after:
            return buckets[0]  # same
        if after in self._suspicious_extensions():
            return buckets[1]  # to_suspicious
        return buckets[2]  # other_change

    def _bucket_size(self, event: Event) -> str:
        spec = self._field_spec("size_b")
        buckets = self._bucket_list("size_b")
        edges = [float(e) for e in spec["edges"]]
        size = int(event.file_size)
        if size <= 0:
            return buckets[0]
        for index, edge in enumerate(edges):
            if size < edge:
                return buckets[index + 1]
        return buckets[len(edges) + 1]

    def _bucket_ent_after(self, event: Event) -> str:
        buckets = self._bucket_list("ent_after_b")
        if event.op == "DELETE":
            return buckets[0]  # na
        spec = self._field_spec("ent_after_b")
        edges = [float(e) for e in spec["edges"]]
        value = float(event.entropy_after)
        for index, edge in enumerate(edges):
            if value < edge:
                return buckets[index + 1]
        return buckets[len(edges) + 1]

    def _bucket_ent_delta(self, event: Event) -> str:
        buckets = self._bucket_list("ent_delta_b")
        if event.op == "DELETE":
            return buckets[0]  # na
        spec = self._field_spec("ent_delta_b")
        edges = [float(e) for e in spec["edges"]]  # [-0.5, 0.5, 2.0]
        value = float(event.entropy_delta)
        if value <= edges[0]:
            return buckets[1]  # <=-0.5
        if value < edges[1]:
            return buckets[2]  # -0.5..0.5
        if value < edges[2]:
            return buckets[3]  # 0.5..2
        return buckets[4]  # >=2

    def _bucket_dt(self, dt: Optional[float]) -> str:
        buckets = self._bucket_list("dt_b")
        if dt is None:
            return buckets[0]  # first
        spec = self._field_spec("dt_b")
        edges = [float(e) for e in spec["edges"]]
        value = float(dt)
        for index, edge in enumerate(edges):
            if value < edge:
                return buckets[index + 1]
        return buckets[len(edges) + 1]

    def bucket_event(self, event: Event, dt: Optional[float] = None) -> Dict[str, str]:
        """Map one event (+ gap dt) to categorical bucket strings per field."""
        canary_buckets = self._bucket_list("canary")
        return {
            "op": event.op,
            "ext_class": self._bucket_ext_class(event),
            "size_b": self._bucket_size(event),
            "ent_after_b": self._bucket_ent_after(event),
            "ent_delta_b": self._bucket_ent_delta(event),
            "canary": canary_buckets[1] if event.is_canary else canary_buckets[0],
            "dt_b": self._bucket_dt(dt),
        }

    # ----------------------------------------------------------------- fit
    def fit(
        self,
        events: Sequence[EventLike],
        *,
        extra_suspicious_extensions: Sequence[str] = (),
    ) -> "Tokenizer":
        """Build per-field vocab from training events only."""
        if extra_suspicious_extensions:
            merged = set(self.extra_suspicious_extensions)
            merged.update(
                str(ext).strip().lower()
                for ext in extra_suspicious_extensions
                if str(ext).strip()
            )
            self.extra_suspicious_extensions = tuple(sorted(merged))

        processed = _ensure_processed(events)
        counts: Dict[str, Counter[str]] = {
            field: Counter() for field in self.field_names
        }
        for item in processed:
            values = self.bucket_event(item.event, item.dt)
            for field in self.field_names:
                counts[field][values[field]] += 1

        min_freq = int(self.config.get("min_freq", 1))
        next_id_start = max(self.specials.values()) + 1
        vocab: Dict[str, Dict[str, int]] = {}
        for field in self.field_names:
            vocab[field] = {}
            next_id = next_id_start
            for bucket in self._bucket_list(field):
                if counts[field].get(bucket, 0) >= max(1, min_freq):
                    vocab[field][bucket] = next_id
                    next_id += 1

        self.vocab = vocab
        self.version_hash = self._compute_version_hash()
        return self

    # --------------------------------------------------------------- encode
    def encode(self, events: Sequence[EventLike]) -> EncodedEvents:
        processed = _ensure_processed(events)
        unk_id = self.specials["UNK"]
        ids = np.empty((len(processed), len(self.field_names)), dtype=np.int64)
        unk_counts = {field: 0 for field in self.field_names}

        for row, item in enumerate(processed):
            values = self.bucket_event(item.event, item.dt)
            for col, field in enumerate(self.field_names):
                token_id = self.vocab.get(field, {}).get(values[field], unk_id)
                ids[row, col] = token_id
                if token_id == unk_id:
                    unk_counts[field] += 1

        total_cells = ids.size
        total_unk = int(sum(unk_counts.values()))
        unk_rate = float(total_unk / total_cells) if total_cells else 0.0
        rates_by_field = {
            field: (float(unk_counts[field] / len(processed)) if processed else 0.0)
            for field in self.field_names
        }
        return EncodedEvents(
            field_names=self.field_names,
            ids=ids,
            unk_rate=unk_rate,
            unk_counts=unk_counts,
            unk_rates_by_field=rates_by_field,
        )

    def encode_ids(self, events: Sequence[EventLike]) -> np.ndarray:
        """Convenience wrapper returning just the (N, F) int64 ID array."""
        return self.encode(events).ids

    def decode(self, ids: np.ndarray | Sequence[Sequence[int]]) -> List[Dict[str, str]]:
        """Decode an (N, F) ID array back to bucket strings / special labels."""
        arr = np.asarray(ids)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        if arr.ndim != 2 or arr.shape[1] != len(self.field_names):
            raise TokenizerError(
                f"Expected IDs shape (N, {len(self.field_names)}), got {arr.shape}"
            )

        special_by_id = {value: name for name, value in self.specials.items()}
        reverse = {
            field: {token_id: label for label, token_id in self.vocab.get(field, {}).items()}
            for field in self.field_names
        }
        decoded: List[Dict[str, str]] = []
        for row in arr:
            item: Dict[str, str] = {}
            for col, field in enumerate(self.field_names):
                token_id = int(row[col])
                if token_id in special_by_id:
                    item[field] = special_by_id[token_id]
                elif token_id in reverse[field]:
                    item[field] = reverse[field][token_id]
                else:
                    raise TokenizerError(
                        f"Unknown token id {token_id} for field {field!r}"
                    )
            decoded.append(item)
        return decoded

    # ------------------------------------------------------------ persistence
    def _payload_body(self) -> Dict[str, Any]:
        return {
            "version": self.ARTIFACT_VERSION,
            "config": self.config,
            "vocab": self.vocab,
            "field_names": list(self.field_names),
            "extra_suspicious_extensions": list(self.extra_suspicious_extensions),
        }

    def _compute_version_hash(self) -> str:
        return _canonical_hash(self._payload_body())

    def to_dict(self) -> Dict[str, Any]:
        payload = self._payload_body()
        payload["version_hash"] = _canonical_hash(payload)
        return payload

    def save(self, path: str | Path = DEFAULT_ARTIFACT_PATH) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_dict()
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.version_hash = payload["version_hash"]
        return self.version_hash

    @classmethod
    def load(
        cls, path: str | Path = DEFAULT_ARTIFACT_PATH, *, expected_hash: Optional[str] = None
    ) -> "Tokenizer":
        path = Path(path)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise TokenizerError(f"Tokenizer artifact not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise TokenizerError(f"Invalid tokenizer JSON {path}: {exc}") from exc

        stored_hash = payload.get("version_hash")
        computed_hash = _canonical_hash(payload)
        if not stored_hash or stored_hash != computed_hash:
            raise TokenizerHashError(
                f"Tokenizer artifact hash mismatch in {path}: stored={stored_hash!r}, computed={computed_hash!r}"
            )
        if expected_hash is not None and computed_hash != expected_hash:
            raise TokenizerHashError(
                f"Tokenizer version hash mismatch: expected={expected_hash!r}, actual={computed_hash!r}"
            )

        tokenizer = cls(
            config=payload["config"],
            vocab=payload["vocab"],
            extra_suspicious_extensions=payload.get("extra_suspicious_extensions", []),
        )
        if payload.get("field_names") != list(tokenizer.field_names):
            raise TokenizerError("Tokenizer artifact field_names do not match config")
        tokenizer.version_hash = stored_hash
        return tokenizer

    def assert_version(self, expected_hash: str) -> None:
        if self.version_hash != expected_hash:
            raise TokenizerHashError(
                f"Tokenizer version hash mismatch: expected={expected_hash!r}, actual={self.version_hash!r}"
            )
