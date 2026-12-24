"""Pydantic schemas for collector events and run metadata.

NOTE: Schema is inferred from cybersecurity/collector.py and docs/AI_BUILD_PLAN.md.
It is UNVERIFIED against real collector output. When real data arrives, update this
schema to match reality (do not silently coerce mismatches).
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Event(BaseModel):
    """One filesystem telemetry event (one JSONL line). # UNVERIFIED"""

    model_config = ConfigDict(extra="forbid")

    ts: float = Field(..., description="Unix epoch seconds")
    run_id: str = Field(..., min_length=1)
    pid: int
    ppid: int
    proc_name: str
    op: Literal["CREATE", "MODIFY", "RENAME", "DELETE"]
    src_path: str
    dst_path: str
    ext_before: str
    ext_after: str
    ext_changed: bool
    file_size: int = Field(..., ge=0)
    entropy_before: float = Field(..., ge=0.0, le=8.0)
    entropy_after: float = Field(..., ge=0.0, le=8.0)
    entropy_delta: float
    is_canary: bool
    dir_depth: int = Field(..., ge=0)


class RunMeta(BaseModel):
    """Per-run metadata sidecar (<run_id>_meta.json). # UNVERIFIED"""

    model_config = ConfigDict(extra="allow")  # real meta may contain extra fields

    run_id: str = Field(..., min_length=1)
    label: Literal["benign", "attack"]
    variant: str = ""
    attack_start_ts: Optional[float] = None
    is_held_out: bool = False
