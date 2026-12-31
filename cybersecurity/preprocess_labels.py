import argparse
import json
import platform
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

SYSTEM_PID = 4

PRIORITY_ORDER = {
    "P4_INFO": 0,
    "P3_LOW": 1,
    "P2_MEDIUM": 2,
    "P1_HIGH": 3,
    "P0_CRITICAL": 4,
}


def _as_float(val, default: float = 0.0) -> float:
    if val is None:
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _as_int(val, default: int = 0) -> int:
    if val is None:
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _as_str(val, default: str = "") -> str:
    return default if val is None else str(val)


def _norm_path(p: str) -> str:
    return p.replace("\\", "/")


def _parent_dir(norm_p: str) -> str:
    idx = norm_p.rfind("/")
    if idx > 0:
        return norm_p[:idx]
    if idx == 0:
        return "/"
    return "."


def _inc(counter: Counter, key) -> None:
    counter[key] += 1


def _dec(counter: Counter, key) -> None:
    new_val = counter[key] - 1
    if new_val <= 0:
        del counter[key]
    else:
        counter[key] = new_val


def resolve_attack_start(
    meta: dict,
    t_min: float,
    t_max: float,
) -> tuple[float | None, str]:
    """
    Validates that attack_start_ts actually lies inside the trace's event clock domain.
    Prevents tracerpt +50..60s epoch quirks from silently labeling an entire attack run as 0.
    """
    if meta.get("label") == "benign":
        return None, "benign"

    raw = meta.get("attack_start_ts")
    if raw is None:
        return t_min, "missing_fallback_t_min"
    try:
        ats = float(raw)
    except (TypeError, ValueError):
        return t_min, "invalid_fallback_t_min"

    if (t_min - 5.0) <= ats <= t_max:
        return ats, _as_str(meta.get("attack_start_source"), "meta")

    return t_min, "out_of_range_fallback_t_min"


def compute_threat_metrics(
    ts: float,
    op: str,
    ent_delta: float,
    ent_after: float,
    ext_changed: bool,
    is_canary: bool,
    lower_norm_dst: str,
    run_label: str,
    attack_start_ts: float | None,
    recent_canary_hits: int,
    recent_ext_changes: int,
    recent_unique_dirs: int,
    recent_unique_user_pids: int,
) -> dict:
    """
    Assigns continuous threat_score (0-100), threat_level, priority tier (P0-P4),
    MITRE ATT&CK tags, and binary ground truth (is_ransomware: 0/1) to a telemetry event.
    """
    # 1. Ground-truth binary label
    if run_label == "benign":
        is_ransomware = 0
    elif attack_start_ts is not None and ts < attack_start_ts:
        is_ransomware = 0
    else:
        is_ransomware = 1

    # 2. Deterministic behavioral threat score (0 to 100)
    score = 0.0
    mitre: list[str] = []

    if is_canary:
        score += 40.0
        mitre.extend(["T1486", "T1083"])

    if ent_delta >= 2.5:
        score += 28.0
        mitre.append("T1486")
    elif ent_delta >= 1.2:
        score += 18.0
        mitre.append("T1486")
    elif ent_delta >= 0.4 and ent_after >= 6.5:
        score += 10.0

    if ext_changed:
        score += 20.0
        mitre.append("T1486")

    if recent_ext_changes >= 5:
        score += 12.0
    if recent_canary_hits >= 1 and not is_canary:
        score += 10.0
    if recent_unique_dirs >= 3:
        score += 8.0
        mitre.append("T1083")
    # Use user-space PID count so kernel lazy-writer (PID 4) doesn't trigger false T1021
    if recent_unique_user_pids >= 2 and (ent_delta >= 1.2 or ext_changed):
        score += 12.0
        mitre.append("T1021")

    if (
        "backups/" in lower_norm_dst
        or "archive_notes/" in lower_norm_dst
        or ".sys_recovery_" in lower_norm_dst
    ):
        if op in {"MODIFY", "RENAME", "DELETE"}:
            score += 10.0
            mitre.append("T1490")

    if (
        lower_norm_dst.endswith(".zip")
        and not ext_changed
        and not is_canary
        and recent_ext_changes == 0
    ):
        score = min(score, 22.0)

    threat_score = round(min(100.0, max(0.0, score)), 2)

    if threat_score >= 80.0:
        threat_level = "CRITICAL"
        priority = "P0_CRITICAL"
    elif threat_score >= 60.0:
        threat_level = "HIGH"
        priority = "P1_HIGH"
    elif threat_score >= 35.0:
        threat_level = "MEDIUM"
        priority = "P2_MEDIUM"
    elif threat_score >= 15.0:
        threat_level = "LOW"
        priority = "P3_LOW"
    else:
        threat_level = "NONE"
        priority = "P4_INFO"

    unique_mitre = sorted(set(mitre))
    return {
        "is_ransomware": is_ransomware,
        "threat_score": threat_score,
        "threat_level": threat_level,
        "priority": priority,
        "priority_rank": PRIORITY_ORDER[priority],
        "mitre_tags": "|".join(unique_mitre) if unique_mitre else "NONE",
    }


def preprocess_single_trace(
    events_path: Path,
    meta: dict,
    lookback_sec: float = 2.0,
) -> tuple[list[dict], dict]:
    """Cleans, deduplicates, enriches, and labels a single trace JSONL file in O(N) time."""
    raw_events = []
    with open(events_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                raw_events.append(json.loads(line))

    raw_events.sort(key=lambda e: _as_float(e.get("ts")))

    collector = _as_str(meta.get("collector"))
    is_etw = collector.startswith("etw_")
    dedup_window_s = 0.005 if is_etw else 0.015

    cleaned = []
    last_seen: dict[tuple, float] = {}
    for ev in raw_events:
        ts = _as_float(ev.get("ts"))
        pid = _as_int(ev.get("pid"))
        ppid = _as_int(ev.get("ppid"))
        op = _as_str(ev.get("op"), "UNK")
        src_path = _as_str(ev.get("src_path"))
        dst_path = _as_str(ev.get("dst_path"))
        norm_dst = _norm_path(dst_path)
        lower_norm_dst = norm_dst.lower()
        io_size = _as_int(ev.get("io_size"))
        ent_after = _as_float(ev.get("entropy_after"))

        if is_etw:
            key = (pid, op, lower_norm_dst, io_size, round(ent_after, 4))
        else:
            key = (op, lower_norm_dst)

        prev_ts = last_seen.get(key)
        if prev_ts is not None and (ts - prev_ts) < dedup_window_s:
            continue
        last_seen[key] = ts

        cleaned.append(
            {
                "ts": ts,
                "pid": pid,
                "ppid": ppid,
                "proc_name": _as_str(ev.get("proc_name"), "unknown"),
                "op": op,
                "src_path": src_path,
                "dst_path": dst_path,
                "norm_dst": norm_dst,
                "lower_norm_dst": lower_norm_dst,
                "parent_dir": _parent_dir(norm_dst),
                "ext_before": _as_str(ev.get("ext_before")),
                "ext_after": _as_str(ev.get("ext_after")),
                "ext_changed": bool(ev.get("ext_changed", False)),
                "file_size": _as_int(ev.get("file_size")),
                "io_size": io_size,
                "entropy_before": _as_float(ev.get("entropy_before")),
                "entropy_after": ent_after,
                "entropy_delta": _as_float(ev.get("entropy_delta")),
                "is_canary": bool(ev.get("is_canary", False)),
                "dir_depth": _as_int(ev.get("dir_depth")),
            }
        )

    run_id = meta["run_id"]
    run_label = meta["label"]
    variant = _as_str(meta.get("variant"), "unknown")
    is_held_out = bool(meta.get("is_held_out", meta.get("held_out", False)))

    if cleaned:
        t_min = cleaned[0]["ts"]
        t_max = cleaned[-1]["ts"]
        attack_start_ts, anchor_source = resolve_attack_start(meta, t_min, t_max)
    else:
        t_min = 0.0
        t_max = 0.0
        attack_start_ts, anchor_source = (None, "empty")

    # O(N) sliding lookback window using incremental counters
    labeled_rows = []
    left = 0
    recent_canary_hits = 0
    recent_ext_changes = 0
    dir_counts: Counter[str] = Counter()
    all_pid_counts: Counter[int] = Counter()
    user_pid_counts: Counter[int] = Counter()
    run_mitre_union: set[str] = set()
    system_pid_events = 0
    attack_ev_count = 0

    for idx, ev in enumerate(cleaned):
        ts = ev["ts"]
        pid = ev["pid"]
        if pid == SYSTEM_PID:
            system_pid_events += 1

        if ev["is_canary"]:
            recent_canary_hits += 1
        if ev["ext_changed"]:
            recent_ext_changes += 1
        _inc(dir_counts, ev["parent_dir"])
        if pid > 0:
            _inc(all_pid_counts, pid)
            if pid != SYSTEM_PID:
                _inc(user_pid_counts, pid)

        cutoff = ts - lookback_sec
        while left < idx and cleaned[left]["ts"] < cutoff:
            old = cleaned[left]
            if old["is_canary"]:
                recent_canary_hits -= 1
            if old["ext_changed"]:
                recent_ext_changes -= 1
            _dec(dir_counts, old["parent_dir"])
            old_pid = old["pid"]
            if old_pid > 0:
                _dec(all_pid_counts, old_pid)
                if old_pid != SYSTEM_PID:
                    _dec(user_pid_counts, old_pid)
            left += 1

        labels = compute_threat_metrics(
            ts=ts,
            op=ev["op"],
            ent_delta=ev["entropy_delta"],
            ent_after=ev["entropy_after"],
            ext_changed=ev["ext_changed"],
            is_canary=ev["is_canary"],
            lower_norm_dst=ev["lower_norm_dst"],
            run_label=run_label,
            attack_start_ts=attack_start_ts,
            recent_canary_hits=recent_canary_hits,
            recent_ext_changes=recent_ext_changes,
            recent_unique_dirs=len(dir_counts),
            recent_unique_user_pids=len(user_pid_counts),
        )

        if labels["is_ransomware"] == 1:
            attack_ev_count += 1
        if labels["mitre_tags"] != "NONE":
            run_mitre_union.update(labels["mitre_tags"].split("|"))

        labeled_rows.append(
            {
                "ts": ts,
                "rel_ts": round(ts - t_min, 6),
                "run_id": run_id,
                "run_label": run_label,
                "variant": variant,
                "is_held_out": is_held_out,
                "pid": pid,
                "ppid": ev["ppid"],
                "is_system_pid": int(pid == SYSTEM_PID),
                "proc_name": ev["proc_name"],
                "op": ev["op"],
                "src_path": ev["src_path"],
                "dst_path": ev["dst_path"],
                "ext_before": ev["ext_before"],
                "ext_after": ev["ext_after"],
                "ext_changed": int(ev["ext_changed"]),
                "file_size": ev["file_size"],
                "io_size": ev["io_size"],
                "entropy_before": ev["entropy_before"],
                "entropy_after": ev["entropy_after"],
                "entropy_delta": ev["entropy_delta"],
                "is_canary": int(ev["is_canary"]),
                "dir_depth": ev["dir_depth"],
                "ctx_events_2s": (idx - left + 1),
                "ctx_canary_hits_2s": recent_canary_hits,
                "ctx_ext_changes_2s": recent_ext_changes,
                "ctx_unique_dirs_2s": len(dir_counts),
                "ctx_unique_pids_2s": len(all_pid_counts),
                "ctx_user_pids_2s": len(user_pid_counts),
                **labels,
            }
        )

    if labeled_rows:
        top_row = max(
            labeled_rows, key=lambda r: (r["priority_rank"], r["threat_score"])
        )
        max_score = top_row["threat_score"]
        prio_counts = dict(Counter(r["priority"] for r in labeled_rows))
        attack_ev_ratio = round(attack_ev_count / len(labeled_rows), 4)
    else:
        max_score = 0.0
        top_row = {"priority": "P4_INFO", "threat_level": "NONE"}
        prio_counts = {}
        attack_ev_ratio = 0.0

    summary = {
        "run_id": run_id,
        "run_label": run_label,
        "variant": variant,
        "is_held_out": is_held_out,
        "collector": collector,
        "attack_start_anchor": anchor_source,
        "attack_ev_ratio": attack_ev_ratio,
        "raw_events": len(raw_events),
        "cleaned_events": len(cleaned),
        "deduped_events": len(raw_events) - len(cleaned),
        "system_pid_events": system_pid_events,
        "peak_threat_score": max_score,
        "run_priority": top_row["priority"],
        "run_threat_level": top_row["threat_level"],
        "mitre_tags": "|".join(sorted(run_mitre_union)) if run_mitre_union else "NONE",
        "priority_breakdown": prio_counts,
    }
    return labeled_rows, summary


def build_window_dataset(
    df: pd.DataFrame,
    window_sec: float = 2.0,
    step_sec: float = 0.5,
) -> pd.DataFrame:
    """Aggregates labeled event rows into sliding windows using fast NumPy searchsorted slicing."""
    if df.empty:
        return pd.DataFrame()

    window_rows = []
    for run_id, grp in df.groupby("run_id", sort=True):
        grp = grp.sort_values("ts").reset_index(drop=True)
        n = len(grp)
        if n == 0:
            continue

        run_label = str(grp["run_label"].iloc[0])
        variant = str(grp["variant"].iloc[0])
        is_held_out = bool(grp["is_held_out"].iloc[0])

        ts_arr = grp["ts"].to_numpy(dtype=np.float64)
        pid_arr = grp["pid"].to_numpy(dtype=np.int64)
        op_arr = grp["op"].to_numpy()
        is_create = op_arr == "CREATE"
        is_modify = op_arr == "MODIFY"
        is_rename = op_arr == "RENAME"
        is_delete = op_arr == "DELETE"
        ext_chg_arr = grp["ext_changed"].to_numpy(dtype=np.int64)
        io_size_arr = grp["io_size"].to_numpy(dtype=np.int64)
        ent_after_arr = grp["entropy_after"].to_numpy(dtype=np.float64)
        ent_delta_arr = grp["entropy_delta"].to_numpy(dtype=np.float64)
        high_ent_arr = ent_delta_arr >= 1.5
        canary_arr = grp["is_canary"].to_numpy(dtype=np.int64)
        is_ransom_arr = grp["is_ransomware"].to_numpy(dtype=np.int64)
        score_arr = grp["threat_score"].to_numpy(dtype=np.float64)
        prio_rank_arr = grp["priority_rank"].to_numpy(dtype=np.int64)

        proc_list = grp["proc_name"].tolist()
        dst_list = grp["dst_path"].tolist()
        parent_list = [_parent_dir(_norm_path(p)) for p in dst_list]
        ext_after_list = grp["ext_after"].tolist()
        threat_lvl_list = grp["threat_level"].tolist()
        prio_list = grp["priority"].tolist()

        t_min = float(ts_arr[0])
        t_max = float(ts_arr[-1])
        k = 0

        while True:
            win_start = t_min + k * step_sec
            if win_start > t_max:
                break
            win_end = win_start + window_sec

            lo = int(np.searchsorted(ts_arr, win_start, side="left"))
            hi = int(np.searchsorted(ts_arr, win_end, side="left"))
            if lo < hi:
                ev_c = hi - lo
                top_pos = lo + int(np.argmax(score_arr[lo:hi]))

                win_pids = pid_arr[lo:hi]
                user_mask = (win_pids != 0) & (win_pids != SYSTEM_PID)
                if user_mask.any():
                    u_vals, u_cnts = np.unique(win_pids[user_mask], return_counts=True)
                    dom_pid = int(u_vals[int(np.argmax(u_cnts))])
                    unique_user_pids = int(len(u_vals))
                else:
                    a_vals, a_cnts = np.unique(win_pids, return_counts=True)
                    dom_pid = int(a_vals[int(np.argmax(a_cnts))])
                    unique_user_pids = 0

                dom_proc = "unknown"
                for j in range(lo, hi):
                    if int(pid_arr[j]) == dom_pid:
                        dom_proc = proc_list[j]
                        break

                ext_chg_sum = int(ext_chg_arr[lo:hi].sum())
                io_slice = io_size_arr[lo:hi]
                unique_new_exts = len(
                    {ext_after_list[j] for j in range(lo, hi) if ext_chg_arr[j] == 1}
                )
                rename_c = int(is_rename[lo:hi].sum())

                window_rows.append(
                    {
                        "run_id": run_id,
                        "run_label": run_label,
                        "variant": variant,
                        "is_held_out": is_held_out,
                        "window_start": round(win_start, 6),
                        "window_end": round(win_end, 6),
                        "rel_window_start": round(win_start - t_min, 6),
                        "rel_window_end": round(win_end - t_min, 6),
                        "dominant_pid": dom_pid,
                        "dominant_proc": dom_proc,
                        "event_count": ev_c,
                        "events_per_sec": round(ev_c / window_sec, 4),
                        "create_count": int(is_create[lo:hi].sum()),
                        "modify_count": int(is_modify[lo:hi].sum()),
                        "rename_count": rename_c,
                        "delete_count": int(is_delete[lo:hi].sum()),
                        "rename_ratio": round(rename_c / ev_c, 4),
                        "ext_changed_count": ext_chg_sum,
                        "ext_changed_ratio": round(ext_chg_sum / ev_c, 4),
                        "unique_new_exts": unique_new_exts,
                        "sum_io_size": int(io_slice.sum()),
                        "mean_io_size": round(float(io_slice.mean()), 2),
                        "max_io_size": int(io_slice.max()),
                        "mean_entropy_after": round(float(ent_after_arr[lo:hi].mean()), 4),
                        "max_entropy_after": round(float(ent_after_arr[lo:hi].max()), 4),
                        "mean_entropy_delta": round(float(ent_delta_arr[lo:hi].mean()), 4),
                        "max_entropy_delta": round(float(ent_delta_arr[lo:hi].max()), 4),
                        "high_entropy_jump_count": int(high_ent_arr[lo:hi].sum()),
                        "canary_hits": int(canary_arr[lo:hi].sum()),
                        "unique_dirs": len(set(parent_list[lo:hi])),
                        "unique_files": len(set(dst_list[lo:hi])),
                        "unique_pids": int(len(np.unique(win_pids))),
                        "unique_user_pids": unique_user_pids,
                        # Target labels & rule-derived triage scores
                        "is_ransomware": int(is_ransom_arr[lo:hi].max()),
                        "max_threat_score": float(score_arr[top_pos]),
                        "mean_threat_score": round(float(score_arr[lo:hi].mean()), 2),
                        "threat_level": str(threat_lvl_list[top_pos]),
                        "priority": str(prio_list[top_pos]),
                        "priority_rank": int(prio_rank_arr[top_pos]),
                    }
                )

            if t_max <= t_min:
                break
            k += 1

    return pd.DataFrame(window_rows)


def assign_eval_holdout(
    run_summaries: list[dict],
    benign_holdout_per_variant: int,
) -> set[str]:
    """
    Returns the set of run_ids for heldout_windows.csv.
    Always includes meta is_held_out=True runs; optionally adds the last N sorted
    benign run_ids per variant so FPR can actually be measured on heldout_windows.csv.
    """
    heldout_ids = {s["run_id"] for s in run_summaries if s["is_held_out"]}
    if benign_holdout_per_variant > 0:
        by_variant: dict[str, list[str]] = {}
        for s in run_summaries:
            if s["run_label"] == "benign" and not s["is_held_out"]:
                by_variant.setdefault(s["variant"], []).append(s["run_id"])
        for ids in by_variant.values():
            ids.sort()
            heldout_ids.update(ids[-benign_holdout_per_variant:])
    return heldout_ids


def run_preprocessing(
    traces_dir: Path,
    out_dir: Path,
    window_sec: float = 2.0,
    step_sec: float = 0.5,
    lookback_sec: float = 2.0,
    benign_holdout_per_variant: int = 0,
) -> None:
    meta_files = sorted(traces_dir.glob("*_meta.json"))
    if not meta_files:
        raise FileNotFoundError(f"No *_meta.json files found in {traces_dir}")

    out_dir.mkdir(parents=True, exist_ok=True)
    labeled_traces_dir = out_dir / "labeled_traces"
    labeled_traces_dir.mkdir(parents=True, exist_ok=True)

    all_event_rows = []
    run_summaries = []

    print("=== Step 1: Cleaning & Labeling Raw Telemetry Events ===")
    for meta_path in meta_files:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        run_id = meta["run_id"]
        events_path = traces_dir / f"{run_id}_events.jsonl"
        if not events_path.exists():
            print(f"[!] Skipping {run_id}: {events_path.name} missing")
            continue

        rows, summary = preprocess_single_trace(
            events_path, meta, lookback_sec=lookback_sec
        )
        all_event_rows.extend(rows)
        run_summaries.append(summary)

        out_jsonl = labeled_traces_dir / f"{run_id}_labeled.jsonl"
        with open(out_jsonl, "w", encoding="utf-8") as f:
            f.write(
                "\n".join(json.dumps(r, separators=(",", ":")) for r in rows)
                + ("\n" if rows else "")
            )

        flag = ""
        if summary["run_label"] == "attack" and (
            summary["attack_start_anchor"] != "etw_marker"
            or summary["attack_ev_ratio"] < 0.8
        ):
            flag = (
                f" [WARN: anchor={summary['attack_start_anchor']}, "
                f"atk_ratio={summary['attack_ev_ratio']}]"
            )

        print(
            f"  [+] {run_id:<28} | Events={summary['cleaned_events']:<4} "
            f"(dedup={summary['deduped_events']:<2}) | "
            f"Priority={summary['run_priority']:<11} | Threat={summary['run_threat_level']:<8} "
            f"({summary['peak_threat_score']:>5.1f}/100){flag}"
        )

    events_df = pd.DataFrame(all_event_rows)
    if events_df.empty:
        raise RuntimeError("No telemetry events were loaded from traces_dir.")

    events_csv = out_dir / "labeled_events.csv"
    events_df.to_csv(events_csv, index=False)

    print("\n=== Step 2: Building Priority-Labeled Rolling-Window Dataset ===")
    windows_df = build_window_dataset(
        events_df, window_sec=window_sec, step_sec=step_sec
    )
    windows_csv = out_dir / "labeled_windows.csv"
    windows_df.to_csv(windows_csv, index=False)

    heldout_ids = assign_eval_holdout(run_summaries, benign_holdout_per_variant)
    is_eval_heldout = windows_df["run_id"].isin(heldout_ids)
    train_df = windows_df[~is_eval_heldout]
    heldout_df = windows_df[is_eval_heldout]

    train_df.to_csv(out_dir / "train_windows.csv", index=False)
    heldout_df.to_csv(out_dir / "heldout_windows.csv", index=False)

    summary_path = out_dir / "triage_summary.json"
    summary_path.write_text(json.dumps(run_summaries, indent=2), encoding="utf-8")

    print(f"\n[+] Saved {len(events_df):,} labeled events  -> {events_csv}")
    print(f"[+] Saved {len(windows_df):,} labeled windows -> {windows_csv}")
    print(
        f"[+] Train split   : {train_df['run_id'].nunique()} runs "
        f"({train_df.groupby('run_id')['run_label'].first().value_counts().to_dict()}) "
        f"| {len(train_df):,} windows"
    )
    print(
        f"[+] Heldout split : {heldout_df['run_id'].nunique()} runs "
        f"({heldout_df.groupby('run_id')['run_label'].first().value_counts().to_dict()}) "
        f"| {len(heldout_df):,} windows"
    )
    if (heldout_df["run_label"] == "benign").sum() == 0:
        print(
            "[!] WARNING: heldout_windows.csv has 0 benign runs (cannot measure <0.5% FPR on it!). "
            "Re-run with --benign-holdout-per-variant 4 (or group-split benign run_ids in training)."
        )

    print(
        "\n[i] ML Leakage Reminder — DROP these columns before training on is_ransomware:\n"
        "    run_id, run_label, variant, is_held_out, window_start, window_end,\n"
        "    dominant_pid, dominant_proc, max_threat_score, mean_threat_score,\n"
        "    threat_level, priority, priority_rank"
    )
    print("\nPriority Distribution (Event-Level):")
    print(events_df["priority"].value_counts().sort_index().to_string())


def main():
    parser = argparse.ArgumentParser(
        description="Preprocess & Priority-Label Cybersecurity Telemetry Traces"
    )
    parser.add_argument("--traces-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    parser.add_argument(
        "--out-dir", type=Path, default=DEFAULT_SANDBOX / "preprocessed"
    )
    parser.add_argument("--window-sec", type=float, default=2.0)
    parser.add_argument("--step-sec", type=float, default=0.5)
    parser.add_argument("--lookback-sec", type=float, default=2.0)
    parser.add_argument(
        "--benign-holdout-per-variant",
        type=int,
        default=0,
        help="Hold out N benign runs per variant into heldout_windows.csv (e.g., 4 -> 28 benign + 20 attack).",
    )
    args = parser.parse_args()
    run_preprocessing(
        traces_dir=args.traces_dir,
        out_dir=args.out_dir,
        window_sec=args.window_sec,
        step_sec=args.step_sec,
        lookback_sec=args.lookback_sec,
        benign_holdout_per_variant=args.benign_holdout_per_variant,
    )


if __name__ == "__main__":
    main()
