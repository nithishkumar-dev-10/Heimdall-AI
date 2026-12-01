import argparse
import json
import math
import platform
from collections import Counter
from pathlib import Path

import pandas as pd

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

PRIORITY_ORDER = {
    "P4_INFO": 0,
    "P3_LOW": 1,
    "P2_MEDIUM": 2,
    "P1_HIGH": 3,
    "P0_CRITICAL": 4,
}


def compute_threat_metrics(
    ev: dict,
    run_label: str,
    variant: str,
    attack_start_ts: float | None,
    recent_canary_hits: int,
    recent_ext_changes: int,
    recent_unique_dirs: int,
    recent_unique_pids: int,
) -> dict:
    """
    Assigns continuous threat_score (0-100), threat_level, priority tier (P0-P4),
    MITRE ATT&CK tags, and binary ground truth (is_ransomware: 0/1) to a telemetry event.
    """
    ts = float(ev.get("ts", 0.0))
    op = ev.get("op", "UNK")
    ent_delta = float(ev.get("entropy_delta", 0.0))
    ent_after = float(ev.get("entropy_after", 0.0))
    ext_changed = bool(ev.get("ext_changed", False))
    is_canary = bool(ev.get("is_canary", False))
    dst_path = str(ev.get("dst_path", ""))

    # 1. Ground-truth binary label (strictly respects attack_start_ts so pre-attack setup isn't mislabeled)
    if run_label == "benign":
        is_ransomware = 0
    elif attack_start_ts is not None and ts < attack_start_ts:
        is_ransomware = 0
    else:
        is_ransomware = 1

    # 2. Deterministic behavioral threat score (0 to 100)
    score = 0.0
    mitre = []

    # Canary tripwire (highest precision signal)
    if is_canary:
        score += 40.0
        mitre.extend(["T1486", "T1083"])

    # Entropy surge on write/rename
    if ent_delta >= 2.5:
        score += 28.0
        mitre.append("T1486")
    elif ent_delta >= 1.2:
        score += 18.0
        mitre.append("T1486")
    elif ent_delta >= 0.4 and ent_after >= 6.5:
        score += 10.0

    # Extension mutation (.locked, .enc, .cry)
    if ext_changed:
        score += 20.0
        mitre.append("T1486")

    # Burst / rolling context escalation (separates single-file zip from mass encryption)
    if recent_ext_changes >= 5:
        score += 12.0
    if recent_canary_hits >= 1 and not is_canary:
        score += 10.0
    if recent_unique_dirs >= 3:
        score += 8.0
        mitre.append("T1083")
    if recent_unique_pids >= 2 and (ent_delta >= 1.2 or ext_changed):
        score += 12.0
        mitre.append("T1021")

    # Backup / recovery directory targeting
    lower_path = dst_path.lower()
    if "backups/" in lower_path or "archive_notes/" in lower_path or ".sys_recovery_" in lower_path:
        if op in {"MODIFY", "RENAME", "DELETE"}:
            score += 10.0
            mitre.append("T1490")

    # Benign single-archive exclusion dampener (e.g., creating one .zip in Backups/ without renames/canaries)
    if dst_path.lower().endswith(".zip") and not ext_changed and not is_canary and recent_ext_changes == 0:
        score = min(score, 22.0)

    threat_score = round(min(100.0, max(0.0, score)), 2)

    # 3. Map continuous threat_score to Threat Level & Priority Tier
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
    """Cleans, deduplicates, enriches, and labels a single trace JSONL file."""
    raw_events = []
    with open(events_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                raw_events.append(json.loads(line))

    raw_events.sort(key=lambda e: float(e.get("ts", 0.0)))

    # Deduplicate rapid watchdog double-fires on identical (op, dst_path) within 15ms
    cleaned_events = []
    last_seen: dict[tuple[str, str], float] = {}
    for ev in raw_events:
        ts = float(ev.get("ts", 0.0))
        key = (ev.get("op", ""), ev.get("dst_path", ""))
        if key in last_seen and (ts - last_seen[key]) < 0.015:
            continue
        last_seen[key] = ts
        cleaned_events.append(ev)

    run_id = meta["run_id"]
    run_label = meta["label"]
    variant = meta.get("variant", "unknown")
    is_held_out = bool(meta.get("is_held_out", meta.get("held_out", False)))
    attack_start_ts = meta.get("attack_start_ts")

    labeled_rows = []
    left = 0
    for idx, ev in enumerate(cleaned_events):
        ts = float(ev.get("ts", 0.0))
        while left < idx and float(cleaned_events[left].get("ts", 0.0)) < (ts - lookback_sec):
            left += 1

        ctx = cleaned_events[left : idx + 1]
        recent_canary_hits = sum(1 for c in ctx if c.get("is_canary"))
        recent_ext_changes = sum(1 for c in ctx if c.get("ext_changed"))
        recent_unique_dirs = len({str(Path(c.get("dst_path", "")).parent) for c in ctx})
        recent_unique_pids = len({c.get("pid", 0) for c in ctx if c.get("pid", 0) > 0})

        labels = compute_threat_metrics(
            ev=ev,
            run_label=run_label,
            variant=variant,
            attack_start_ts=attack_start_ts,
            recent_canary_hits=recent_canary_hits,
            recent_ext_changes=recent_ext_changes,
            recent_unique_dirs=recent_unique_dirs,
            recent_unique_pids=recent_unique_pids,
        )

        row = {
            "ts": ts,
            "run_id": run_id,
            "run_label": run_label,
            "variant": variant,
            "is_held_out": is_held_out,
            "pid": int(ev.get("pid", 0)),
            "ppid": int(ev.get("ppid", 0)),
            "proc_name": str(ev.get("proc_name", "unknown")),
            "op": str(ev.get("op", "UNK")),
            "src_path": str(ev.get("src_path", "")),
            "dst_path": str(ev.get("dst_path", "")),
            "ext_before": str(ev.get("ext_before", "")),
            "ext_after": str(ev.get("ext_after", "")),
            "ext_changed": int(bool(ev.get("ext_changed", False))),
            "file_size": int(ev.get("file_size", 0)),
            "entropy_before": float(ev.get("entropy_before", 0.0)),
            "entropy_after": float(ev.get("entropy_after", 0.0)),
            "entropy_delta": float(ev.get("entropy_delta", 0.0)),
            "is_canary": int(bool(ev.get("is_canary", False))),
            "dir_depth": int(ev.get("dir_depth", 0)),
            "ctx_events_2s": len(ctx),
            "ctx_canary_hits_2s": recent_canary_hits,
            "ctx_ext_changes_2s": recent_ext_changes,
            "ctx_unique_dirs_2s": recent_unique_dirs,
            "ctx_unique_pids_2s": recent_unique_pids,
            **labels,
        }
        labeled_rows.append(row)

    # Run-level triage summary
    if labeled_rows:
        max_score = max(r["threat_score"] for r in labeled_rows)
        top_row = max(labeled_rows, key=lambda r: (r["priority_rank"], r["threat_score"]))
        prio_counts = dict(Counter(r["priority"] for r in labeled_rows))
    else:
        max_score = 0.0
        top_row = {"priority": "P4_INFO", "threat_level": "NONE", "mitre_tags": "NONE"}
        prio_counts = {}

    summary = {
        "run_id": run_id,
        "run_label": run_label,
        "variant": variant,
        "is_held_out": is_held_out,
        "raw_events": len(raw_events),
        "cleaned_events": len(cleaned_events),
        "peak_threat_score": max_score,
        "run_priority": top_row["priority"],
        "run_threat_level": top_row["threat_level"],
        "mitre_tags": top_row["mitre_tags"],
        "priority_breakdown": prio_counts,
    }
    return labeled_rows, summary


def build_window_dataset(df: pd.DataFrame, window_sec: float = 2.0, step_sec: float = 0.5) -> pd.DataFrame:
    """Aggregates labeled event rows into ML-ready sliding windows with max priority & threat score."""
    window_rows = []
    for run_id, grp in df.groupby("run_id", sort=True):
        grp = grp.sort_values("ts").reset_index(drop=True)
        if grp.empty:
            continue

        t_min = float(grp["ts"].min())
        t_max = float(grp["ts"].max())
        end_limit = max(t_max, t_min + 0.01)
        win_start = t_min

        while win_start <= end_limit:
            win_end = win_start + window_sec
            sub = grp[(grp["ts"] >= win_start) & (grp["ts"] <= win_end)]
            if not sub.empty:
                ev_c = len(sub)
                top_idx = sub["threat_score"].idxmax()
                top_ev = sub.loc[top_idx]
                dom_pid = int(sub["pid"].mode().iloc[0])
                dom_proc = str(sub.loc[sub["pid"] == dom_pid, "proc_name"].iloc[0])

                window_rows.append({
                    "run_id": run_id,
                    "run_label": sub["run_label"].iloc[0],
                    "variant": sub["variant"].iloc[0],
                    "is_held_out": bool(sub["is_held_out"].iloc[0]),
                    "window_start": round(win_start, 6),
                    "window_end": round(win_end, 6),
                    "dominant_pid": dom_pid,
                    "dominant_proc": dom_proc,
                    "event_count": ev_c,
                    "events_per_sec": round(ev_c / window_sec, 4),
                    "create_count": int((sub["op"] == "CREATE").sum()),
                    "modify_count": int((sub["op"] == "MODIFY").sum()),
                    "rename_count": int((sub["op"] == "RENAME").sum()),
                    "delete_count": int((sub["op"] == "DELETE").sum()),
                    "rename_ratio": round((sub["op"] == "RENAME").mean(), 4),
                    "ext_changed_count": int(sub["ext_changed"].sum()),
                    "ext_changed_ratio": round(sub["ext_changed"].mean(), 4),
                    "unique_new_exts": int(sub.loc[sub["ext_changed"] == 1, "ext_after"].nunique()),
                    "mean_entropy_after": round(float(sub["entropy_after"].mean()), 4),
                    "max_entropy_after": round(float(sub["entropy_after"].max()), 4),
                    "mean_entropy_delta": round(float(sub["entropy_delta"].mean()), 4),
                    "max_entropy_delta": round(float(sub["entropy_delta"].max()), 4),
                    "high_entropy_jump_count": int((sub["entropy_delta"] >= 1.5).sum()),
                    "canary_hits": int(sub["is_canary"].sum()),
                    "unique_dirs": int(sub["dst_path"].apply(lambda p: str(Path(p).parent)).nunique()),
                    "unique_files": int(sub["dst_path"].nunique()),
                    "unique_pids": int(sub["pid"].nunique()),
                    # Target labels for ML teammates
                    "is_ransomware": int(sub["is_ransomware"].max()),
                    "max_threat_score": float(sub["threat_score"].max()),
                    "mean_threat_score": round(float(sub["threat_score"].mean()), 2),
                    "threat_level": str(top_ev["threat_level"]),
                    "priority": str(top_ev["priority"]),
                    "priority_rank": int(top_ev["priority_rank"]),
                })
            if t_max <= t_min:
                break
            win_start += step_sec

    return pd.DataFrame(window_rows)


def run_preprocessing(traces_dir: Path, out_dir: Path) -> None:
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

        rows, summary = preprocess_single_trace(events_path, meta)
        all_event_rows.extend(rows)
        run_summaries.append(summary)

        # Save per-run labeled JSONL
        out_jsonl = labeled_traces_dir / f"{run_id}_labeled.jsonl"
        with open(out_jsonl, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")

        print(
            f"  [+] {run_id:<28} | Events={summary['cleaned_events']:<4} | "
            f"Priority={summary['run_priority']:<11} | Threat={summary['run_threat_level']:<8} "
            f"({summary['peak_threat_score']:>5.1f}/100)"
        )

    events_df = pd.DataFrame(all_event_rows)
    events_csv = out_dir / "labeled_events.csv"
    events_df.to_csv(events_csv, index=False)

    print("\n=== Step 2: Building Priority-Labeled Rolling-Window Dataset ===")
    windows_df = build_window_dataset(events_df, window_sec=2.0, step_sec=0.5)
    windows_csv = out_dir / "labeled_windows.csv"
    windows_df.to_csv(windows_csv, index=False)

    # Train / Held-out split files ready for ML teammates
    windows_df[~windows_df["is_held_out"]].to_csv(out_dir / "train_windows.csv", index=False)
    windows_df[windows_df["is_held_out"]].to_csv(out_dir / "heldout_windows.csv", index=False)

    summary_path = out_dir / "triage_summary.json"
    summary_path.write_text(json.dumps(run_summaries, indent=2), encoding="utf-8")

    print(f"\n[+] Saved {len(events_df)} labeled events  -> {events_csv}")
    print(f"[+] Saved {len(windows_df)} labeled windows -> {windows_csv}")
    print(f"[+] Saved train/heldout splits      -> {out_dir / 'train_windows.csv'}, {out_dir / 'heldout_windows.csv'}")
    print(f"[+] Saved priority triage summary   -> {summary_path}")
    print("\nPriority Distribution (Event-Level):")
    print(events_df["priority"].value_counts().sort_index().to_string())


def main():
    parser = argparse.ArgumentParser(description="Preprocess & Priority-Label Cybersecurity Telemetry Traces")
    parser.add_argument("--traces-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "preprocessed")
    args = parser.parse_args()
    run_preprocessing(args.traces_dir, args.out_dir)


if __name__ == "__main__":
    main()
