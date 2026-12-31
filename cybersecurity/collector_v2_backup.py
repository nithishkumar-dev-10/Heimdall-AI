import argparse
import hashlib
import json
import math
import os
import platform
import time
from pathlib import Path

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)
SAMPLE_BYTES = 65536


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def read_head_shared(path: Path, max_bytes: int = SAMPLE_BYTES) -> bytes:
    """Read file head with short retry backoff on transient Windows write locks."""
    for _ in range(5):
        try:
            with open(path, "rb") as f:
                data = f.read(max_bytes)
                if data:
                    return data
        except OSError:
            pass
        time.sleep(0.002)
    return b""


def sanitize_path(rel_path: str) -> str:
    """Strip control chars/newlines to prevent prompt injection into downstream LLM analyst."""
    cleaned = "".join(ch for ch in rel_path if 32 <= ord(ch) <= 126)
    return cleaned.replace("\\", "/")[:260]


class ProcessAttributor:
    """Fast O(N) delta write_bytes attributor (avoids slow Win32 open_files() handle scans)."""

    def __init__(self, self_pid: int):
        self.self_pid = self_pid
        self.ignore_names = {
            "system", "system idle process", "registry", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
            "explorer.exe", "searchindexer.exe", "msmpeng.exe", "conhost.exe",
            "spoolsv.exe", "audiodg.exe", "fontdrvhost.exe", "taskhostw.exe",
        }
        self._baseline_writes: dict[int, int] = {}
        for p in psutil.process_iter(["pid", "io_counters"]):
            try:
                io = p.info.get("io_counters")
                if io:
                    self._baseline_writes[p.info["pid"]] = io.write_bytes
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        self._cached_proc = (0, 0, "unknown")
        self._cache_ts = 0.0

    def resolve(self) -> tuple[int, int, str]:
        now = time.time()
        if now - self._cache_ts < 0.4 and self._cached_proc[0] != 0:
            return self._cached_proc

        best_proc = None
        best_delta = 0
        for proc in psutil.process_iter(["pid", "ppid", "name", "io_counters"]):
            try:
                pid = proc.info["pid"]
                if pid <= 4 or pid == self.self_pid:
                    continue
                name = proc.info["name"] or "unknown"
                if name.lower() in self.ignore_names:
                    continue
                io = proc.info.get("io_counters")
                if io:
                    delta = io.write_bytes - self._baseline_writes.get(pid, 0)
                    if delta > best_delta:
                        best_delta = delta
                        best_proc = (pid, proc.info["ppid"] or 0, name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if best_proc:
            self._cached_proc = best_proc
            self._cache_ts = now
        return self._cached_proc


class TelemetryHandler(FileSystemEventHandler):
    def __init__(self, userdata_root: Path, baseline_index: dict, canary_set: set, run_id: str, out_file):
        self.root = userdata_root.resolve()
        self.state = {
            k: {
                "size": v["size"],
                "entropy": v["entropy"],
                "is_canary": v.get("is_canary", False),
            }
            for k, v in baseline_index.items()
        }
        self.canary_set = canary_set
        self.run_id = run_id
        self.out_file = out_file
        self.attributor = ProcessAttributor(os.getpid())
        self.event_count = 0

    def _rel(self, path_str: str) -> str:
        try:
            rel = str(Path(path_str).resolve().relative_to(self.root))
        except ValueError:
            rel = os.path.basename(path_str)
        return sanitize_path(rel)

    def _record(self, op: str, src_path: str, dst_path: str | None = None):
        abs_target = Path(dst_path if dst_path else src_path)
        if abs_target.is_dir():
            return

        rel_src = self._rel(src_path)
        rel_dst = self._rel(dst_path) if dst_path else rel_src

        ext_before = os.path.splitext(rel_src)[1].lower()
        ext_after = os.path.splitext(rel_dst)[1].lower()
        ext_changed = (op == "RENAME") and (ext_before != ext_after)

        prev = self.state.get(rel_src, {"size": 0, "entropy": 0.0, "is_canary": rel_src in self.canary_set})
        entropy_before = prev["entropy"]
        is_canary = prev["is_canary"] or (rel_src in self.canary_set) or (rel_dst in self.canary_set)

        if op == "DELETE":
            file_size = prev["size"]
            entropy_after = 0.0
            entropy_delta = 0.0
            self.state.pop(rel_src, None)
        else:
            # Handle race condition where ransom_sim renames file before MODIFY event is processed
            read_target = abs_target
            if not read_target.exists():
                for suffix in (".locked", ".enc", ".cry"):
                    candidate = read_target.with_name(read_target.name + suffix)
                    if candidate.exists():
                        read_target = candidate
                        break

            try:
                file_size = read_target.stat().st_size if read_target.exists() else prev["size"]
            except OSError:
                file_size = prev["size"]

            if op == "RENAME" and not ext_changed and file_size == prev["size"] and entropy_before > 0:
                entropy_after = entropy_before
            else:
                raw = read_head_shared(read_target) if read_target.exists() else b""
                entropy_after = shannon_entropy(raw) if raw else entropy_before

            entropy_delta = round(entropy_after - entropy_before, 4)

            if op == "RENAME":
                self.state.pop(rel_src, None)
            self.state[rel_dst] = {
                "size": file_size,
                "entropy": entropy_after,
                "is_canary": is_canary,
            }

        pid, ppid, proc_name = self.attributor.resolve()
        dir_depth = max(0, rel_dst.count("/"))

        event = {
            "ts": round(time.time(), 6),
            "run_id": self.run_id,
            "pid": pid,
            "ppid": ppid,
            "proc_name": proc_name,
            "op": op,
            "src_path": rel_src,
            "dst_path": rel_dst,
            "ext_before": ext_before,
            "ext_after": ext_after,
            "ext_changed": ext_changed,
            "file_size": file_size,
            "entropy_before": entropy_before,
            "entropy_after": entropy_after,
            "entropy_delta": entropy_delta,
            "is_canary": is_canary,
            "dir_depth": dir_depth,
        }

        self.out_file.write(json.dumps(event) + "\n")
        self.out_file.flush()
        self.event_count += 1

    def on_created(self, event):
        if not event.is_directory:
            self._record("CREATE", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("MODIFY", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._record("RENAME", event.src_path, event.dest_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._record("DELETE", event.src_path)


def main():
    parser = argparse.ArgumentParser(description="Ransomware EWS Telemetry Collector")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--label", choices=["benign", "attack"], required=True)
    parser.add_argument("--variant", default="normal")
    parser.add_argument("--held-out", action="store_true")
    parser.add_argument("--is-validation", action="store_true")
    parser.add_argument("--seed", type=int, default=None, help="Workload/attack RNG seed")
    parser.add_argument("--worker-pid-file", type=Path, default=None, help="Optional JSON file with ground-truth PIDs")
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    args = parser.parse_args()

    userdata_root = args.sandbox / "UserData"
    manifest_path = args.sandbox / "baseline_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing {manifest_path}. Run seedlab.py first.")

    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    args.out_dir.mkdir(parents=True, exist_ok=True)

    events_path = args.out_dir / f"{args.run_id}_events.jsonl"
    meta_path = args.out_dir / f"{args.run_id}_meta.json"
    stop_flag = args.sandbox / "stop_collector.flag"
    if stop_flag.exists():
        stop_flag.unlink()

    with open(events_path, "w", encoding="utf-8") as f:
        handler = TelemetryHandler(
            userdata_root=userdata_root,
            baseline_index=manifest["baseline_index"],
            canary_set=set(manifest["canary_paths"]),
            run_id=args.run_id,
            out_file=f,
        )
        if platform.system() == "Windows":
            import watchdog.observers.winapi as winapi
            winapi.BUFFER_SIZE = 1024 * 1024  # 1 MB kernel event buffer

        observer = Observer()
        observer.schedule(handler, str(userdata_root), recursive=True)
        observer.start()

        start_ts = round(time.time(), 6)
        print(f"[+] Collector listening on {userdata_root} (run_id={args.run_id})")

        try:
            while not stop_flag.exists():
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        finally:
            observer.stop()
            observer.join()
            if stop_flag.exists():
                stop_flag.unlink()

    marker_path = args.sandbox / "attack_start.json"
    attack_start_ts = None
    known_parent_pid = None
    known_writer_pids = []

    if marker_path.exists():
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        attack_start_ts = marker.get("attack_start_ts")
        known_parent_pid = marker.get("parent_pid") or marker.get("pid")
        known_writer_pids = marker.get("writer_pids") or ([known_parent_pid] if known_parent_pid else [])
        marker_path.unlink()

    if args.worker_pid_file is not None and args.worker_pid_file.exists():
        pid_info = json.loads(args.worker_pid_file.read_text(encoding="utf-8"))
        known_parent_pid = pid_info.get("parent_pid") or pid_info.get("pid") or known_parent_pid
        known_writer_pids = pid_info.get("writer_pids") or known_writer_pids
        args.worker_pid_file.unlink()

    meta = {
        "run_id": args.run_id,
        "label": args.label,
        "variant": args.variant,
        "is_held_out": args.held_out,
        "is_validation": args.is_validation,
        "seed": args.seed,
        "sandbox_seed": manifest.get("rng_seed"),
        "baseline_manifest_sha256": manifest_sha256,
        "known_parent_pid": known_parent_pid,
        "known_writer_pids": sorted(set(known_writer_pids)),
        "collector_start_ts": start_ts,
        "attack_start_ts": attack_start_ts,
        "total_events_captured": handler.event_count,
        "total_files_initial": len(manifest["baseline_index"]),
        "canary_paths": manifest["canary_paths"],
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[+] Saved {handler.event_count} events -> {events_path}")


if __name__ == "__main__":
    main()
