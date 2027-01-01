import argparse
import hashlib
import json
import math
import os
import platform
import queue
import threading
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
FLUSH_EVERY = 64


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


def read_head_shared(path: Path, max_bytes: int = SAMPLE_BYTES) -> tuple[bytes, bool]:
    """Read file head with short backoff on transient locks/empty opens. Returns (data, ok)."""
    for attempt in range(5):
        try:
            with open(path, "rb") as f:
                data = f.read(max_bytes)
                if data or attempt >= 2:
                    return data, True
        except FileNotFoundError:
            return b"", False
        except OSError:
            if attempt >= 4:
                return b"", False
        time.sleep(0.002)
    return b"", False


def sanitize_path(rel_path: str) -> str:
    """Strip control chars/newlines to prevent prompt injection into downstream LLM analyst."""
    cleaned = "".join(ch for ch in rel_path if 32 <= ord(ch) <= 126)
    return cleaned.replace("\\", "/")[:260]


class ProcessAttributor:
    """Incremental-delta write_bytes attributor (interim fallback; use ETW for kernel PIDs)."""

    def __init__(self, self_pid: int):
        self.self_pid = self_pid
        self.ignore_names = {
            "system", "system idle process", "registry", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
            "explorer.exe", "searchindexer.exe", "msmpeng.exe", "conhost.exe",
            "spoolsv.exe", "audiodg.exe", "fontdrvhost.exe", "taskhostw.exe",
            "copilotapp.exe", "wmiprvse.exe", "msedge.exe", "msedgewebview2.exe",
            "mousocoreworker.exe", "dllhost.exe", "tiworker.exe", "trustedinstaller.exe",
            "sihost.exe", "runtimebroker.exe", "widgets.exe", "searchhost.exe",
        }
        self._prev_writes: dict[int, int] = {}
        for p in psutil.process_iter(["pid", "io_counters"]):
            try:
                io = p.info.get("io_counters")
                if io:
                    self._prev_writes[p.info["pid"]] = io.write_bytes
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        self._cached_proc = (0, 0, "unknown")
        self._cache_perf = 0.0

    def resolve(self, now_perf: float) -> tuple[int, int, str]:
        if self._cache_perf > 0.0 and (now_perf - self._cache_perf) < 0.25 and self._cached_proc[0] != 0:
            return self._cached_proc

        best_proc = None
        best_delta = 0
        next_writes: dict[int, int] = {}
        for proc in psutil.process_iter(["pid", "ppid", "name", "io_counters"]):
            try:
                pid = proc.info["pid"]
                io = proc.info.get("io_counters")
                if not io:
                    continue
                curr = io.write_bytes
                next_writes[pid] = curr
                if pid <= 4 or pid == self.self_pid:
                    continue
                name = proc.info["name"] or "unknown"
                if name.lower() in self.ignore_names:
                    continue
                prev = self._prev_writes.get(pid, 0)
                delta = curr - prev
                if delta > best_delta:
                    best_delta = delta
                    best_proc = (pid, proc.info["ppid"] or 0, name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        self._prev_writes = next_writes
        if best_proc:
            self._cached_proc = best_proc
        self._cache_perf = now_perf
        return self._cached_proc


class AsyncTelemetryHandler(FileSystemEventHandler):
    """Non-blocking watchdog handler: callbacks enqueue immediately; worker thread does I/O."""

    def __init__(
        self,
        userdata_root: Path,
        baseline_index: dict,
        canary_set: set,
        run_id: str,
        out_file,
        anchor_wall: float,
        anchor_perf: float,
        max_queue: int = 32768,
    ):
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
        self.anchor_wall = anchor_wall
        self.anchor_perf = anchor_perf
        self.attributor = ProcessAttributor(os.getpid())

        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._seen_created: set[str] = set()
        self._unflushed = 0

        self.event_count = 0
        self.dedup_create_skipped = 0
        self.dropped_events = 0
        self.handler_errors = 0
        self.last_handler_error: str | None = None
        self.read_failed_count = 0
        self.last_enqueued_perf = anchor_perf

        self._worker = threading.Thread(target=self._consume_loop, daemon=True)
        self._worker.start()

    def _rel(self, path_str: str) -> str:
        raw = path_str.replace("\\", "/")
        root_str = str(self.root).replace("\\", "/").rstrip("/")
        if raw.lower().startswith(root_str.lower() + "/"):
            rel = raw[len(root_str) + 1:]
        else:
            try:
                rel = str(Path(path_str).resolve().relative_to(self.root))
            except ValueError:
                rel = os.path.basename(path_str)
        return sanitize_path(rel)

    def _enqueue(self, op: str, src_path: str, dst_path: str | None = None) -> None:
        now_perf = time.perf_counter()
        self.last_enqueued_perf = now_perf
        try:
            self._q.put_nowait((now_perf, op, src_path, dst_path))
        except queue.Full:
            self.dropped_events += 1

    def _consume_loop(self) -> None:
        while not self._stop.is_set() or not self._q.empty():
            try:
                ev_perf, op, src_path, dst_path = self._q.get(timeout=0.05)
            except queue.Empty:
                if self._unflushed > 0:
                    self.out_file.flush()
                    self._unflushed = 0
                continue
            try:
                self._process_one(ev_perf, op, src_path, dst_path)
            except Exception as exc:
                self.handler_errors += 1
                self.last_handler_error = f"{type(exc).__name__}: {exc}"
            finally:
                self._q.task_done()
        if self._unflushed > 0:
            self.out_file.flush()
            self._unflushed = 0

    def _process_one(self, ev_perf: float, op: str, src_path: str, dst_path: str | None) -> None:
        abs_target = Path(dst_path if dst_path else src_path)
        if op != "DELETE" and abs_target.is_dir():
            return

        rel_src = self._rel(src_path)
        rel_dst = self._rel(dst_path) if dst_path else rel_src
        src_key = rel_src.lower()
        dst_key = rel_dst.lower()

        if op == "CREATE":
            if dst_key in self._seen_created:
                self.dedup_create_skipped += 1
                return
            self._seen_created.add(dst_key)
        elif op == "DELETE":
            self._seen_created.discard(src_key)
        elif op == "RENAME":
            self._seen_created.discard(src_key)
            self._seen_created.add(dst_key)

        ext_before = os.path.splitext(rel_src)[1].lower()
        ext_after = os.path.splitext(rel_dst)[1].lower()
        ext_changed = (op == "RENAME") and (ext_before != ext_after)

        prev = self.state.get(rel_src, {"size": None, "entropy": None, "is_canary": rel_src in self.canary_set})
        entropy_before = prev["entropy"]
        is_canary = bool(prev["is_canary"]) or (rel_src in self.canary_set) or (rel_dst in self.canary_set)
        read_failed = False

        if op == "DELETE":
            file_size = prev["size"]
            entropy_after = None
            entropy_delta = None
            self.state.pop(rel_src, None)
        else:
            read_target = abs_target
            if not read_target.exists():
                for suffix in (".locked", ".enc", ".cry"):
                    candidate = read_target.with_name(read_target.name + suffix)
                    if candidate.exists():
                        read_target = candidate
                        break

            try:
                file_size = read_target.stat().st_size if read_target.exists() else None
            except OSError:
                file_size = None

            if (
                op == "RENAME"
                and not ext_changed
                and file_size is not None
                and file_size == prev["size"]
                and entropy_before is not None
            ):
                entropy_after = entropy_before
            elif file_size == 0:
                entropy_after = 0.0
            elif read_target.exists():
                raw, ok = read_head_shared(read_target)
                if ok:
                    entropy_after = shannon_entropy(raw)
                else:
                    read_failed = True
                    entropy_after = None
                    file_size = None
            else:
                read_failed = True
                entropy_after = None
                file_size = None

            if read_failed:
                self.read_failed_count += 1

            entropy_delta = (
                round(entropy_after - entropy_before, 4)
                if (entropy_after is not None and entropy_before is not None)
                else None
            )

            if op == "RENAME":
                self.state.pop(rel_src, None)
            self.state[rel_dst] = {
                "size": file_size,
                "entropy": entropy_after,
                "is_canary": is_canary,
            }

        pid, ppid, proc_name = self.attributor.resolve(ev_perf)
        rel_ts_s = round(ev_perf - self.anchor_perf, 6)
        cal_ts = round(self.anchor_wall + rel_ts_s, 6)
        dir_depth = max(0, rel_dst.count("/"))

        event = {
            "ts": cal_ts,
            "rel_ts_s": rel_ts_s,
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
            "read_failed": read_failed,
            "is_canary": is_canary,
            "dir_depth": dir_depth,
        }

        self.out_file.write(json.dumps(event) + "\n")
        self._unflushed += 1
        if self._unflushed >= FLUSH_EVERY:
            self.out_file.flush()
            self._unflushed = 0
        self.event_count += 1

    def drain_and_stop(self, timeout_s: float = 15.0) -> dict:
        self._stop.set()
        self._worker.join(timeout=timeout_s)
        return {
            "dropped_events": self.dropped_events,
            "dedup_create_skipped": self.dedup_create_skipped,
            "handler_errors": self.handler_errors,
            "last_handler_error": self.last_handler_error,
            "read_failed_count": self.read_failed_count,
            "unprocessed_events": self._q.qsize(),
        }

    def on_created(self, event):
        if not event.is_directory:
            self._enqueue("CREATE", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._enqueue("MODIFY", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._enqueue("RENAME", event.src_path, event.dest_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._enqueue("DELETE", event.src_path)


def main():
    parser = argparse.ArgumentParser(description="Ransomware EWS Telemetry Collector (v3)")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--label", choices=["benign", "attack"], required=True)
    parser.add_argument("--variant", default="normal")
    parser.add_argument("--held-out", action="store_true")
    parser.add_argument("--is-validation", action="store_true")
    parser.add_argument("--seed", type=int, default=None, help="Workload/attack RNG seed")
    parser.add_argument("--worker-pid-file", type=Path, default=None, help="Optional JSON file with ground-truth PIDs")
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    parser.add_argument("--quiet-drain-s", type=float, default=1.0, help="Real seconds of event quiet after stop flag")
    parser.add_argument("--max-drain-s", type=float, default=6.0, help="Max real seconds waiting for quiet after stop flag")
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

    t_init_start = time.perf_counter()
    anchor_wall = time.time()
    anchor_perf = time.perf_counter()

    with open(events_path, "w", encoding="utf-8") as f:
        handler = AsyncTelemetryHandler(
            userdata_root=userdata_root,
            baseline_index=manifest["baseline_index"],
            canary_set=set(manifest["canary_paths"]),
            run_id=args.run_id,
            out_file=f,
            anchor_wall=anchor_wall,
            anchor_perf=anchor_perf,
        )
        if platform.system() == "Windows":
            import watchdog.observers.winapi as winapi
            winapi.BUFFER_SIZE = 1024 * 1024

        observer = Observer()
        observer.schedule(handler, str(userdata_root), recursive=True)
        observer.start()

        start_perf = time.perf_counter()
        init_elapsed_s = round(start_perf - t_init_start, 4)
        start_ts = round(anchor_wall + (start_perf - anchor_perf), 6)
        print(f"[+] Collector listening on {userdata_root} (run_id={args.run_id}, init={init_elapsed_s:.3f}s)", flush=True)

        drain_stats = {}
        try:
            while not stop_flag.exists():
                time.sleep(0.05)
            flag_seen_perf = time.perf_counter()
            while (time.perf_counter() - flag_seen_perf) < args.max_drain_s:
                if (time.perf_counter() - handler.last_enqueued_perf) >= args.quiet_drain_s and handler._q.empty():
                    break
                time.sleep(0.05)
        except KeyboardInterrupt:
            pass
        finally:
            observer.stop()
            observer.join(timeout=5.0)
            drain_stats = handler.drain_and_stop(timeout_s=15.0)
            if stop_flag.exists():
                stop_flag.unlink()

    end_perf = time.perf_counter()
    wall_elapsed_s = round(time.time() - anchor_wall, 4)
    perf_elapsed_s = round(end_perf - anchor_perf, 4)
    clock_scale = round(wall_elapsed_s / perf_elapsed_s, 4) if perf_elapsed_s > 0 else 1.0

    marker_path = args.sandbox / "attack_start.json"
    attack_start_ts = None
    attack_start_ts_raw = None
    attack_start_rel_s = None
    known_parent_pid = None
    known_writer_pids = []

    if marker_path.exists():
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        attack_start_ts_raw = marker.get("attack_start_ts")
        marker_perf = marker.get("attack_start_perf")
        if marker_perf is not None:
            attack_start_rel_s = round(marker_perf - anchor_perf, 6)
            attack_start_ts = round(anchor_wall + attack_start_rel_s, 6)
        elif attack_start_ts_raw is not None and clock_scale > 0:
            attack_start_rel_s = round((attack_start_ts_raw - anchor_wall) / clock_scale, 6)
            attack_start_ts = round(anchor_wall + attack_start_rel_s, 6)
        known_parent_pid = marker.get("parent_pid") or marker.get("pid")
        known_writer_pids = marker.get("writer_pids") or ([known_parent_pid] if known_parent_pid else [])
        marker_path.unlink()

    if args.worker_pid_file is not None and args.worker_pid_file.exists():
        pid_info = json.loads(args.worker_pid_file.read_text(encoding="utf-8"))
        known_parent_pid = pid_info.get("parent_pid") or pid_info.get("pid") or known_parent_pid
        known_writer_pids = pid_info.get("writer_pids") or known_writer_pids
        args.worker_pid_file.unlink()

    if abs(clock_scale - 1.0) > 0.05:
        print(f"[!] VM wall-clock skew detected: wall/perf={clock_scale:.3f}x (timestamps anchored to perf_counter)", flush=True)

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
        "collector_init_s": init_elapsed_s,
        "perf_elapsed_s": perf_elapsed_s,
        "wall_elapsed_s": wall_elapsed_s,
        "wall_to_perf_scale": clock_scale,
        "attack_start_ts": attack_start_ts,
        "attack_start_ts_raw": attack_start_ts_raw,
        "attack_start_rel_s": attack_start_rel_s,
        "total_events_captured": handler.event_count,
        "total_files_initial": len(manifest["baseline_index"]),
        "canary_paths": manifest["canary_paths"],
        **drain_stats,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[+] Saved {handler.event_count} events -> {events_path} ({drain_stats})", flush=True)


if __name__ == "__main__":
    main()
