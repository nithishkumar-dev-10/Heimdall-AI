import argparse
import ctypes
import hashlib
import json
import math
import ntpath
import os
import platform
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import psutil

FILE_PROVIDER_GUID = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
PROC_PROVIDER_GUID = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"

# 0x10 FILENAME | 0x80 CREATE | 0x200 WRITE | 0x400 DELETE_PATH | 0x800 RENAME_SETLINK_PATH | 0x1000 CREATE_NEW_FILE
FILE_KEYWORDS_HEX = "0x1E90"
PROC_KEYWORDS_HEX = "0x10"

DEFAULT_SANDBOX = Path(r"C:\LabSandbox")
SAMPLE_BYTES = 65536
FILE_DIRECTORY_FILE = 0x00000001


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


def read_head_entropy(path: Path, max_bytes: int = SAMPLE_BYTES) -> tuple[int | None, float | None, bool]:
    """Return (file_size, entropy, read_failed)."""
    try:
        size = path.stat().st_size
        if size == 0:
            return 0, 0.0, False
        with open(path, "rb") as f:
            data = f.read(max_bytes)
        return size, shannon_entropy(data), False
    except OSError:
        return None, None, True


def sanitize_path(rel_path: str) -> str:
    cleaned = "".join(ch for ch in rel_path if 32 <= ord(ch) <= 126)
    return cleaned.replace("\\", "/")[:260]


def build_device_to_drive_map() -> dict[str, str]:
    """Map NT device paths (e.g. \\device\\harddiskvolume3) -> drive letters (e.g. C:)."""
    mapping: dict[str, str] = {}
    if platform.system() != "Windows":
        return mapping
    buf = ctypes.create_unicode_buffer(1024)
    for code in range(ord("A"), ord("Z") + 1):
        drive = f"{chr(code)}:"
        res = ctypes.windll.kernel32.QueryDosDeviceW(drive, buf, 1024)
        if res > 0:
            dev = buf.value.split("\0", 1)[0].rstrip("\\").lower()
            if dev:
                mapping[dev] = drive
    return mapping


def nt_to_dos_path(raw_path: str, dev_map: dict[str, str]) -> str:
    if not raw_path:
        return ""
    p = raw_path.strip()
    if p.startswith("\\\\?\\"):
        p = p[4:]
    p_low = p.lower()
    for dev, drive in dev_map.items():
        if p_low == dev or p_low.startswith(dev + "\\"):
            return drive + p[len(dev):]
    return p


def parse_win_iso_ts(ts_str: str) -> float:
    """Parse Windows FILETIME ISO-8601 string (up to 7 fractional digits) -> UTC epoch float."""
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "." in s:
        head, tail = s.split(".", 1)
        tz_pos = len(tail)
        for ch in ("+", "-"):
            idx = tail.find(ch)
            if idx != -1:
                tz_pos = min(tz_pos, idx)
        frac = tail[:tz_pos][:6].ljust(6, "0")
        tz = tail[tz_pos:] or "+00:00"
        s = f"{head}.{frac}{tz}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_int(val: str | None, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        return int(val.strip(), 0)
    except ValueError:
        return default


def norm_ptr(ptr: str | None) -> str:
    if not ptr:
        return ""
    try:
        v = int(ptr.strip(), 0)
        return f"0x{v:x}" if v != 0 else ""
    except ValueError:
        return ""


def strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def snapshot_processes() -> dict[int, dict]:
    procs: dict[int, dict] = {}
    for p in psutil.process_iter(["pid", "ppid", "name"]):
        try:
            info = p.info
            procs[int(info["pid"])] = {
                "ppid": int(info["ppid"] or 0),
                "name": info["name"] or "unknown",
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError, ValueError):
            pass
    return procs


def _rel_under_root(dos_path: str, root_norm: str) -> str | None:
    norm = dos_path.replace("/", "\\")
    norm_low = norm.lower()
    if norm_low == root_norm or norm_low.startswith(root_norm + "\\"):
        rel = norm[len(root_norm):].lstrip("\\")
        if not rel:
            return None
        return sanitize_path(rel)
    return None


def _pick_path(data: dict[str, str]) -> str:
    for key in ("FilePath", "OpenPath", "FileName", "TargetFileName"):
        v = data.get(key)
        if v:
            return v
    return ""


def _resolve_final_path(rel_path: str, rename_map: dict[str, str]) -> str:
    cur = rel_path
    seen = {cur.lower()}
    while cur in rename_map:
        nxt = rename_map[cur]
        if nxt.lower() in seen:
            break
        seen.add(nxt.lower())
        cur = nxt
    return cur


def parse_etw_xml_to_events(
    xml_path: Path,
    userdata_root: Path,
    baseline_index: dict,
    canary_set: set[str],
    run_id: str,
    dev_map: dict[str, str],
    proc_table: dict[int, dict],
    coalesce_write_ms: float = 0.0,
    marker_path: Path | None = None,
) -> tuple[list[dict], dict]:
    root_norm = str(userdata_root.resolve()).replace("/", "\\").rstrip("\\").lower()
    marker_norm = str(marker_path.resolve()).replace("/", "\\").lower() if marker_path else ""
    file_guid = FILE_PROVIDER_GUID.strip("{}").lower()
    proc_guid = PROC_PROVIDER_GUID.strip("{}").lower()

    file_obj_to_path: dict[str, str] = {}
    file_key_to_path: dict[str, str] = {}
    raw_events: list[dict] = []
    seen_event_schemas: dict[int, list[str]] = {}
    last_write_ts: dict[tuple[int, str], float] = {}

    xml_total = 0
    file_events_seen = 0
    proc_events_seen = 0
    coalesced_writes = 0
    rename_src_unknown = 0
    first_etw_ts: float | None = None
    last_etw_ts: float | None = None
    attack_start_etw_ts: float | None = None

    def register_path(data: dict[str, str], raw_path: str) -> None:
        if not raw_path:
            return
        dos = nt_to_dos_path(raw_path, dev_map)
        fo = norm_ptr(data.get("FileObject"))
        fk = norm_ptr(data.get("FileKey"))
        if fo:
            file_obj_to_path[fo] = dos
        if fk:
            file_key_to_path[fk] = dos

    def lookup_path(data: dict[str, str]) -> str:
        fo = norm_ptr(data.get("FileObject"))
        if fo and fo in file_obj_to_path:
            return file_obj_to_path[fo]
        fk = norm_ptr(data.get("FileKey"))
        if fk and fk in file_key_to_path:
            return file_key_to_path[fk]
        return nt_to_dos_path(_pick_path(data), dev_map)

    for _, elem in ET.iterparse(str(xml_path), events=("end",)):
        if strip_ns(elem.tag) != "Event":
            continue
        xml_total += 1
        prov_guid = ""
        event_id = -1
        ts_epoch = 0.0
        sys_pid = 0
        sys_tid = 0
        data: dict[str, str] = {}

        for child in elem:
            ctag = strip_ns(child.tag)
            if ctag == "System":
                for sc in child:
                    stag = strip_ns(sc.tag)
                    if stag == "Provider":
                        prov_guid = (sc.attrib.get("Guid") or "").strip("{}").lower()
                    elif stag == "EventID":
                        event_id = parse_int(sc.text, -1)
                    elif stag == "TimeCreated":
                        st = sc.attrib.get("SystemTime")
                        if st:
                            ts_epoch = parse_win_iso_ts(st)
                    elif stag == "Execution":
                        sys_pid = parse_int(sc.attrib.get("ProcessID"), 0)
                        sys_tid = parse_int(sc.attrib.get("ThreadID"), 0)
            elif ctag == "EventData":
                for dc in child:
                    name = dc.attrib.get("Name")
                    if name:
                        data[name] = (dc.text or "").strip()

        elem.clear()

        if prov_guid == proc_guid:
            proc_events_seen += 1
            if event_id == 1:
                child_pid = parse_int(data.get("ProcessID"), 0)
                parent_pid = parse_int(data.get("ParentProcessID"), sys_pid)
                img = data.get("ImageName") or ""
                if child_pid > 0:
                    proc_table[child_pid] = {
                        "ppid": parent_pid,
                        "name": ntpath.basename(img) if img else proc_table.get(child_pid, {}).get("name", "unknown"),
                    }
            continue

        if prov_guid != file_guid:
            continue

        file_events_seen += 1
        if event_id not in seen_event_schemas:
            seen_event_schemas[event_id] = sorted(data.keys())

        if ts_epoch > 0.0:
            if first_etw_ts is None or ts_epoch < first_etw_ts:
                first_etw_ts = ts_epoch
            if last_etw_ts is None or ts_epoch > last_etw_ts:
                last_etw_ts = ts_epoch

        if event_id in (10, 11, 12):
            register_path(data, _pick_path(data))
            continue

        if event_id == 30:  # CreateNewFile / Overwrite -> CREATE
            if parse_int(data.get("CreateOptions"), 0) & FILE_DIRECTORY_FILE:
                continue
            raw_p = _pick_path(data)
            register_path(data, raw_p)
            dos_p = nt_to_dos_path(raw_p, dev_map) if raw_p else lookup_path(data)
            if marker_norm and dos_p.replace("/", "\\").lower() == marker_norm:
                if ts_epoch > 0.0 and (attack_start_etw_ts is None or ts_epoch < attack_start_etw_ts):
                    attack_start_etw_ts = ts_epoch
            rel_dst = _rel_under_root(dos_p, root_norm)
            if not rel_dst:
                continue
            raw_events.append({
                "ts": ts_epoch, "event_id": event_id, "pid": sys_pid, "tid": sys_tid,
                "op": "CREATE", "src_path": rel_dst, "dst_path": rel_dst,
                "io_size": None, "byte_offset": None, "rename_src_unknown": False,
            })

        elif event_id == 16:  # Write -> MODIFY
            dos_p = lookup_path(data)
            if marker_norm and dos_p.replace("/", "\\").lower() == marker_norm:
                if ts_epoch > 0.0 and (attack_start_etw_ts is None or ts_epoch < attack_start_etw_ts):
                    attack_start_etw_ts = ts_epoch
            rel_dst = _rel_under_root(dos_p, root_norm)
            if not rel_dst:
                continue
            if coalesce_write_ms > 0.0:
                wk = (sys_pid, rel_dst.lower())
                prev_t = last_write_ts.get(wk)
                if prev_t is not None and (ts_epoch - prev_t) * 1000.0 < coalesce_write_ms:
                    coalesced_writes += 1
                    continue
                last_write_ts[wk] = ts_epoch
            io_sz = parse_int(data.get("IOSize"), 0) if "IOSize" in data else None
            byte_off = parse_int(data.get("ByteOffset"), 0) if "ByteOffset" in data else None
            raw_events.append({
                "ts": ts_epoch, "event_id": event_id, "pid": sys_pid, "tid": sys_tid,
                "op": "MODIFY", "src_path": rel_dst, "dst_path": rel_dst,
                "io_size": io_sz, "byte_offset": byte_off, "rename_src_unknown": False,
            })

        elif event_id == 26:  # DeletePath -> DELETE
            dos_src = nt_to_dos_path(_pick_path(data), dev_map) or lookup_path(data)
            rel_src = _rel_under_root(dos_src, root_norm)
            if not rel_src:
                continue
            raw_events.append({
                "ts": ts_epoch, "event_id": event_id, "pid": sys_pid, "tid": sys_tid,
                "op": "DELETE", "src_path": rel_src, "dst_path": rel_src,
                "io_size": None, "byte_offset": None, "rename_src_unknown": False,
            })

        elif event_id == 27:  # RenamePath -> RENAME
            dos_new = nt_to_dos_path(_pick_path(data), dev_map)
            dos_old = ""
            fo = norm_ptr(data.get("FileObject"))
            fk = norm_ptr(data.get("FileKey"))
            if fo and fo in file_obj_to_path:
                dos_old = file_obj_to_path[fo]
            elif fk and fk in file_key_to_path:
                dos_old = file_key_to_path[fk]

            rel_new = _rel_under_root(dos_new, root_norm)
            rel_old = _rel_under_root(dos_old, root_norm) if dos_old else None
            if not rel_new and not rel_old:
                continue

            unknown_src = False
            if rel_old is None:
                rel_old = rel_new
                unknown_src = True
                rename_src_unknown += 1
            elif rel_new is None:
                rel_new = rel_old

            if dos_new:
                register_path(data, dos_new)

            raw_events.append({
                "ts": ts_epoch, "event_id": event_id, "pid": sys_pid, "tid": sys_tid,
                "op": "RENAME", "src_path": rel_old, "dst_path": rel_new,
                "io_size": None, "byte_offset": None, "rename_src_unknown": unknown_src,
            })

    raw_events.sort(key=lambda e: e["ts"])

    rename_map: dict[str, str] = {}
    for re_ev in raw_events:
        if re_ev["op"] == "RENAME" and re_ev["src_path"] != re_ev["dst_path"]:
            rename_map[re_ev["src_path"]] = re_ev["dst_path"]

    final_file_cache: dict[str, tuple[int | None, float | None, bool]] = {}
    state = {
        k: {
            "size": v["size"],
            "entropy": v["entropy"],
            "is_canary": bool(v.get("is_canary", False)),
        }
        for k, v in baseline_index.items()
    }

    anchor_ts = raw_events[0]["ts"] if raw_events else (first_etw_ts or 0.0)
    enriched: list[dict] = []
    read_failed_count = 0

    for re_ev in raw_events:
        rel_src = re_ev["src_path"]
        rel_dst = re_ev["dst_path"]
        disk_rel = _resolve_final_path(rel_dst, rename_map)
        abs_target = userdata_root / Path(disk_rel)
        if re_ev["op"] != "DELETE" and abs_target.is_dir():
            continue

        ext_before = os.path.splitext(rel_src)[1].lower()
        ext_after = os.path.splitext(rel_dst)[1].lower()
        ext_changed = (re_ev["op"] == "RENAME") and (ext_before != ext_after)

        prev = state.get(rel_src, {"size": None, "entropy": None, "is_canary": rel_src in canary_set})
        entropy_before = prev["entropy"]
        is_canary = bool(prev["is_canary"]) or (rel_src in canary_set) or (rel_dst in canary_set)
        read_failed = False

        if re_ev["op"] == "DELETE":
            file_size = prev["size"]
            entropy_after = None
            entropy_delta = None
            state.pop(rel_src, None)
        else:
            if disk_rel not in final_file_cache:
                final_file_cache[disk_rel] = read_head_entropy(abs_target)
            file_size, entropy_after, read_failed = final_file_cache[disk_rel]
            if read_failed:
                read_failed_count += 1
            entropy_delta = (
                round(entropy_after - entropy_before, 4)
                if (entropy_after is not None and entropy_before is not None)
                else None
            )
            if re_ev["op"] == "RENAME":
                state.pop(rel_src, None)
            state[rel_dst] = {
                "size": file_size if file_size is not None else prev["size"],
                "entropy": entropy_after if entropy_after is not None else entropy_before,
                "is_canary": is_canary,
            }

        pinfo = proc_table.get(re_ev["pid"], {"ppid": 0, "name": "unknown"})
        rel_ts_s = round(re_ev["ts"] - anchor_ts, 6)
        enriched.append({
            "ts": round(re_ev["ts"], 6),
            "rel_ts_s": rel_ts_s,
            "run_id": run_id,
            "pid": re_ev["pid"],
            "ppid": pinfo["ppid"],
            "proc_name": pinfo["name"],
            "tid": re_ev["tid"],
            "event_id": re_ev["event_id"],
            "op": re_ev["op"],
            "src_path": rel_src,
            "dst_path": rel_dst,
            "ext_before": ext_before,
            "ext_after": ext_after,
            "ext_changed": ext_changed,
            "io_size": re_ev["io_size"],
            "byte_offset": re_ev["byte_offset"],
            "file_size": file_size,
            "entropy_before": entropy_before,
            "entropy_after": entropy_after,
            "entropy_delta": entropy_delta,
            "entropy_source": "post_run_final_disk" if re_ev["op"] != "DELETE" and not read_failed else None,
            "read_failed": read_failed,
            "rename_src_unknown": re_ev["rename_src_unknown"],
            "is_canary": is_canary,
            "dir_depth": max(0, rel_dst.count("/")),
        })

    etw_span_s = round(last_etw_ts - first_etw_ts, 4) if (first_etw_ts and last_etw_ts) else 0.0
    userdata_span_s = round(enriched[-1]["ts"] - enriched[0]["ts"], 4) if len(enriched) >= 2 else 0.0
    first_ev_minus_first_etw_s = (
        round(enriched[0]["ts"] - first_etw_ts, 4)
        if (enriched and first_etw_ts)
        else None
    )
    stats = {
        "xml_events_total": xml_total,
        "kernel_file_events_seen": file_events_seen,
        "kernel_proc_events_seen": proc_events_seen,
        "coalesced_writes": coalesced_writes,
        "rename_src_unknown": rename_src_unknown,
        "read_failed_count": read_failed_count,
        "first_etw_ts": round(first_etw_ts, 6) if first_etw_ts else None,
        "last_etw_ts": round(last_etw_ts, 6) if last_etw_ts else None,
        "etw_span_s": etw_span_s,
        "userdata_span_s": userdata_span_s,
        "first_ev_minus_first_etw_s": first_ev_minus_first_etw_s,
        "attack_start_etw_ts": round(attack_start_etw_ts, 6) if attack_start_etw_ts else None,
        "event_schemas_seen": {str(k): v for k, v in sorted(seen_event_schemas.items())},
    }
    return enriched, stats


def main():
    parser = argparse.ArgumentParser(description="Ransomware EWS ETW Collector (Kernel-File + Kernel-Process)")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--label", choices=["benign", "attack"], required=True)
    parser.add_argument("--variant", default="normal")
    parser.add_argument("--held-out", action="store_true")
    parser.add_argument("--is-validation", action="store_true")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--worker-pid-file", type=Path, default=None, help="Optional JSON file with ground-truth PIDs")
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "traces_etw")
    parser.add_argument("--session-name", default="RansomFileETW")
    parser.add_argument("--coalesce-write-ms", type=float, default=0.0, help="0=lossless raw Write events")
    parser.add_argument("--keep-etl", action="store_true")
    parser.add_argument("--keep-xml", action="store_true")
    args = parser.parse_args()

    if platform.system() != "Windows":
        raise RuntimeError("ETW collection requires Windows (elevated PowerShell / Administrator).")

    userdata_root = args.sandbox / "UserData"
    manifest_path = args.sandbox / "baseline_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing {manifest_path}. Run seedlab.py first.")

    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    etl_path = args.out_dir / f"{args.run_id}.etl"
    xml_path = args.out_dir / f"{args.run_id}.xml"
    events_path = args.out_dir / f"{args.run_id}_events.jsonl"
    meta_path = args.out_dir / f"{args.run_id}_meta.json"
    stop_flag = args.sandbox / "stop_collector.flag"
    marker_path = args.sandbox / "attack_start.json"

    if stop_flag.exists():
        stop_flag.unlink()
    for p in (etl_path, xml_path):
        if p.exists():
            p.unlink()

    subprocess.run(["logman", "stop", args.session_name, "-ets"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    proc_table = snapshot_processes()
    dev_map = build_device_to_drive_map()

    providers_path = args.sandbox / "etw_providers.txt"
    providers_path.write_text(
        f"{FILE_PROVIDER_GUID} {FILE_KEYWORDS_HEX} 0xff\n"
        f"{PROC_PROVIDER_GUID} {PROC_KEYWORDS_HEX} 0xff\n",
        encoding="ascii",
    )
    start_cmd = [
        "logman", "start", args.session_name,
        "-pf", str(providers_path),
        "-ct", "perf",
        "-bs", "1024",
        "-nb", "64", "256",
        "-o", str(etl_path),
        "-ets",
    ]
    res = subprocess.run(start_cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"logman start failed (run PowerShell as Administrator?):\n{res.stdout}\n{res.stderr}"
        )

    anchor_wall = time.time()
    anchor_perf = time.perf_counter()
    print(f"[+] ETW listening ({args.session_name} -> {etl_path})", flush=True)

    try:
        while not stop_flag.exists():
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        proc_table.update(snapshot_processes())
        subprocess.run(["logman", "stop", args.session_name, "-ets"], capture_output=True, text=True)
        if stop_flag.exists():
            stop_flag.unlink()

    perf_elapsed_s = round(time.perf_counter() - anchor_perf, 4)
    wall_elapsed_s = round(time.time() - anchor_wall, 4)
    clock_scale = round(wall_elapsed_s / perf_elapsed_s, 4) if perf_elapsed_s > 0 else 1.0

    tr = subprocess.run(
        ["tracerpt", str(etl_path), "-o", str(xml_path), "-of", "XML", "-lr"],
        capture_output=True, text=True,
    )
    if tr.returncode != 0 or not xml_path.exists():
        raise RuntimeError(f"tracerpt failed:\n{tr.stdout}\n{tr.stderr}")

    events, stats = parse_etw_xml_to_events(
        xml_path=xml_path,
        userdata_root=userdata_root,
        baseline_index=manifest["baseline_index"],
        canary_set=set(manifest["canary_paths"]),
        run_id=args.run_id,
        dev_map=dev_map,
        proc_table=proc_table,
        coalesce_write_ms=args.coalesce_write_ms,
        marker_path=marker_path,
    )

    with open(events_path, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")

    attack_start_ts_wall = None
    attack_start_perf = None
    known_parent_pid = None
    known_writer_pids = []
    if marker_path.exists():
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        attack_start_ts_wall = marker.get("attack_start_ts")
        attack_start_perf = marker.get("attack_start_perf")
        known_parent_pid = marker.get("parent_pid") or marker.get("pid")
        known_writer_pids = marker.get("writer_pids") or ([known_parent_pid] if known_parent_pid else [])
        marker_path.unlink()

    if args.worker_pid_file is not None and args.worker_pid_file.exists():
        pid_info = json.loads(args.worker_pid_file.read_text(encoding="utf-8"))
        known_parent_pid = pid_info.get("parent_pid") or pid_info.get("pid") or known_parent_pid
        known_writer_pids = pid_info.get("writer_pids") or known_writer_pids
        args.worker_pid_file.unlink()

    attack_start_etw_ts = stats.get("attack_start_etw_ts")
    if attack_start_etw_ts is not None:
        attack_start_ts = attack_start_etw_ts
        attack_start_source = "etw_marker"
    elif attack_start_perf is not None:
        attack_start_ts = round(anchor_wall + (attack_start_perf - anchor_perf), 6)
        attack_start_source = "perf_fallback"
    else:
        attack_start_ts = attack_start_ts_wall
        attack_start_source = "wall_fallback" if attack_start_ts_wall is not None else None

    first_ev_ts = events[0]["ts"] if events else None
    attack_onset_to_first_ev_s = (
        round(first_ev_ts - attack_start_etw_ts, 6)
        if (first_ev_ts is not None and attack_start_etw_ts is not None)
        else None
    )

    meta = {
        "collector": "etw_kernel_file_v2",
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
        "collector_start_ts": round(anchor_wall, 6),
        "perf_elapsed_s": perf_elapsed_s,
        "wall_elapsed_s": wall_elapsed_s,
        "wall_to_perf_scale": clock_scale,
        "attack_start_ts": attack_start_ts,
        "attack_start_source": attack_start_source,
        "attack_start_ts_wall": attack_start_ts_wall,
        "attack_start_perf": attack_start_perf,
        "attack_onset_to_first_ev_s": attack_onset_to_first_ev_s,
        "total_events_captured": len(events),
        "total_files_initial": len(manifest["baseline_index"]),
        "canary_paths": manifest["canary_paths"],
        **stats,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    if not args.keep_etl and etl_path.exists():
        etl_path.unlink()
    if not args.keep_xml and xml_path.exists():
        xml_path.unlink()

    print(
        f"[+] Saved {len(events)} ETW events -> {events_path} "
        f"(ud={stats['userdata_span_s']:.2f}s, etw={stats['etw_span_s']:.2f}s, "
        f"perf={perf_elapsed_s:.2f}s, scale={clock_scale:.3f}x, "
        f"onset_gap={attack_onset_to_first_ev_s}, rename_src_unknown={stats['rename_src_unknown']}, "
        f"read_failed={stats['read_failed_count']})",
        flush=True,
    )


if __name__ == "__main__":
    main()
