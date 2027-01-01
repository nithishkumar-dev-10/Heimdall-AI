import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import time
import zipfile
import zlib
from pathlib import Path

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

CANARY_PREFIXES = ("00_AAA_", ".sys_recovery_", "~lock_")


def is_canary_name(filename: str) -> bool:
    return filename.startswith(CANARY_PREFIXES)


def collect_normal_files(userdata_root: Path) -> list[Path]:
    files = []
    for root, _, filenames in os.walk(userdata_root):
        for fn in filenames:
            if not is_canary_name(fn):
                files.append(Path(root) / fn)
    return sorted(files)


def _make_installer_payload(rng: random.Random, ext: str) -> bytes:
    """Generates realistic installer artifacts (binary blobs, compressed paks, config JSON/INI)."""
    if ext in {".dll", ".exe", ".bin"}:
        # PE-like stub + structured padding + high-entropy code/resource bytes
        header = b"MZ\x90\x00" + rng.randbytes(60)
        pad = b"\x00" * rng.randint(512, 4096)
        body = rng.randbytes(rng.randint(8_192, 40_960))
        return header + pad + body
    if ext in {".pak", ".cab", ".dat"}:
        # Compressed resource pack (~7.4-7.95 Shannon entropy)
        raw = (f"asset_bundle_{rng.randint(1000,9999)}_".encode() * rng.randint(80, 200)) + rng.randbytes(
            rng.randint(4_096, 24_576)
        )
        return zlib.compress(raw, level=6)
    if ext == ".json":
        return json.dumps(
            {
                "component": f"mod_{rng.randint(10, 999)}",
                "version": f"{rng.randint(1,4)}.{rng.randint(0,12)}.{rng.randint(0,99)}",
                "enabled": True,
                "flags": [f"opt_{i}" for i in range(rng.randint(3, 10))],
            },
            indent=2,
        ).encode("utf-8")
    lines = [
        f"key_{i}=value_{rng.randint(1000, 99999)}\n"
        for i in range(rng.randint(20, 100))
    ]
    return "".join(lines).encode("utf-8")


def workload_zip_archive(userdata_root: Path, rng: random.Random) -> None:
    """High-entropy output test: compresses two subdirectories into a single .zip archive."""
    targets = [userdata_root / "Finance", userdata_root / "Projects"]
    out_zip = userdata_root / "Backups" / f"quarterly_export_{rng.randint(100, 999)}.zip"
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for folder in targets:
            if not folder.exists():
                continue
            for root, _, filenames in os.walk(folder):
                for fn in filenames:
                    if is_canary_name(fn):
                        continue
                    full_path = Path(root) / fn
                    arcname = full_path.relative_to(userdata_root)
                    zf.write(full_path, arcname)
                    time.sleep(0.002)
    print(f"[+] ZIP archive completed -> {out_zip.name}")


def workload_bulk_copy(userdata_root: Path, rng: random.Random) -> None:
    """High-I/O rate test: copies 120 files into a staging backup folder without altering originals."""
    files = collect_normal_files(userdata_root)
    sample = rng.sample(files, min(120, len(files)))
    staging = userdata_root / "Backups" / f"sync_copy_{rng.randint(100, 999)}"
    staging.mkdir(parents=True, exist_ok=True)

    for src in sample:
        dst = staging / src.name
        shutil.copy2(src, dst)
        time.sleep(0.003)
    print(f"[+] Bulk copy completed ({len(sample)} files) -> {staging.name}")


def workload_normal_edits(userdata_root: Path, rng: random.Random) -> None:
    """Low-entropy human edit pattern: appends notes and renames a small subset of working docs."""
    text_like = [
        f for f in collect_normal_files(userdata_root)
        if f.suffix.lower() in {".txt", ".csv", ".docx", ".xlsx"}
    ]
    sample = rng.sample(text_like, min(35, len(text_like)))

    for fpath in sample:
        with open(fpath, "ab") as f:
            f.write(b"\nReviewed and approved by department lead. Status: FINAL.\n")
        time.sleep(rng.uniform(0.02, 0.08))

        if rng.random() < 0.25:
            new_name = fpath.with_name(f"{fpath.stem}_v2{fpath.suffix}")
            if not new_name.exists():
                fpath.rename(new_name)
    print(f"[+] Normal document edits completed ({len(sample)} files)")


def workload_photo_import(userdata_root: Path, rng: random.Random) -> None:
    """Media batch import: writes 60 new moderate-entropy image/asset files into Media/."""
    media_dir = userdata_root / "Media" / f"Import_Batch_{rng.randint(10, 99)}"
    media_dir.mkdir(parents=True, exist_ok=True)

    existing_pngs = [f for f in collect_normal_files(userdata_root) if f.suffix.lower() == ".png"]
    if not existing_pngs:
        return

    for i in range(60):
        template = rng.choice(existing_pngs)
        dst = media_dir / f"IMG_{2026000 + i}.png"
        shutil.copyfile(template, dst)
        time.sleep(0.004)
    print(f"[+] Photo import completed (60 images) -> {media_dir.name}")


def workload_install(userdata_root: Path, rng: random.Random) -> None:
    """
    Software installer hard-negative: bursts high-entropy binaries (.dll/.exe/.pak) via
    .tmp staging -> atomic rename into a fresh app folder, logs progress, and cleans temp files.
    Never modifies existing user documents or canary files.
    """
    pkg_id = rng.randint(1000, 9999)
    staging_dir = userdata_root / "Apps_Staging" / f"tmp_pkg_{pkg_id}"
    install_dir = userdata_root / "Apps" / f"DesktopSuite_{pkg_id}"
    staging_dir.mkdir(parents=True, exist_ok=True)
    install_dir.mkdir(parents=True, exist_ok=True)

    ext_pool = [".dll", ".dll", ".exe", ".pak", ".cab", ".dat", ".bin", ".json", ".ini", ".txt", ".xml"]
    file_count = rng.randint(60, 100)
    log_path = install_dir / "install.log"
    manifest_entries = []

    log_path.write_text(f"[INSTALL START] package=DesktopSuite_{pkg_id} files={file_count}\n", encoding="utf-8")

    for i in range(file_count):
        ext = rng.choice(ext_pool)
        stem = f"lib_component_{i:03d}" if ext in {".dll", ".bin"} else f"pkg_item_{i:03d}"
        tmp_path = staging_dir / f"{stem}.tmp"
        final_path = install_dir / f"{stem}{ext}"

        payload = _make_installer_payload(rng, ext)
        tmp_path.write_bytes(payload)
        time.sleep(rng.uniform(0.002, 0.007))
        tmp_path.rename(final_path)

        manifest_entries.append({"file": final_path.name, "size": len(payload), "ext": ext})
        if i % 15 == 0:
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(f"Installed {i + 1}/{file_count}: {final_path.name}\n")

    # Drop short-lived staging files and delete them during installer cleanup
    for j in range(3):
        temp_clean = staging_dir / f"cleanup_{j}.tmp"
        temp_clean.write_bytes(b"INSTALLER_SCRATCH_" + rng.randbytes(128))
        time.sleep(0.002)
        temp_clean.unlink()

    manifest_path = install_dir / "uninstall_manifest.json"
    manifest_path.write_text(json.dumps(manifest_entries, indent=2), encoding="utf-8")
    with open(log_path, "a", encoding="utf-8") as lf:
        lf.write("[INSTALL COMPLETE] status=OK\n")

    print(f"[+] Software install completed ({file_count} files) -> {install_dir.name}")


def workload_backup(userdata_root: Path, rng: random.Random) -> None:
    """
    Realistic incremental backup hard-negative: reads existing normal files across folders,
    writes high-entropy compressed backup chunks via .partial -> .bak atomic commits,
    mirrors a small subset of recent docs, writes catalog + SHA-256 checksums, and removes lockfile.
    Original user documents and canaries are never modified.
    """
    snap_id = rng.randint(1000, 9999)
    snap_dir = userdata_root / "Backups" / f"Snapshot_2026_{snap_id}"
    mirror_dir = snap_dir / "mirrored_docs"
    snap_dir.mkdir(parents=True, exist_ok=True)
    mirror_dir.mkdir(parents=True, exist_ok=True)

    lock_file = snap_dir / "backup_session.lock"
    lock_file.write_text(f"pid={os.getpid()}\nsnap_id={snap_id}\n", encoding="utf-8")

    files = collect_normal_files(userdata_root)
    # Exclude Backups/ and Apps_Staging/ to avoid recursive self-archiving
    source_files = [
        f for f in files
        if "Backups" not in f.relative_to(userdata_root).parts
        and "Apps_Staging" not in f.relative_to(userdata_root).parts
    ]
    sample = rng.sample(source_files, min(rng.randint(85, 135), len(source_files)))

    # Phase 1: Pack files into compressed volume chunks (.partial -> .bak atomic rename)
    num_chunks = rng.randint(6, 12)
    chunks = [sample[i::num_chunks] for i in range(num_chunks)]
    catalog = {"snap_id": snap_id, "chunks": [], "mirrored_count": 0}
    checksum_lines = []

    for c_idx, chunk_files in enumerate(chunks):
        if not chunk_files:
            continue
        raw_blob = bytearray()
        for src in chunk_files:
            try:
                raw_blob.extend(src.read_bytes()[:16384])
            except OSError:
                continue

        compressed = zlib.compress(bytes(raw_blob), level=6)
        partial_path = snap_dir / f"vol_{c_idx:03d}.partial"
        final_path = snap_dir / f"vol_{c_idx:03d}.bak"

        partial_path.write_bytes(compressed)
        time.sleep(rng.uniform(0.005, 0.015))
        partial_path.rename(final_path)

        digest = hashlib.sha256(compressed).hexdigest()
        checksum_lines.append(f"{digest}  {final_path.name}\n")
        catalog["chunks"].append({"name": final_path.name, "files": len(chunk_files), "size": len(compressed)})

    # Phase 2: Incremental mirror of a subset of files (.copytmp -> original extension)
    mirror_subset = rng.sample(sample, min(rng.randint(25, 45), len(sample)))
    for src in mirror_subset:
        tmp_dst = mirror_dir / f"{src.name}.copytmp"
        final_dst = mirror_dir / src.name
        shutil.copy2(src, tmp_dst)
        time.sleep(rng.uniform(0.002, 0.006))
        tmp_dst.rename(final_dst)
    catalog["mirrored_count"] = len(mirror_subset)

    # Phase 3: Write backup catalog & checksum index, then remove session lockfile
    (snap_dir / "checksums.sha256").write_text("".join(checksum_lines), encoding="utf-8")
    (snap_dir / "backup_catalog.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    if lock_file.exists():
        lock_file.unlink()

    print(
        f"[+] Incremental backup completed ({len(catalog['chunks'])} .bak volumes, "
        f"{catalog['mirrored_count']} mirrored) -> {snap_dir.name}"
    )


def workload_mixed_session(userdata_root: Path, rng: random.Random) -> None:
    """Realistic multi-task user session combining edits, copy, and ZIP export."""
    workload_normal_edits(userdata_root, rng)
    workload_bulk_copy(userdata_root, rng)
    workload_zip_archive(userdata_root, rng)


WORKLOADS = {
    "zip": workload_zip_archive,
    "copy": workload_bulk_copy,
    "edit": workload_normal_edits,
    "photo": workload_photo_import,
    "mixed": workload_mixed_session,
    "install": workload_install,
    "backup": workload_backup,
}


def main():
    parser = argparse.ArgumentParser(description="Benign Workload Generator for False-Positive Testing")
    parser.add_argument("--mode", choices=list(WORKLOADS.keys()), required=True)
    parser.add_argument("--seed", type=int, default=100)
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--pid-file", type=Path, default=None, help="Optional JSON path to record known worker PID")
    args = parser.parse_args()

    userdata_root = args.sandbox / "UserData"
    if not userdata_root.exists():
        raise FileNotFoundError(f"Missing {userdata_root}. Run seedlab.py first.")

    if args.pid_file is not None:
        args.pid_file.write_text(
            json.dumps(
                {
                    "role": "benign_worker",
                    "mode": args.mode,
                    "parent_pid": os.getpid(),
                    "writer_pids": [os.getpid()],
                    "start_ts": round(time.time(), 6),
                }
            ),
            encoding="utf-8",
        )

    rng = random.Random(args.seed)
    print(f"[*] Running benign workload '{args.mode}' on {userdata_root} (seed={args.seed}, pid={os.getpid()})...")
    t0 = time.time()
    WORKLOADS[args.mode](userdata_root, rng)
    print(f"[+] Finished '{args.mode}' in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
