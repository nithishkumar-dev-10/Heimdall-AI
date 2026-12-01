import argparse
import os
import platform
import random
import shutil
import time
import zipfile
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
}


def main():
    parser = argparse.ArgumentParser(description="Benign Workload Generator for False-Positive Testing")
    parser.add_argument("--mode", choices=list(WORKLOADS.keys()), required=True)
    parser.add_argument("--seed", type=int, default=100)
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    args = parser.parse_args()

    userdata_root = args.sandbox / "UserData"
    if not userdata_root.exists():
        raise FileNotFoundError(f"Missing {userdata_root}. Run seedlab.py first.")

    rng = random.Random(args.seed)
    print(f"[*] Running benign workload '{args.mode}' on {userdata_root}...")
    t0 = time.time()
    WORKLOADS[args.mode](userdata_root, rng)
    print(f"[+] Finished '{args.mode}' in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
