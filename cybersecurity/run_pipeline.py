import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

RUN_MATRIX = [
    # --- Benign Training / Validation Runs ---
    {"run_id": "benign_zip_01", "label": "benign", "variant": "zip", "held_out": False, "seed": 101},
    {"run_id": "benign_zip_02", "label": "benign", "variant": "zip", "held_out": False, "seed": 102},
    {"run_id": "benign_copy_01", "label": "benign", "variant": "copy", "held_out": False, "seed": 201},
    {"run_id": "benign_copy_02", "label": "benign", "variant": "copy", "held_out": False, "seed": 202},
    {"run_id": "benign_edit_01", "label": "benign", "variant": "edit", "held_out": False, "seed": 301},
    {"run_id": "benign_edit_02", "label": "benign", "variant": "edit", "held_out": False, "seed": 302},
    {"run_id": "benign_photo_01", "label": "benign", "variant": "photo", "held_out": False, "seed": 401},
    {"run_id": "benign_mixed_01", "label": "benign", "variant": "mixed", "held_out": False, "seed": 501},
    {"run_id": "benign_mixed_heldout_01", "label": "benign", "variant": "mixed", "held_out": True, "seed": 599},

    # --- Attack Calibration & Evaluation Runs ---
    {"run_id": "attack_fast_01", "label": "attack", "variant": "fast_full", "held_out": False, "seed": 701, "max_files": 200},
    {"run_id": "attack_fast_02", "label": "attack", "variant": "fast_full", "held_out": False, "seed": 702, "max_files": 200},
    {"run_id": "attack_interleaved_01", "label": "attack", "variant": "interleaved", "held_out": False, "seed": 711, "max_files": 180},
    {"run_id": "attack_multiproc_01", "label": "attack", "variant": "multiprocess", "held_out": False, "seed": 721, "max_files": 240},
    {"run_id": "attack_slow_heldout_01", "label": "attack", "variant": "slow_throttle", "held_out": True, "seed": 801, "max_files": 60},
    {"run_id": "attack_partial_heldout_01", "label": "attack", "variant": "partial_header", "held_out": True, "seed": 811, "max_files": 200},
]


def reset_sandbox(scripts_dir: Path, sandbox: Path) -> None:
    userdata = sandbox / "UserData"
    if userdata.exists():
        shutil.rmtree(userdata)
    for stale_name in ("attack_start.json", "stop_collector.flag"):
        stale = sandbox / stale_name
        if stale.exists():
            stale.unlink()
    subprocess.run([sys.executable, str(scripts_dir / "seedlab.py")], check=True, stdout=subprocess.DEVNULL)


def execute_run(spec: dict, scripts_dir: Path, sandbox: Path, out_dir: Path) -> dict:
    run_id = spec["run_id"]
    label = spec["label"]
    variant = spec["variant"]
    held_out = spec["held_out"]

    print(f"\n=== [{run_id}] label={label} variant={variant} held_out={held_out} ===")
    reset_sandbox(scripts_dir, sandbox)

    collector_cmd = [
        sys.executable,
        str(scripts_dir / "collector.py"),
        "--run-id", run_id,
        "--label", label,
        "--variant", variant,
        "--sandbox", str(sandbox),
        "--out-dir", str(out_dir),
    ]
    if held_out:
        collector_cmd.append("--held-out")

    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if platform.system() == "Windows" else 0
    collector_proc = subprocess.Popen(collector_cmd, creationflags=creationflags)

    time.sleep(1.0)
    if collector_proc.poll() is not None:
        raise RuntimeError(f"collector.py exited early with code {collector_proc.returncode}")

    if label == "benign":
        worker_cmd = [
            sys.executable,
            str(scripts_dir / "benign_workloads.py"),
            "--mode", variant,
            "--seed", str(spec["seed"]),
            "--sandbox", str(sandbox),
        ]
    else:
        worker_cmd = [
            sys.executable,
            str(scripts_dir / "ransom_sim.py"),
            "--variant", variant,
            "--max-files", str(spec.get("max_files", 200)),
            "--seed", str(spec["seed"]),
            "--sandbox", str(sandbox),
        ]

    subprocess.run(worker_cmd, check=True)

    time.sleep(1.5)
    (sandbox / "stop_collector.flag").write_text("stop", encoding="utf-8")
    try:
        collector_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        collector_proc.terminate()
        collector_proc.wait(timeout=3)

    meta_path = out_dir / f"{run_id}_meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        print(f"    -> Captured {meta['total_events_captured']} events | attack_start_ts={meta['attack_start_ts']}")
        return meta
    return {"run_id": run_id, "error": "missing_meta"}


def main():
    parser = argparse.ArgumentParser(description="Automated Telemetry Dataset Generator")
    parser.add_argument("--scripts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    parser.add_argument("--only", help="Run only traces whose run_id contains this substring")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    selected = [r for r in RUN_MATRIX if not args.only or args.only in r["run_id"]]

    summary = []
    for spec in selected:
        summary.append(execute_run(spec, args.scripts_dir, args.sandbox, args.out_dir))

    index_path = args.out_dir / "dataset_index.json"
    index_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[+] Pipeline finished: {len(summary)} runs saved to {args.out_dir}")
    print(f"[+] Master dataset index -> {index_path}")


if __name__ == "__main__":
    main()
