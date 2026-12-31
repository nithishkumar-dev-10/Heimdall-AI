import argparse
import json
import os
import platform
import random
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

# All 7 benign workloads (includes Step #5 'install' and 'backup')
BENIGN_VARIANTS = ["zip", "copy", "edit", "photo", "mixed", "install", "backup"]

# (variant, default_held_out, min_max_files, max_max_files)
# slow_throttle & partial_header remain held_out=True by default to match Step 1 schema.
# Keep brand-new blind held-out variants in a separate folder for Step 4.
ATTACK_VARIANTS = [
    ("fast_full", False, 150, 220),
    ("interleaved", False, 140, 200),
    ("multiprocess", False, 180, 240),
    ("slow_throttle", True, 40, 65),
    ("partial_header", True, 150, 220),
]


def _clear_readonly_and_retry(func, path):
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def reset_sandbox(scripts_dir: Path, sandbox: Path, sandbox_seed: int, files_per_dir: int) -> None:
    userdata = sandbox / "UserData"
    if userdata.exists():
        # Retry loop handles transient Windows Defender / SearchIndexer locks between 150+ runs
        for attempt in range(6):
            try:
                if sys.version_info >= (3, 12):
                    shutil.rmtree(userdata, onexc=lambda fn, p, exc: _clear_readonly_and_retry(fn, p))
                else:
                    shutil.rmtree(userdata, onerror=lambda fn, p, exc: _clear_readonly_and_retry(fn, p))
                break
            except OSError:
                if attempt == 5:
                    raise
                time.sleep(0.4)

    for stale_name in ("attack_start.json", "stop_collector.flag", "worker_pids.json"):
        stale = sandbox / stale_name
        if stale.exists():
            stale.unlink()

    subprocess.run(
        [
            sys.executable,
            str(scripts_dir / "seedlab.py"),
            "--seed", str(sandbox_seed),
            "--files-per-dir", str(files_per_dir),
            "--sandbox", str(sandbox),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def build_run_matrix(
    benign_runs: int,
    attack_runs: int,
    base_seed: int,
    all_train: bool = False,
) -> list[dict]:
    """Generates collision-free multi-seed run specifications across all benign & attack modes."""
    specs: list[dict] = []
    slot = 0

    for variant in BENIGN_VARIANTS:
        slot += 1
        for i in range(1, benign_runs + 1):
            sandbox_seed = base_seed * 100 + slot * 10_000 + i
            workload_seed = base_seed * 100 + slot * 10_000 + 5_000 + i
            specs.append({
                "run_id": f"benign_{variant}_{i:03d}",
                "label": "benign",
                "variant": variant,
                "held_out": False,
                "is_validation": False,
                "sandbox_seed": sandbox_seed,
                "seed": workload_seed,
            })

    for variant, default_held_out, lo_files, hi_files in ATTACK_VARIANTS:
        slot += 1
        is_held_out = False if all_train else default_held_out
        suffix = "_heldout" if is_held_out else ""
        for i in range(1, attack_runs + 1):
            sandbox_seed = base_seed * 100 + slot * 10_000 + i
            workload_seed = base_seed * 100 + slot * 10_000 + 5_000 + i
            max_files = random.Random(workload_seed).randint(lo_files, hi_files)
            specs.append({
                "run_id": f"attack_{variant}{suffix}_{i:03d}",
                "label": "attack",
                "variant": variant,
                "held_out": is_held_out,
                "is_validation": False,
                "sandbox_seed": sandbox_seed,
                "seed": workload_seed,
                "max_files": max_files,
            })

    return specs


def is_run_complete(out_dir: Path, run_id: str) -> bool:
    ev_path = out_dir / f"{run_id}_events.jsonl"
    meta_path = out_dir / f"{run_id}_meta.json"
    if not ev_path.exists() or not meta_path.exists():
        return False
    if ev_path.stat().st_size == 0 or meta_path.stat().st_size == 0:
        return False
    try:
        json.loads(meta_path.read_text(encoding="utf-8"))
        return True
    except (OSError, json.JSONDecodeError):
        return False


def write_dataset_index(out_dir: Path) -> Path:
    """Rebuilds dataset_index.json atomically from all *_meta.json files in out_dir."""
    meta_files = sorted(out_dir.glob("*_meta.json"))
    summary = []
    for mp in meta_files:
        try:
            summary.append(json.loads(mp.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue

    index_path = out_dir / "dataset_index.json"
    tmp_path = out_dir / "dataset_index.json.tmp"
    tmp_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    os.replace(tmp_path, index_path)
    return index_path


def execute_run(
    spec: dict,
    scripts_dir: Path,
    sandbox: Path,
    out_dir: Path,
    files_per_dir: int,
    decoy_mode: bool = False,
) -> dict:
    run_id = spec["run_id"]
    label = spec["label"]
    variant = spec["variant"]
    held_out = spec["held_out"]
    is_validation = spec.get("is_validation", False)
    sandbox_seed = spec["sandbox_seed"]
    workload_seed = spec["seed"]

    print(
        f"\n=== [{run_id}] label={label} variant={variant} held_out={held_out} "
        f"sbx_seed={sandbox_seed} seed={workload_seed} ==="
    )
    t0 = time.time()
    reset_sandbox(scripts_dir, sandbox, sandbox_seed=sandbox_seed, files_per_dir=files_per_dir)

    pid_file = sandbox / "worker_pids.json"
    collector_cmd = [
        sys.executable,
        str(scripts_dir / "etw_collector.py"),
        "--run-id", run_id,
        "--label", label,
        "--variant", variant,
        "--seed", str(workload_seed),
        "--worker-pid-file", str(pid_file),
        "--sandbox", str(sandbox),
        "--out-dir", str(out_dir),
    ]
    if held_out:
        collector_cmd.append("--held-out")
    if is_validation:
        collector_cmd.append("--is-validation")

    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if platform.system() == "Windows" else 0
    collector_proc = subprocess.Popen(
        collector_cmd,
        creationflags=creationflags,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    decoy_proc = None
    decoy_pid = None
    decoy_log = sandbox / "decoy_heartbeat.log"
    worker_pid = None

    try:
        deadline = time.perf_counter() + 15.0
        ready = False
        while time.perf_counter() < deadline:
            line = collector_proc.stdout.readline()
            if line:
                print(line.rstrip(), flush=True)
                if '[+] ETW listening' in line:
                    ready = True
                    break
            elif collector_proc.poll() is not None:
                raise RuntimeError(f'etw_collector.py exited early with code {collector_proc.returncode}')
        if not ready:
            raise RuntimeError('Timed out waiting for [+] ETW listening')

        if decoy_mode:
            decoy_code = (
                "import time, pathlib; "
                f"p = pathlib.Path(r'{decoy_log}'); "
                "i = 0\n"
                "while True:\n"
                "    p.write_text(f'decoy_tick={i}\\n' + 'x'*256, encoding='utf-8')\n"
                "    i += 1\n"
                "    time.sleep(0.25)\n"
            )
            decoy_proc = subprocess.Popen([sys.executable, "-c", decoy_code], creationflags=creationflags)
            decoy_pid = decoy_proc.pid
            time.sleep(0.3)

        if label == "benign":
            worker_cmd = [
                sys.executable,
                str(scripts_dir / "benign_workloads.py"),
                "--mode", variant,
                "--seed", str(workload_seed),
                "--sandbox", str(sandbox),
                "--pid-file", str(pid_file),
            ]
        else:
            worker_cmd = [
                sys.executable,
                str(scripts_dir / "ransom_sim.py"),
                "--variant", variant,
                "--max-files", str(spec.get("max_files", 200)),
                "--seed", str(workload_seed),
                "--sandbox", str(sandbox),
                "--pid-file", str(pid_file),
            ]

        worker_proc = subprocess.Popen(worker_cmd, creationflags=creationflags)
        worker_pid = worker_proc.pid
        ret = worker_proc.wait()
        if ret != 0:
            raise subprocess.CalledProcessError(ret, worker_cmd)

        time.sleep(1.5)
    finally:
        if decoy_proc is not None:
            decoy_proc.terminate()
            try:
                decoy_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                decoy_proc.kill()
        if decoy_log.exists():
            decoy_log.unlink()

        (sandbox / "stop_collector.flag").write_text("stop", encoding="utf-8")
        try:
            collector_proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            collector_proc.terminate()
            collector_proc.wait(timeout=3)

    meta_path = out_dir / f"{run_id}_meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if not meta.get("known_parent_pid") and worker_pid is not None:
            meta["known_parent_pid"] = worker_pid
        if not meta.get("known_writer_pids") and worker_pid is not None:
            meta["known_writer_pids"] = [worker_pid]
        if decoy_pid is not None:
            meta["known_decoy_pid"] = decoy_pid
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        elapsed = round(time.time() - t0, 2)
        print(
            f"    -> {meta['total_events_captured']} events | {elapsed:.1f}s | "
            f"known_writer_pids={meta['known_writer_pids']} | attack_start_ts={meta['attack_start_ts']}"
        )
        return meta
    return {"run_id": run_id, "error": "missing_meta"}


def run_pid_validation_suite(scripts_dir: Path, sandbox: Path, validation_dir: Path, files_per_dir: int) -> None:
    """Step #9: Runs controlled known-PID validation traces with a competing decoy process."""
    validation_dir.mkdir(parents=True, exist_ok=True)
    val_specs = [
        {
            "run_id": "validation_known_pid_single_01",
            "label": "attack",
            "variant": "fast_full",
            "held_out": False,
            "is_validation": True,
            "sandbox_seed": 99001,
            "seed": 99501,
            "max_files": 90,
        },
        {
            "run_id": "validation_known_pid_multiproc_01",
            "label": "attack",
            "variant": "multiprocess",
            "held_out": False,
            "is_validation": True,
            "sandbox_seed": 99002,
            "seed": 99502,
            "max_files": 120,
        },
    ]

    report_rows = []
    for spec in val_specs:
        meta = execute_run(
            spec,
            scripts_dir=scripts_dir,
            sandbox=sandbox,
            out_dir=validation_dir,
            files_per_dir=files_per_dir,
            decoy_mode=True,
        )
        ev_path = validation_dir / f"{spec['run_id']}_events.jsonl"
        events = [json.loads(line) for line in ev_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        writer_pids = set(meta.get("known_writer_pids") or [])
        parent_pid = meta.get("known_parent_pid")
        decoy_pid = meta.get("known_decoy_pid")

        total = len(events)
        exact = sum(1 for e in events if e.get("pid") in writer_pids)
        parent_hits = sum(1 for e in events if parent_pid and e.get("pid") == parent_pid)
        decoy_hits = sum(1 for e in events if decoy_pid and e.get("pid") == decoy_pid)
        unknown = sum(1 for e in events if int(e.get("pid", 0)) == 0)
        other = max(0, total - exact - decoy_hits - unknown)
        other_pids = sorted({
            int(e.get("pid", 0)) for e in events
            if e.get("pid") not in writer_pids and e.get("pid") != decoy_pid and int(e.get("pid", 0)) != 0
        })

        report_rows.append({
            "run_id": spec["run_id"],
            "variant": spec["variant"],
            "known_parent_pid": parent_pid,
            "known_writer_pids": sorted(writer_pids),
            "known_decoy_pid": decoy_pid,
            "total_events": total,
            "exact_writer_pid_matches": exact,
            "exact_writer_accuracy_pct": round(100.0 * exact / max(total, 1), 2),
            "parent_pid_matches": parent_hits,
            "decoy_pid_misattributions": decoy_hits,
            "unknown_pid_events": unknown,
            "other_pid_events": other,
            "observed_other_pids": other_pids[:10],
        })

    report_path = validation_dir / "pid_validation_report.json"
    report_path.write_text(json.dumps(report_rows, indent=2), encoding="utf-8")

    print("\n=== Known-PID Attribution Validation Report (#9) ===")
    for r in report_rows:
        print(
            f"  {r['run_id']}: {r['exact_writer_pid_matches']}/{r['total_events']} "
            f"({r['exact_writer_accuracy_pct']}%) matched known_writer_pids={r['known_writer_pids']} | "
            f"decoy_hits={r['decoy_pid_misattributions']} | unknown={r['unknown_pid_events']} | "
            f"other={r['other_pid_events']} {r['observed_other_pids']}"
        )
    print(f"[+] Validation artifacts saved -> {validation_dir}")
    print(f"[+] Validation scorecard       -> {report_path}")


def main():
    parser = argparse.ArgumentParser(description="Multi-Seed Automated Telemetry Dataset Generator")
    parser.add_argument("--scripts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SANDBOX / "traces")
    parser.add_argument("--validation-dir", type=Path, default=DEFAULT_SANDBOX / "validation")
    parser.add_argument("--benign-runs", type=int, default=20, help="Runs per benign workload (Step 2 target: >=20)")
    parser.add_argument("--attack-runs", type=int, default=10, help="Runs per attack variant (Step 2 target: >=10)")
    parser.add_argument("--base-seed", type=int, default=1000, help="Base seed offset for collision-free seeds")
    parser.add_argument("--files-per-dir", type=int, default=80, help="Files per UserData subdir")
    parser.add_argument("--all-train", action="store_true", help="Flag slow_throttle/partial_header as held_out=False")
    parser.add_argument("--only", help="Run only traces whose run_id contains this substring")
    parser.add_argument("--resume", action="store_true", help="Skip runs with valid existing *_events.jsonl & *_meta.json")
    parser.add_argument("--dry-run", action="store_true", help="Print planned matrix without executing")
    parser.add_argument("--run-pid-validation", action="store_true", help="Run Step #9 known-PID validation suite")
    parser.add_argument("--skip-dataset", action="store_true", help="Skip main multi-seed batch (use with --run-pid-validation)")
    args = parser.parse_args()

    if not args.skip_dataset:
        all_specs = build_run_matrix(
            benign_runs=args.benign_runs,
            attack_runs=args.attack_runs,
            base_seed=args.base_seed,
            all_train=args.all_train,
        )
        selected = [r for r in all_specs if not args.only or args.only in r["run_id"]]

        benign_cnt = sum(1 for r in selected if r["label"] == "benign")
        attack_cnt = sum(1 for r in selected if r["label"] == "attack")
        heldout_cnt = sum(1 for r in selected if r["held_out"])
        print(
            f"[*] Planned batch: {len(selected)} runs "
            f"(benign={benign_cnt}, attack={attack_cnt}, legacy_held_out={heldout_cnt})"
        )
        print(f"[*] Output dir   : {args.out_dir}")
        if args.dry_run:
            for sample in selected[:5]:
                print("    sample:", sample)
            print("    ...")
            for sample in selected[-3:]:
                print("    sample:", sample)
            if args.run_pid_validation:
                print(f"[*] Would also run 2 known-PID validation traces -> {args.validation_dir}")
            return

        args.out_dir.mkdir(parents=True, exist_ok=True)
        batch_t0 = time.time()
        skipped = 0
        ran = 0

        for idx, spec in enumerate(selected, start=1):
            if args.resume and is_run_complete(args.out_dir, spec["run_id"]):
                skipped += 1
                continue
            print(f"\n>>> Progress: [{idx}/{len(selected)}] (ran={ran}, skipped={skipped})")
            execute_run(
                spec,
                scripts_dir=args.scripts_dir,
                sandbox=args.sandbox,
                out_dir=args.out_dir,
                files_per_dir=args.files_per_dir,
            )
            ran += 1
            write_dataset_index(args.out_dir)

        index_path = write_dataset_index(args.out_dir)
        elapsed_min = round((time.time() - batch_t0) / 60.0, 2)
        print(f"\n[+] Multi-seed batch finished in {elapsed_min} min (ran={ran}, skipped={skipped})")
        print(f"[+] Master dataset index -> {index_path}")

    if args.run_pid_validation:
        if args.dry_run:
            print(f"[*] Would run 2 known-PID validation traces -> {args.validation_dir}")
        else:
            run_pid_validation_suite(
                scripts_dir=args.scripts_dir,
                sandbox=args.sandbox,
                validation_dir=args.validation_dir,
                files_per_dir=args.files_per_dir,
            )


if __name__ == "__main__":
    main()
