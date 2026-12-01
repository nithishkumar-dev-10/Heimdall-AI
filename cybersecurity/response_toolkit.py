import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

import psutil

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

# Hard safety deny-list: never suspend or terminate critical OS / hypervisor processes
PROTECTED_PROCESSES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
    "explorer.exe", "winlogon.exe", "fontdrvhost.exe", "conhost.exe",
    "vboxservice.exe", "vboxtray.exe", "systemd", "init", "sshd", "bash", "fish",
}


class ResponseToolkit:
    """
    Bounded containment & forensic preservation toolkit for Ransomware EWS.
    All destructive/network actions default to dry_run=True unless explicitly armed.
    """

    def __init__(self, sandbox: Path = DEFAULT_SANDBOX, dry_run: bool = True):
        self.sandbox = sandbox.resolve()
        self.userdata = self.sandbox / "UserData"
        self.quarantine_dir = self.sandbox / "quarantine"
        self.audit_log = self.sandbox / "response_audit.jsonl"
        self.dry_run = dry_run
        self._assert_safe_sandbox()
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def _assert_safe_sandbox(self) -> None:
        resolved = str(self.sandbox).lower()
        if "labsandbox" not in resolved and "lab_sandbox" not in resolved:
            raise RuntimeError(f"SAFETY ABORT: Refusing to run outside LabSandbox: {resolved}")

    def _log_action(self, action: str, target: str, status: str, details: dict) -> dict:
        prev_hash = "0" * 64
        if self.audit_log.exists():
            lines = self.audit_log.read_text(encoding="utf-8").strip().splitlines()
            if lines:
                prev_hash = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()

        record = {
            "ts": round(time.time(), 6),
            "dry_run": self.dry_run,
            "action": action,
            "target": target,
            "status": status,
            "details": details,
            "prev_hash": prev_hash,
        }
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return record

    def snapshot_forensics(self, pid: int, alert_context: dict | None = None) -> dict:
        """Preserve process tree, open handles, and untouched UserData files before kill."""
        ts_tag = int(time.time())
        snap_dir = self.quarantine_dir / f"incident_{ts_tag}_pid_{pid}"
        snap_dir.mkdir(parents=True, exist_ok=True)

        proc_info = {}
        try:
            proc = psutil.Process(pid)
            proc_info = {
                "pid": proc.pid,
                "ppid": proc.ppid(),
                "name": proc.name(),
                "cmdline": proc.cmdline(),
                "cwd": proc.cwd(),
                "create_time": proc.create_time(),
                "io_counters": proc.io_counters()._asdict() if proc.io_counters() else {},
                "children": [{"pid": c.pid, "name": c.name()} for c in proc.children(recursive=True)],
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
            proc_info = {"pid": pid, "error": str(exc)}

        preserved_files = []
        if self.userdata.exists():
            files_backup = snap_dir / "preserved_files"
            files_backup.mkdir(exist_ok=True)
            for root, _, filenames in os.walk(self.userdata):
                for fn in filenames:
                    src = Path(root) / fn
                    if fn == "README_RESTORE.txt" or (not fn.endswith((".locked", ".enc", ".cry")) and len(preserved_files) < 50):
                        rel = src.relative_to(self.userdata)
                        dst = files_backup / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
                        preserved_files.append(str(rel).replace("\\", "/"))

        bundle = {
            "snapshot_ts": ts_tag,
            "process_forensics": proc_info,
            "alert_context": alert_context or {},
            "preserved_sample_count": len(preserved_files),
        }
        (snap_dir / "forensic_bundle.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return self._log_action("SNAPSHOT_FORENSICS", f"pid:{pid}", "success", {"snapshot_dir": str(snap_dir), "preserved": len(preserved_files)})

    def suspend_process_tree(self, pid: int) -> dict:
        """Freeze target PID and child workers immediately (reversible containment)."""
        try:
            proc = psutil.Process(pid)
            name = proc.name().lower()
            if pid <= 4 or pid == os.getpid() or name in PROTECTED_PROCESSES:
                return self._log_action("SUSPEND_PROCESS", f"pid:{pid}", "blocked_protected", {"name": name})

            targets = [proc] + proc.children(recursive=True)
            suspended = []
            for p in targets:
                if p.name().lower() not in PROTECTED_PROCESSES:
                    if not self.dry_run:
                        p.suspend()
                    suspended.append({"pid": p.pid, "name": p.name()})

            return self._log_action("SUSPEND_PROCESS", f"pid:{pid}", "simulated" if self.dry_run else "executed", {"targets": suspended})
        except psutil.NoSuchProcess:
            return self._log_action("SUSPEND_PROCESS", f"pid:{pid}", "not_found", {})

    def terminate_process_tree(self, pid: int) -> dict:
        """Hard-stop malicious process tree after forensic snapshot."""
        try:
            proc = psutil.Process(pid)
            name = proc.name().lower()
            if pid <= 4 or pid == os.getpid() or name in PROTECTED_PROCESSES:
                return self._log_action("TERMINATE_PROCESS", f"pid:{pid}", "blocked_protected", {"name": name})

            targets = proc.children(recursive=True) + [proc]
            killed = []
            for p in targets:
                if p.name().lower() not in PROTECTED_PROCESSES:
                    if not self.dry_run:
                        p.kill()
                    killed.append({"pid": p.pid, "name": p.name()})

            return self._log_action("TERMINATE_PROCESS", f"pid:{pid}", "simulated" if self.dry_run else "executed", {"targets": killed})
        except psutil.NoSuchProcess:
            return self._log_action("TERMINATE_PROCESS", f"pid:{pid}", "not_found", {})

    def isolate_host_network(self, interface_name: str = "Ethernet") -> dict:
        """
        Contain lateral SMB/C2 spread. Defaults to dry_run unless explicitly armed.
        On Windows uses netsh; on Linux uses ip link / nmcli.
        """
        if platform.system() == "Windows":
            cmd = ["netsh", "interface", "set", "interface", interface_name, "admin=disabled"]
        else:
            cmd = ["ip", "link", "set", interface_name, "down"]

        if self.dry_run:
            return self._log_action("ISOLATE_NETWORK", interface_name, "simulated", {"command": " ".join(cmd)})

        res = subprocess.run(cmd, capture_output=True, text=True)
        status = "executed" if res.returncode == 0 else "failed"
        return self._log_action("ISOLATE_NETWORK", interface_name, status, {"returncode": res.returncode, "stderr": res.stderr.strip()})

    def lock_sandbox_directory(self) -> dict:
        """Apply read-only attribute to remaining unencrypted files in LabSandbox\\UserData."""
        locked_count = 0
        if self.userdata.exists():
            for root, _, filenames in os.walk(self.userdata):
                for fn in filenames:
                    if not fn.endswith((".locked", ".enc", ".cry")):
                        fpath = Path(root) / fn
                        if not self.dry_run:
                            os.chmod(fpath, 0o444)
                        locked_count += 1
        return self._log_action("LOCK_DIRECTORY_RO", str(self.userdata), "simulated" if self.dry_run else "executed", {"files_protected": locked_count})

    def execute_playbook(self, severity: str, pid: int, alert_context: dict | None = None) -> list[dict]:
        """Deterministic containment policy router driven by ML + LLM triage verdict."""
        sev = severity.upper()
        actions = []
        if sev == "LOW":
            actions.append(self._log_action("MONITOR_ONLY", f"pid:{pid}", "logged", alert_context or {}))
        elif sev == "MEDIUM":
            actions.append(self.snapshot_forensics(pid, alert_context))
            actions.append(self.suspend_process_tree(pid))
        elif sev in {"HIGH", "CRITICAL"}:
            actions.append(self.snapshot_forensics(pid, alert_context))
            actions.append(self.suspend_process_tree(pid))
            actions.append(self.lock_sandbox_directory())
            actions.append(self.terminate_process_tree(pid))
            if sev == "CRITICAL":
                actions.append(self.isolate_host_network())
        else:
            raise ValueError(f"Unknown severity tier: {severity}")
        return actions


def main():
    parser = argparse.ArgumentParser(description="Ransomware EWS Containment Toolkit")
    parser.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], required=True)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--arm", action="store_true", help="Execute live actions (default is dry-run)")
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX)
    args = parser.parse_args()

    tk = ResponseToolkit(sandbox=args.sandbox, dry_run=not args.arm)
    results = tk.execute_playbook(args.severity, args.pid, {"trigger": "cli_test"})
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()