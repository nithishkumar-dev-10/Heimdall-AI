# MITRE ATT&CK Playbook: T1490 — Inhibit System Recovery

## Tactic & Technique Metadata
- **Technique ID:** T1490
- **Tactic:** Impact (TA0040)
- **Role in Kill Chain:** Deleting Volume Shadow Copies (`vssadmin delete shadows`), disabling Windows Recovery (`bcdedit`), or wiping local backup folders (`Backups/Archive_Notes`) immediately before or during encryption.

## Behavioral Telemetry Indicators
1. **Backup Directory Targeting:** Rapid `MODIFY`, `RENAME`, or `DELETE` bursts inside `Backups/` or `Archive_Notes/` ahead of general user directories.
2. **Recovery Decoy Tampering:** Modification or deletion of `.sys_recovery_keys.txt` decoy files.
3. **Suspicious Child Process Lineage:** `vssadmin.exe`, `wbadmin.exe`, `wmic.exe`, or `powershell.exe` spawned with shadow-deletion flags (`delete shadows`, `shadowcopy delete`).

## Tiered Response Procedure
- **HIGH / CRITICAL:** Immediate `snapshot_forensics(pid)` -> `terminate_process_tree(pid)` -> `isolate_host_network()`. Verify intact files in `C:\LabSandbox\quarantine` and restore from offline/immutable backup snapshot.
