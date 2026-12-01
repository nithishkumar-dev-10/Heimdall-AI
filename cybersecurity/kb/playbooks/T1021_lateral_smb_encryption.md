# MITRE ATT&CK Playbook: T1021 — Remote Services (SMB / Lateral Encryption)

## Tactic & Technique Metadata
- **Technique ID:** T1021 (T1021.002 — SMB/Windows Admin Shares)
- **Tactic:** Lateral Movement (TA0008)
- **Role in Kill Chain:** Encrypting mapped network shares or propagating payloads from an infected endpoint to peer hosts over SMB (`TCP/445`).

## Behavioral Telemetry Indicators
1. **High-Throughput Remote/Shared Write Attribution:** Sustained `write_bytes` burst from a single non-system process across shared directories.
2. **Multi-Worker Parallelism (`multiprocess`):** Multiple worker PIDs under a shared `ppid` simultaneously encrypting disjoint file shards to maximize I/O saturation.

## Tiered Response Procedure
- **CRITICAL:** Execute `snapshot_forensics(pid)` -> `terminate_process_tree(pid)` -> `isolate_host_network()` immediately to sever `TCP/445` sessions before peer endpoints are encrypted.
