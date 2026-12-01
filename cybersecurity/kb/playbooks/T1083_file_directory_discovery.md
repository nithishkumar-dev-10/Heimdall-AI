# MITRE ATT&CK Playbook: T1083 — File and Directory Discovery

## Tactic & Technique Metadata
- **Technique ID:** T1083
- **Tactic:** Discovery (TA0007)
- **Role in Kill Chain:** Pre-encryption enumeration of user directories (`Finance/`, `Projects/`, `HR_Admin/`, `Backups/`) to prioritize high-value documents and shared folders.

## Behavioral Telemetry Indicators
1. **Lexicographical / Depth-First Traversal:** Sequential touches across multiple `dir_depth` levels (`0 -> 1 -> 2`) within a short rolling window (`5s - 10s`).
2. **Early Canary Hit:** Because decoy files use lexicographically early prefixes (`00_AAA_credentials_master.xlsx`, `.sys_recovery_keys.txt`, `~lock_executive_payroll_2026.docx`), automated directory walkers strike canaries within the first seconds of traversal.
3. **High Directory Fan-Out:** Single `pid` / `ppid` modifying files across `>= 3` distinct top-level subdirectories inside a 10-second window.

## Tiered Response Procedure
- **LOW / MEDIUM:** If directory fan-out occurs without entropy surge (e.g., `interleaved` read-heavy reconnaissance), elevate window risk score and arm canary tripwire for immediate `HIGH` escalation on first write.
- **HIGH:** On first canary `MODIFY` or `RENAME`, trigger `snapshot_forensics(pid)` and `suspend_process_tree(pid)` before deeper subdirectories are encrypted.
