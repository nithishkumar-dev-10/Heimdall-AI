# MITRE ATT&CK Playbook: T1486 — Data Encrypted for Impact

## Tactic & Technique Metadata
- **Technique ID:** T1486
- **Tactic:** Impact (TA0040)
- **Sub-variants Covered:** Full-file stream encryption (`fast_full`), intermittent/partial header encryption (`partial_header`), low-and-slow throttled encryption (`slow_throttle`), and multi-worker parallel encryption (`multiprocess`).

## Behavioral Telemetry Indicators
1. **Entropy Surge:** Mean `entropy_delta >= +2.0` bits/byte on structured documents (`.docx`, `.xlsx`, `.pdf`, `.txt`, `.csv`), pushing `entropy_after` into `7.85 - 8.00` (or localized header spike on `partial_header`).
2. **Mass Extension Mutation:** Burst of `RENAME` operations appending uniform non-standard suffixes (`.locked`, `.enc`, `.cry`) with `ext_changed == true`.
3. **Canary Decoy Trip:** Any `MODIFY`, `RENAME`, or `DELETE` targeting `00_AAA_*`, `.sys_recovery_*`, or `~lock_*` files.
4. **Ransom Note Drop:** Creation of `README_RESTORE.txt` or `DECRYPT_*` files across traversed directories.

## False-Positive Differentiation (Benign Exclusions)
- **Single-Archive Compression (`benign_zip`):** High entropy (`~7.9`) occurs inside **one** newly created `.zip`/`.7z` output file while source documents remain unmodified and unrenamed.
- **Bulk File Copy / Sync (`benign_copy`, `benign_photo`):** High `CREATE` rate with `entropy_delta ~= 0.0` and zero canary modifications.
- **Routine Document Edits (`benign_edit`):** Low `entropy_delta` (`< +0.2`), low event rate, and standard versioned renames (`_v2.docx`).

## Tiered Response Procedure
- **MEDIUM (Suspected / Throttled):** Capture `snapshot_forensics(pid)` and run `suspend_process_tree(pid)` to freeze encryption while preserving memory/handles for analyst confirmation.
- **HIGH (Confirmed Encryption / Canary Trip):** Execute `snapshot_forensics(pid)` -> `suspend_process_tree(pid)` -> `lock_sandbox_directory()` -> `terminate_process_tree(pid)`.
- **CRITICAL (Multi-process / Rapid Spread):** Execute all `HIGH` steps plus `isolate_host_network()` to block SMB/C2 lateral propagation.
