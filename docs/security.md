# Security & Evidence Integrity

PatchProof separates **findings** from **confirmed vulnerabilities**. Regex-based secret scanning highlights high-signal patterns so engineers can audit them before committing.

## BLAKE3 Integrity Guarantees

Every `patchproof verify` run computes:
1. Per-file BLAKE3 hashes for every file in the change set.
2. Per-check BLAKE3 hashes over command, exit code, stdout, and stderr.
3. A top-level `manifest_blake3` over the canonical JSON evidence document.

If any byte of the evidence file is modified later, re-hashing detects tampering immediately.
