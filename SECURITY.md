# Security Policy

## Trust Model

PatchProof is designed to run locally with strict safety boundaries:

- **No network calls or LLM APIs:** All inspection, scanning, hashing, and reporting happen offline.
- **Explicit command execution approval:** Commands in `patchproof.toml` are never executed without interactive approval or an explicit `--yes` flag.
- **Secret redaction:** Potential credential findings are masked (`XXXX****YYYY`) before being written to terminal output, Markdown, JSON, or HTML reports.
- **Evidence integrity:** BLAKE3 hashes prove whether a verification manifest was altered after generation; they do not prove the trustworthiness of the host machine.

## Reporting a Vulnerability

If you discover a security issue in PatchProof (such as command-injection edge cases, secret leakage into reports, or path traversal), please open a private security advisory on GitHub or contact the maintainer before public disclosure.
