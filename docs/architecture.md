# PatchProof Architecture

```text
CLI Layer (src/main.rs)
    |
    v
Configuration Manager (src/config.rs)
    |
    v
Git Inspection Engine (src/git_inspector.rs)
    |
    v
Change Analysis Engine (src/change_analyzer.rs)
    |
    v
Verification Orchestrator
    +---- Security & Secret Detector (src/security.rs — parallel via rayon)
    +---- Build / Test / Lint Runner (src/verifier.rs — timeout + capped I/O)
    |
    v
Evidence Collection Engine (src/evidence.rs — BLAKE3 manifest & history)
    |
    v
Report Generation Engine (src/report.rs — Terminal, Markdown, JSON, HTML)
```

## Design Principles

1. **Modular Boundaries:** Each stage accepts immutable structs from earlier stages and returns serializable outputs, allowing clean extraction into a multi-crate Cargo workspace as the project grows.
2. **Deadlock-Free Subprocess Capture:** `verifier.rs` drains `stdout` and `stderr` concurrently on dedicated threads with byte caps while enforcing wall-clock timeouts.
3. **Zero Deprecated Dependencies:** Uses `blake3` and pure-Rust `std::time::SystemTime` timestamps with no unmaintained datetime crates.
