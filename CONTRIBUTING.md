# Contributing to PatchProof

Thank you for helping make code verification reliable and accessible for developers and AI workflows!

## Getting Started

```bash
git clone https://github.com/lalithesh2006/patchproof.git
cd patchproof
cargo test
cargo clippy --all-targets -- -D warnings
```

## Guidelines

1. Keep modules cleanly separated (`git_inspector`, `change_analyzer`, `security`, `verifier`, `evidence`, `report`).
2. Never add silent command execution or automatic source modification.
3. Add unit or integration tests in `tests/integration_tests.rs` for every new check or CLI flag.
4. Never publish invented benchmark numbers—include reproducible methodology for any performance claims.

## Submitting a Pull Request

- Fork the repository and create a focused feature branch (`feat/...` or `fix/...`).
- Ensure `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass.
- Open a PR describing the problem solved and how you verified it.
