# Contributing to pass2key

Thank you for your interest in contributing to **pass2key**.

## Development Standards

- Keep core cryptography, vault, and CTAP2 logic platform-independent.
- Avoid `unsafe` Rust (`unsafe_code = "forbid"` is enforced at the workspace level; any future exception must be strictly isolated and documented).
- Never implement custom cryptographic primitives.
- Never log secrets, private keys, passwords, or PINs.
- Do not advertise CTAP2 capabilities that are not implemented.

## Before Opening a Pull Request

Run formatting, lints, and tests across the full workspace:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
