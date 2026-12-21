# Security Policy

## Security Model & Limitations

**`pass2key` is a software FIDO2 authenticator.** It has different security guarantees than a dedicated hardware security module (HSM) or FIDO-certified hardware token (such as a YubiKey):

- **No hardware key isolation**: While the vault is unlocked, decrypted key material resides in host RAM. A compromised host operating system (root access, kernel compromise, keylogger, or malicious process running in the same unlocked user session) can extract unlocked keys or spoof user presence confirmation.
- **Truthful attestation**: `pass2key` uses W3C WebAuthn §8.2 `packed` self-attestation (signed by the newly created credential's own key, with no `x5c` certificate chain) and a dedicated AAGUID (`7a9e41c3-8b2f-4d6a-915c-3e7204d8f619`). It never fabricates attestation certificates or impersonates certified hardware vendors.
- **Scoped `/dev/uhid` permissions**: Never grant world-writable (`0666`) permissions to `/dev/uhid`. Write access to `/dev/uhid` allows emulating arbitrary HID input devices, including keyboards. Use the provided `packaging/udev/70-pass2key-uhid.rules` (`GROUP="pass2key"`, `MODE="0660"`, `TAG+="uaccess"`).

## Defense-in-Depth Controls

- **Zero `unsafe` code**: `#![forbid(unsafe_code)]` is enforced at the Cargo workspace level.
- **Audited cryptography**: Argon2id v19 (`64 MiB`, 3 iterations, 256-bit salt), XChaCha20-Poly1305 AEAD with 76-byte authenticated header (AAD) and a fresh 192-bit random nonce per write, NIST P-256 (ES256), Ed25519 (EdDSA), and CTAP 2.1 PIN/UV Auth Protocols 1 & 2.
- **Process memory hardening**: `pass2key-core::harden_process_memory()` disables core dumps (`RLIMIT_CORE = 0`), sets `PR_SET_DUMPABLE = 0` to block non-root `ptrace` attachment, and attempts best-effort `mlockall(MCL_CURRENT | MCL_FUTURE)` to keep unlocked secrets out of swap when `RLIMIT_MEMLOCK` permits.
- **Sensitive memory zeroization**: Master passwords, KEKs, credential private keys, `hmac-secret` seeds, and CTAP2 PIN tokens are wrapped in `zeroize` / `ZeroizeOnDrop` types.
- **Rollback backup hygiene**: Normal saves snapshot the previous committed ciphertext to `vault.p2k.bak` to protect against mid-write USB removal. Both master password rotation and `authenticatorReset` (`0x07`) purge `vault.p2k.bak` so old-password or wiped ciphertexts do not remain on flash storage.
- **Adversarial parser testing**: Both the CTAP2 CBOR decoder/dispatcher and CTAPHID packet framer are exercised by deterministic adversarial fuzz suites (`adversarial_cbor`, `adversarial_hid`) to catch panics and malformed-length DoS vectors.

See [docs/threat-model.md](docs/threat-model.md) for the complete threat model, including cloned vaults, stale backups, signature counters, and removable storage trade-offs.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report vulnerabilities privately to the maintainers with:

- A clear description of the issue and affected crate/component
- Steps to reproduce or a proof-of-concept
- Any suggested mitigation

We will acknowledge reports promptly and coordinate disclosure after a fix is available.
