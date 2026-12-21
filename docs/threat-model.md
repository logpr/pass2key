# pass2key — Threat Model

## 1. Scope and Security Positioning

**pass2key is a software FIDO2 authenticator backed by portable encrypted USB storage.**

It is **not** a Hardware Security Module (HSM), Secure Element, or FIDO-certified hardware token. Its security model is comparable to a local password manager that speaks native WebAuthn/CTAP2 over UHID—with the additional physical-possession boundary that encrypted credentials live only on a removable USB drive and are wiped from RAM when the drive is unplugged or the vault is locked.

---

## 2. Assets to Protect

| Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|
| Credential private keys (P-256) | Critical | Critical | High |
| Relying Party (RP) & user metadata in vault | High | Critical | High |
| Vault master password & derived KEK | Critical | Critical | N/A |
| CTAP2 PIN & PIN/UV auth tokens | Critical | Critical | Medium |
| Signature counters | Low | High | High |
| Vault file (`vault.p2k`) on USB | High (ciphertext) | Critical (AEAD) | High |
| User presence / consent integrity | N/A | Critical | High |

---

## 3. Trust Boundaries

1. **USB Drive <-> Host OS:** The USB drive is untrusted at rest (may be lost, stolen, copied, or tampered with). All secrets on the USB drive are encrypted and authenticated (`vault.p2k`). `config.toml` contains zero secrets.
2. **Browser / Web Content <-> Virtual FIDO2 Authenticator (`hidraw`/`uhid`):** Untrusted web origins send CTAP2 requests through the browser. Browsers enforce origin-to-RP-ID binding, while pass2key enforces RP-ID isolation, explicit user presence confirmation, and strict CBOR/CTAPHID validation.
3. **Local Unprivileged Processes <-> `pass2key-daemon`:** Other local processes could attempt to speak to the IPC Unix socket or to `/dev/hidrawN`. IPC sockets are `0600` in `$XDG_RUNTIME_DIR/pass2key/`; CTAP2 requests always require explicit user confirmation (and PIN when UV is requested).
4. **Daemon Process <-> Kernel `/dev/uhid`:** Access to `/dev/uhid` allows creating arbitrary HID devices (including synthetic keyboards!). Therefore `/dev/uhid` access is a high-privilege boundary that must be tightly scoped and never granted world-read/write (`0666`).

---

## 4. Adversary Classes & Mitigations

### A1. Physical Theft or Loss of USB Drive (Offline Attacker)
- **Attack:** Attacker obtains the USB drive and attempts offline password cracking, tampering, or metadata extraction.
- **Mitigations:**
  - Argon2id key derivation with strong memory/time parameters and a unique 256-bit random salt per vault.
  - XChaCha20-Poly1305 (or AES-256-GCM) AEAD encryption over the entire serialized vault payload—hiding RP IDs, usernames, credential counts, and private keys alike, and detecting any modification.
  - Versioned header authenticated as AAD (Associated Authenticated Data) to prevent downgrade attacks.
  - Zero plaintext secrets in `config.toml`.

### A2. Malicious Website / Phishing / Malformed CTAP2 Input
- **Attack:** Malicious webpage sends oversized/malformed CBOR, fragmented HID packets, channel floods, or tries to silently register/authenticate credentials or cross RP boundaries.
- **Mitigations:**
  - Strict bounds checking on CTAPHID packet sizes (64 bytes), payload length (`<= 7609` bytes per CTAPHID spec), channel limits, and request timeouts.
  - Fuzz testing (Phase 3) of CTAPHID reassembler and CBOR decoder.
  - Strict RP ID isolation: credentials are only returned when `rpId` matches `SHA-256(rpId)` bound to the credential.
  - Mandatory explicit user confirmation displaying the exact `rpId` and operation before any `MakeCredential` or `GetAssertion` succeeds—never auto-approving.
  - Truthful `UP` / `UV` flags in `authenticatorData`.

### A3. Local Malicious Process on the Same Host (Same User vs. Other User)
- **Other local user:**
  - Blocked by `0600` IPC socket permissions under `$XDG_RUNTIME_DIR`, `0700` runtime directory, and `uaccess` / seat-scoped `/dev/hidrawN` permissions.
- **Same-user malicious process (e.g. compromised app in user session):**
  - *When vault is locked or USB removed:* No decrypted keys exist in memory; `/dev/hidrawN` does not exist; attacker cannot read credentials without master password.
  - *When vault is unlocked:* **Inherent limitation** — on Linux, a same-user process with `ptrace` (if `yama.ptrace_scope=0`) or access to the Wayland/display session may compromise the daemon or spoof input.
  - *Defense-in-depth mitigations:* Set `PR_SET_DUMPABLE = 0` (`prctl`) to disable core dumps and block non-root `ptrace` attachment; auto-lock after configurable idle timeout; immediately lock and zeroize on USB removal; keep PIN/master password prompts out-of-band from browser windows.

### A4. `/dev/uhid` Privilege Escalation / HID Injection Abuse
- **Attack:** If `/dev/uhid` is made `0666`, any local process (even sandboxed or other users) can create a virtual USB keyboard and inject keystrokes into the desktop session.
- **Mitigations:**
  - **Never** recommend or ship `MODE="0666"` for `/dev/uhid`.
  - Ship a narrowly scoped udev rule using a dedicated `pass2key` group (`KERNEL=="uhid", SUBSYSTEM=="misc", GROUP="pass2key", MODE="0660"`).
  - Document an optional Phase 4/5 hardened deployment architecture where a minimal privileged helper creates only the fixed FIDO `0xF1D0` UHID device and passes the open descriptor via `SCM_RIGHTS` to the unprivileged user daemon, preventing any other HID device type (such as keyboards) from being created.

### A5. Memory Forensics & Swap Leakage
- **Attack:** Reading freed heap memory, core dumps, or swap files to recover private keys or master password.
- **Mitigations:**
  - Wrap all sensitive buffers in `zeroize::Zeroizing` / `secrecy::SecretBox`.
  - Disable core dumps (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`).
  - Best-effort `mlock()` on master key buffers where `RLIMIT_MEMLOCK` permits.
  - **Explicit limitation:** Rust/LLVM optimizations, allocator copies, USB filesystem caches, and unencrypted host swap can still leave transient copies in RAM or swap. Full-disk encrypted swap (standard on Omarchy/LUKS setups) is strongly recommended.

### A6. Cloned Vaults, Stale Backups, and Signature Counter Divergence
- **Attack / Failure Mode:** Because vaults are portable encrypted files on removable media, a user (or attacker who previously copied the encrypted vault) may possess multiple copies.
- **Security Implications (documented for users):**
  - **Stale backups / cloned vaults:** Restoring an older backup or using two copies of the same vault across devices causes the **signature counter (`signCount`)** to diverge or roll back. Some Relying Parties interpret a non-incrementing counter as credential cloning and lock the account.
  - **Credential revocation:** Deleting a credential from one USB copy does not revoke it on the Relying Party or on older backups. Users must revoke passkeys directly in the Relying Party's account security settings.
  - **Backup encryption:** Backups remain encrypted with the vault's AEAD cipher; pass2key never exports unencrypted private keys.

---

## 5. Explicit Non-Goals & Limitations

1. **No protection against a compromised root/kernel or active keylogger on the host.**
2. **No hardware-backed key isolation or physical tamper resistance.**
3. **No FIDO Alliance certification and no hardware attestation.** pass2key uses `"none"` attestation truthfully and never impersonates certified hardware tokens.
4. **No protection against weak master passwords** if the USB drive is stolen offline (Argon2id slows brute-force but cannot rescue trivial passwords).
