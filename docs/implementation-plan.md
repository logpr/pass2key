# pass2key — Implementation Plan

This document defines the incremental, phase-gated engineering roadmap for **pass2key**. Each phase must compile cleanly (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`) and pass its verification gate before moving to the next phase.

---

## Workspace Crate Architecture

```text
pass2key/
├── Cargo.toml                  # Workspace manifest & shared dependency versions
├── crates/
│   ├── pass2key-core/          # Shared domain types, AAGUID, errors, config types (OS-agnostic)
│   ├── pass2key-crypto/        # Argon2id, XChaCha20-Poly1305, P-256, SHA-256, zeroize (OS-agnostic)
│   ├── pass2key-vault/         # Versioned encrypted vault format, atomic I/O, backups (OS-agnostic)
│   ├── pass2key-ctap/          # Canonical CBOR & CTAP2 protocol engine (OS-agnostic)
│   ├── pass2key-hid/           # CTAPHID framing, channels, timeouts, Linux UHID backend
│   ├── pass2key-usb/           # Removable USB detection & mount monitoring (Linux udev)
│   ├── pass2key-daemon/        # Background service, Unix socket IPC, lifecycle state machine
│   ├── pass2key-cli/           # `pass2key` CLI (`clap`, human + JSON output, `doctor`)
│   └── pass2key-ui/            # Minimal native Wayland/Hyprland dialogs & tray
├── packaging/
│   ├── systemd/                # systemd user unit
│   ├── udev/                   # Narrowly scoped `/dev/uhid` udev rule
│   └── arch/                   # Arch Linux PKGBUILD
├── tests/                      # Cross-crate integration tests
└── docs/                       # Architecture, feasibility, threat model, operations docs
```

---

## Phase 1 — Proof of Concept (Current Phase)

**Objective:** Expose a real virtual FIDO2 HID device via Linux `/dev/uhid`, handle CTAPHID framing and `CTAPHID_INIT` / `CTAPHID_PING` / `CTAPHID_CBOR` / `CTAPHID_CANCEL` / `CTAPHID_KEEPALIVE` / `CTAPHID_ERROR`, respond to CTAP2 `authenticatorGetInfo`, and verify native discovery via `libfido2` (`fido2-token -L` and `fido2-token -I`) and browsers.

### Deliverables
1. Workspace skeleton (`Cargo.toml`, all workspace crate boundaries initialized cleanly, `LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`).
2. `pass2key-core`:
   - Dedicated `PASS2KEY_AAGUID` (unique v4 UUID, never impersonating a hardware vendor).
   - Shared error and protocol capability types.
3. `pass2key-hid`:
   - Standard 34-byte FIDO Alliance HID Report Descriptor (`0xF1D0`, usage `0x01`, 64-byte IN/OUT).
   - Zero-`unsafe` Linux UHID wire protocol codec matching `/usr/include/linux/uhid.h` (`UHID_CREATE2`, `UHID_DESTROY`, `UHID_START`, `UHID_STOP`, `UHID_OPEN`, `UHID_CLOSE`, `UHID_OUTPUT`, `UHID_INPUT2`, `UHID_GET_REPORT_REPLY`, `UHID_SET_REPORT_REPLY`).
   - Full CTAPHID framing layer:
     - Channel allocation (`CTAPHID_INIT` on broadcast `0xFFFFFFFF` and existing channels)
     - Request fragmentation & reassembly (Init + Continuation packets, sequence validation, max 7609-byte payload)
     - `CTAPHID_PING`, `CTAPHID_CBOR`, `CTAPHID_CANCEL`, `CTAPHID_KEEPALIVE`, `CTAPHID_ERROR`
     - Transaction timeout management & busy-channel handling (`ERR_CHANNEL_BUSY`)
   - Clean `HidTransport` trait so CTAPHID state machine is unit-tested in memory without `/dev/uhid`.
4. `pass2key-ctap`:
   - Canonical CBOR encoding helper (CTAP2 deterministic key sorting over `ciborium`).
   - CTAP2 command dispatch & standard status codes (`0x00`..`0x7F`).
   - Truthful `authenticatorGetInfo` (`0x04`) advertising only implemented Phase 1 capabilities (`versions: ["FIDO_2_0"]`, `aaguid`, `maxMsgSize`, `options` truthfully set).
   - Standards-compliant `CTAP1_ERR_INVALID_COMMAND` / `CTAP2_ERR_UNSUPPORTED_OPTION` for unimplemented commands.
5. `pass2key-cli` (initial Phase 1 commands):
   - `pass2key doctor` (checks `/dev/uhid` presence/permissions, `fido2-token`, `libudev`, udev rules, session environment).
   - `pass2key start` (Phase 1 foreground virtual UHID authenticator runner for immediate `fido2-token` & browser verification).
   - `pass2key version`.
6. Packaging starter:
   - `packaging/udev/70-pass2key-uhid.rules` (narrowly scoped `GROUP="pass2key", MODE="0660"`).

### Phase 1 Exit Gate
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` all pass.
- Unit & integration tests cover UHID ABI byte layout, CTAPHID init/fragmentation/reassembly/errors/timeouts, canonical CBOR encoding, and `authenticatorGetInfo` round-trip.
- Live verification with `fido2-token -L` and `fido2-token -I /dev/hidrawN` (once `/dev/uhid` permission is granted via the udev rule or test run) and browser discovery check.

---

## Phase 2 — Minimum Viable Product

**Objective:** Full end-to-end WebAuthn passkey registration and authentication backed by an encrypted vault on a removable USB drive.

### Deliverables
- `pass2key-crypto`: Argon2id KDF, XChaCha20-Poly1305 AEAD, P-256 keygen/ES256 signing, COSE key encoding, `zeroize`/`secrecy`, cryptographic test vectors.
- `pass2key-vault`: Versioned binary vault format (`.pass2key/vault.p2k`), non-secret `config.toml`, atomic write-fsync-rename updates, corruption detection, portable storage.
- `pass2key-ctap`: `authenticatorMakeCredential`, `authenticatorGetAssertion`, `authenticatorGetNextAssertion`, discoverable & non-discoverable credentials, RP isolation, signature counter persistence, user-presence callback hook + CTAPHID keepalive loop.
- `pass2key-usb`: Linux `udev` removable USB detection + mount-point discovery + safe unplug teardown.
- CLI: `init`, `unlock`, `lock`, `devices`, `credentials list/remove`, terminal UP confirmation prompt.
- Verification: `fido2-cred` / `fido2-assert` and real browser testing on `webauthn.io`.

---

## Phase 3 — Security Hardening

**Objective:** CTAP2 PIN/UV, auto-locking, memory hardening, backup/restore, and fuzzing.

### Deliverables
- `authenticatorClientPIN` (PIN Protocol 1 & 2, ECDH shared secret, retries & lockout, UV tokens).
- `authenticatorCredentialManagement` and `authenticatorReset`.
- Process hardening (`PR_SET_DUMPABLE=0`, `mlock` for key material, idle auto-lock, strict zeroization audit).
- Encrypted `backup`, `restore`, integrity verification, password rotation, vault migration.
- `cargo-fuzz` targets for CTAPHID packet reassembly and CTAP2 CBOR parser.

---

## Phase 4 — User Experience & Linux Desktop Integration

**Objective:** Background daemon, systemd user service, Wayland/Hyprland native UI, Arch packaging.

### Deliverables
- `pass2key-daemon`: Event-driven `tokio` daemon, `$XDG_RUNTIME_DIR/pass2key/daemon.sock` (`0600`) IPC, full USB plug/unplug lifecycle.
- Complete CLI (`start`, `stop`, `status`, `config`, `--json` across all commands, confirmations for destructive actions).
- `pass2key-ui`: Native Wayland/Hyprland dialogs (unlock, registration, authentication confirmation, credential manager) + desktop notifications + optional tray icon.
- `packaging/systemd/pass2key.service` and `packaging/arch/PKGBUILD`.

---

## Phase 5 — Production Readiness

**Objective:** Full compatibility matrix, security review, documentation, CI/release automation.

### Deliverables
- Verified real-browser compatibility matrix (`webauthn.io`, `npmjs.com`, `github.com`, Google Accounts across Chromium, Chrome, Firefox).
- Full security audit checklist, man pages / user docs, reproducible Arch release workflow.
