# pass2key — Technical Feasibility Analysis

## 1. Executive Summary

Building **pass2key** as a native Rust Linux virtual FIDO2 authenticator backed by an encrypted vault on an ordinary USB flash drive is **technically feasible** using standard Linux kernel interfaces (`/dev/uhid`, `hidraw`, `udev`) and open FIDO Alliance CTAP2 / W3C WebAuthn standards—requiring zero browser extensions, cloud dependencies, or proprietary hardware.

This analysis evaluates each technical subsystem against the target environment (Arch Linux, Omarchy, Hyprland, Wayland, Chromium/Chrome, Firefox) and documents the key architectural decisions, constraints, and verification gates.

---

## 2. Host Environment Findings

Observed on the development host:

| Component | Observed State | Implication |
|---|---|---|
| Kernel | Linux 7.3.8-4-omarchy (`x86_64`) | Full `UHID_CREATE2` / `UHID_INPUT2` / `UHID_OUTPUT` support |
| Rust Toolchain | `rustc 1.100.1`, `cargo 1.100.1`, `rustfmt`, `clippy` | Modern Rust 2024 edition / latest stable features available |
| `/dev/uhid` | Present (`10, 239`), default `0600 root:root` | Kernel `uhid` module loaded; requires narrowly scoped udev rule for non-root daemon |
| `fido2-token` | Installed (`/usr/bin/fido2-token`) | Immediate local verification of CTAPHID + CTAP2 discovery |
| `libudev` | Installed (`262`) | Native USB hotplug monitoring via `udev` crate |
| System udev rules | `60-fido-id.rules` + `70-uaccess.rules` | Automatically tags `hidraw` devices with FIDO usage page `0xF1D0` as `ID_SECURITY_TOKEN=1` and grants `uaccess` ACL to the active desktop seat |

---

## 3. Subsystem Feasibility

### 3.1 Virtual FIDO2 Authenticator via Linux UHID

**Mechanism:**
1. Open `/dev/uhid` and send a `UHID_CREATE2` event containing:
   - Device name (e.g., `pass2key Virtual FIDO2`), `BUS_USB` (`0x03`), and a truthful vendor/product ID (must not impersonate Yubico, SoloKeys, Google Titan, or other certified vendors; we use an open/unassigned VID/PID pair clearly identified as pass2key).
   - Standard 34-byte FIDO Alliance HID Report Descriptor:
     - Usage Page `0xF1D0` (FIDO Alliance)
     - Usage `0x01` (U2F / FIDO HID Authenticator Device)
     - Collection Application
       - Usage `0x20` (Input Report Data), Logical Min `0`, Logical Max `255`, Report Size `8`, Report Count `64`, Input (Data, Var, Abs)
       - Usage `0x21` (Output Report Data), Logical Min `0`, Logical Max `255`, Report Size `8`, Report Count `64`, Output (Data, Var, Abs)
     - End Collection
2. Kernel creates a corresponding `/dev/hidrawN` device.
3. `systemd-udevd` runs `fido_id` (`60-fido-id.rules`), recognizes Usage Page `0xF1D0`, sets `ID_FIDO_TOKEN=1` and `ID_SECURITY_TOKEN=1`, and `70-uaccess.rules` applies `uaccess` ACLs so browsers and `libfido2` running as the desktop user can open `/dev/hidrawN`.
4. Outbound packets from browsers/libfido2 arrive on `/dev/uhid` as `UHID_OUTPUT` events. Note a critical Linux HID detail:
   - Because our descriptor uses **unnumbered reports** (no `Report ID` item), `UHID_OUTPUT` carries either 64 bytes directly or a leading `0x00` report-ID byte followed by 64 bytes (65 bytes total) depending on how the client wrote to `/dev/hidrawN` (`hidraw` writes always prepend a 1-byte report ID `0x00` for unnumbered reports; the kernel may pass 64 or 65 bytes depending on driver path). Our parser must safely handle both 64-byte raw packets and 65-byte packets with leading `0x00`.
   - Responses are sent via `UHID_INPUT2` with `size = 64` and the 64-byte CTAPHID packet payload (no report ID prefix for unnumbered input reports).

**Direct UHID ABI vs. `uhid-virt` crate:**
- `/usr/include/linux/uhid.h` defines a stable, compact packed wire protocol (`UHID_CREATE2`, `UHID_DESTROY`, `UHID_START`, `UHID_STOP`, `UHID_OPEN`, `UHID_CLOSE`, `UHID_OUTPUT`, `UHID_INPUT2`, `UHID_GET_REPORT`, `UHID_SET_REPORT`).
- Existing Rust `uhid-virt` crates have sparse maintenance and rely on `unsafe` `std::mem::transmute` over packed structs.
- Implementing a dedicated, **100% safe Rust** wire codec in `pass2key-hid` against `/usr/include/linux/uhid.h` eliminates `unsafe` entirely, guarantees exact byte-level layout verified by unit tests, and removes an unmaintained dependency.

### 3.2 Browser Compatibility on Linux

| Browser | Linux FIDO2 Transport | Compatibility Notes |
|---|---|---|
| Chromium / Google Chrome | Built-in `device/fido/hid` using `udev` + `/dev/hidraw*` | Enumerates `hidraw` devices matching Usage Page `0xF1D0` + Usage `0x01`; requires `CTAPHID_INIT`, `CTAPHID_CBOR`, `CTAPHID_KEEPALIVE`, `CTAPHID_CANCEL`, and valid CTAP2 `authenticatorGetInfo`. |
| Firefox | `authenticator-rs` (Rust library) using `udev` + `/dev/hidraw*` | Same `hidraw` + `0xF1D0` discovery; sensitive to strict CTAPHID packet sizes (exact 64-byte packets), channel isolation, and canonical CBOR encoding in CTAP2 responses. |
| `libfido2` (`fido2-token`) | `udev` + `/dev/hidraw*` | Primary CLI validation tool (`fido2-token -L`, `fido2-token -I /dev/hidrawN`). |

**Key Pitfalls & Mitigations:**
- **Keepalive timeout:** Browsers expect `CTAPHID_KEEPALIVE` (`0x3B`) roughly every 100ms while waiting for user presence (`STATUS_UPNEEDED = 0x02`) or processing (`STATUS_PROCESSING = 0x01`). Without keepalives, Chromium/Firefox time out or cancel the request.
- **Canonical CBOR:** CTAP2 Section 6 mandates deterministic (canonical) CBOR: shortest integer/length encodings, no indefinite-length items, and map keys sorted in bytewise lexicographic order of their encoded bytes. `ciborium` preserves `Value::Map` insertion order and uses minimal integer encodings, so wrapping `ciborium` with a canonical map-key sorter guarantees strict CTAP2 compliance.
- **Truthful capability advertising:** In Phase 1, `authenticatorGetInfo` will advertise `["FIDO_2_0"]` (and will NOT claim `rk: true`, `clientPin: true`, `credMgmt: true`, or `FIDO_2_1` until those operations are actually implemented).
- **Truthful attestation:** Phase 2+ will return `"none"` attestation (`fmt: "none"`, `attStmt: {}`) and a dedicated pass2key AAGUID—never fabricating hardware attestation certificates or impersonating certified vendors.

### 3.3 Cryptography, Vault Storage & USB Lifecycle

- **Cryptography:** `argon2` (Argon2id), `chacha20poly1305` (XChaCha20-Poly1305, 192-bit random nonces—safer against nonce collision across copies/restores than 96-bit AES-GCM nonces) or `aes-gcm`, `p256` (ES256 / ECDH for PIN protocol), `sha2`, `hmac`, `rand_core`, `zeroize`, `secrecy`. All are RustCrypto / audited crates with active maintenance and MIT/Apache-2.0 licensing.
- **Crash-safe vault updates:** Write encrypted vault to `.pass2key/vault.p2k.tmp`, call `sync_data()`, atomically `rename()` over `vault.p2k`, and `sync_all()` on the `.pass2key` directory. Note: FAT32/exFAT have weaker crash semantics than ext4, so a verified versioned header + AEAD tag + optional `.bak` fallback protects against torn writes on sudden removal.
- **USB Detection:** `udev` crate monitoring `block` / `usb` subsystems + inspecting `/proc/self/mountinfo` (or `udisks2` mount points) to detect mounted removable USB drives containing `.pass2key/vault.p2k` without binding to serial numbers or UUIDs.

### 3.4 Platform Independence

Platform-specific code is strictly isolated behind traits:
- `pass2key-core`, `pass2key-crypto`, `pass2key-vault`, `pass2key-ctap`: **100% platform-independent**.
- `pass2key-hid`: Transport trait (`HidTransport`) is platform-independent; only `linux_uhid` module targets Linux `/dev/uhid`. Future Windows (virtual HID / WebAuthn plugin) or macOS (DriverKit / VirtualHID) backends implement the same trait.
- `pass2key-usb`: `UsbMonitor` trait is platform-independent; Linux `udev` backend lives behind `#[cfg(target_os = "linux")]`.

---

## 4. Dependency Evaluation

| Crate | Purpose | Maintenance / Audit Status | License |
|---|---|---|---|
| `ciborium` | CBOR serialization/deserialization | Actively maintained (Enarx); widely used in Rust FIDO/WebAuthn crates | Apache-2.0 |
| `serde` | Data model serialization | Core Rust ecosystem | MIT OR Apache-2.0 |
| `thiserror` / `anyhow` | Library & application error handling | Core Rust ecosystem | MIT OR Apache-2.0 |
| `clap` | CLI parsing | Core Rust ecosystem | MIT OR Apache-2.0 |
| `tokio` | Async runtime (daemon, IPC, timeouts) | Core Rust ecosystem | MIT |
| `tracing` / `tracing-subscriber` | Structured diagnostics | Core Rust ecosystem | MIT |
| `rand_core` / `rand` | CSPRNG (`OsRng`) | Core Rust ecosystem | MIT OR Apache-2.0 |
| `zeroize` / `secrecy` | Memory zeroization & secret wrappers | RustCrypto / iqlusion | MIT OR Apache-2.0 |
| `argon2` | Argon2id KDF (Phase 2+) | RustCrypto | MIT OR Apache-2.0 |
| `chacha20poly1305` | XChaCha20-Poly1305 AEAD (Phase 2+) | RustCrypto | MIT OR Apache-2.0 |
| `p256` | NIST P-256 ECDSA & ECDH (Phase 2+) | RustCrypto | MIT OR Apache-2.0 |
| `sha2` / `hmac` | SHA-256 & HMAC-SHA-256 (Phase 2+) | RustCrypto | MIT OR Apache-2.0 |
| `udev` | Linux udev hotplug events (Phase 2+) | Maintained Rust wrapper over `libudev` | MIT |
| `nix` | Safe POSIX / Unix socket / fd syscalls | Actively maintained | MIT |

---

## 5. Feasibility Verdict & Risks

**Verdict:** **High feasibility.**

| Risk | Severity | Mitigation |
|---|---|---|
| `/dev/uhid` permission denied without root | High | Ship dedicated `pass2key` group udev rule (`0660`), never `0666`; diagnose via `pass2key doctor`; document optional privilege-separated FD-passing helper for stricter isolation. |
| Browser rejects virtual device due to HID framing or CBOR quirks | High | Validate in Phase 1 with `fido2-token -L`, `fido2-token -I`, Chromium, and Firefox before building Phase 2. |
| Accidental HID report-ID byte mismatch (`64` vs `65` bytes) | Medium | Explicitly normalize `UHID_OUTPUT` payloads and unit-test both forms against Linux `hidraw` behavior. |
| Sudden USB removal mid-write corrupts vault | High | Atomic write-fsync-rename + backup verification + AEAD integrity check. |
| Host compromise / memory disclosure | Inherent | Document clearly as a software authenticator limitation; use `zeroize`, lock on idle/unplug, avoid swap/core dumps (`PR_SET_DUMPABLE=0`). |
