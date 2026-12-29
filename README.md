<a href="https://weond.com"><img align="right" src="https://weond.com/brand/badge/runs-on-weond-dark.svg" alt="Runs on Weond"></a>

# pass2key

A Linux FIDO2/WebAuthn authenticator written in Rust that stores encrypted passkeys on an ordinary USB flash drive.

When you plug in an initialized USB drive and decrypt the vault, `pass2key` registers a virtual FIDO HID device through the Linux kernel's `/dev/uhid` interface. Browsers and `libfido2` tools talk to it over standard CTAP 2.1 using their default settings. Unplug the drive or lock the vault, and `pass2key` destroys the virtual HID device and zeros key material in memory.

## How it works

1. Initialize any FAT32, exFAT, ext4, or writable NTFS flash drive. Your existing files stay untouched; `pass2key` only creates a `.pass2key/` directory.
2. Plug in the drive and open the vault in `pass2key-ui` (or headlessly with `pass2key start`).
3. `pass2key` opens `/dev/uhid` and exposes a FIDO HID (`0xF1D0`) virtual device.
4. When a site asks for a passkey, your browser shows its native security key prompt. `pass2key` asks for explicit confirmation via an interactive desktop notification or in-app dialog.
5. Remove the USB drive or hit the idle lock timeout to tear down the virtual device and zeroize memory.

## Capabilities

- **CTAP 2.1 protocol**: `authenticatorGetInfo`, `MakeCredential`, `GetAssertion`, `GetNextAssertion`, `ClientPIN` (PIN/UV Auth Protocols 1 & 2, permission-scoped `pinUvAuthToken`), `CredentialManagement` (`0x0A`), `Selection` (`0x0B`), and `Reset` (`0x07`).
- **Algorithms & extensions**: `ES256` (NIST P-256) and `Ed25519` (`COSE -8`, compatible with OpenSSH `ed25519-sk`), `credProtect`, `hmac-secret` (WebAuthn PRF), and discoverable + non-discoverable credentials.
- **Cryptography**: Argon2id key derivation (`64 MiB`, 3 iterations, 256-bit salt), XChaCha20-Poly1305 authenticated encryption with a fresh 192-bit nonce per write, audited `RustCrypto` crates, and `#![forbid(unsafe_code)]` across the entire workspace.
- **Crash-safe USB storage**: Writes go to a temporary file, call `sync_all` + `syncfs`, snapshot the previous valid ciphertext to `vault.p2k.bak`, and rename atomically. Interrupted unplugs recover automatically from `vault.p2k.bak`.
- **Process hardening**: Disables core dumps (`RLIMIT_CORE = 0`), sets `PR_SET_DUMPABLE = 0` to block non-root `ptrace`, attempts best-effort `mlockall`, and wraps sensitive buffers in `zeroize`.
- **Desktop & CLI**: Native Wayland/Hyprland GUI (`pass2key-ui`) with masked account display, interactive notifications, and background mode; full headless CLI (`pass2key`); lightweight `systemd --user` USB watcher (`pass2key-daemon`).

## Verified compatibility

Browsers work out of the box with default flags.

| Target | Verified flows |
| --- | --- |
| Chromium / Brave / Chrome (Linux) | Passkey registration, discoverable login, PIN prompts, `credProtect` |
| `webauthn.io` | Registration (`Transports: ["usb"]`), discoverable login |
| Google Accounts (`google.com`) | Security key registration (`FIDO2 security key`), PIN + user presence login |
| `npmjs.com` | Passkey registration |
| `libfido2 1.17.0` (`fido2-token`, `fido2-cred`, `fido2-assert`) | Live `/dev/uhid` E2E: `ES256`, `Ed25519`, `setPIN`/`changePIN`, `credProtect`, `hmac-secret`, `CredentialManagement` list & delete |

## Quick start

### One-click install (recommended)

**Linux (Arch, Omarchy, Ubuntu, Debian, Fedora, openSUSE, NixOS — `x86_64` & `aarch64`) & macOS (`arm64`):**

```bash
curl -fsSL https://raw.githubusercontent.com/logpr/pass2key/main/packaging/install.sh | sh
```

**Windows (`x86_64` PowerShell):**

```powershell
irm https://raw.githubusercontent.com/logpr/pass2key/main/packaging/install.ps1 | iex
```

Both installers verify `SHA256SUMS.txt` before installing. On Linux, `install.sh` also installs the scoped `/dev/uhid` `udev` rule, desktop entry, icon, and `systemd --user` service automatically.

### Platform support

| Platform | USB vault, CLI, GUI, sync, backup & 24-word recovery | Virtual FIDO2 HID (browser passkeys) |
| --- | --- | --- |
| Linux (`x86_64`, `aarch64`) | Native | Native via `/dev/uhid` |
| macOS (`arm64`) | Native | Requires Apple-signed `IOHIDUserDevice` entitlement (roadmap) |
| Windows (`x86_64`) | Native | Requires Microsoft-signed VHF driver (roadmap) |

### Option 2: Build from source

Requirements: Rust toolchain (`1.85+`), Linux kernel with `uhid` (for virtual FIDO2), and `libfido2` (optional, for `fido2-token` diagnostics).

```bash
git clone https://github.com/logpr/pass2key.git
cd pass2key
cargo build --release -p pass2key-cli -p pass2key-ui -p pass2key-daemon
```

The binaries are built at `target/release/pass2key`, `target/release/pass2key-ui`, and `target/release/pass2key-daemon`.

### Option 3: Arch Linux / Omarchy package

Build from source (`PKGBUILD`) or install prebuilt binaries (`PKGBUILD-bin`):

```bash
cd packaging/arch
makepkg -si
```

### One-time `/dev/uhid` permission

Linux restricts `/dev/uhid` to root by default. `pass2key` ships a narrowly scoped `udev` rule (`GROUP="pass2key"`, `MODE="0660"`, `TAG+="uaccess"`). Do not run `chmod 0666 /dev/uhid`.

- **From the desktop app**: Open `pass2key-ui`, go to **Ayarlar → Tarayıcı UHID Erişimi → Etkinleştir**, and authenticate once through Polkit.
- **From the terminal**:

```bash
sudo groupadd -f --system pass2key
sudo usermod -aG pass2key "$USER"
sudo install -Dm644 packaging/udev/70-pass2key-uhid.rules /etc/udev/rules.d/70-pass2key-uhid.rules
sudo udevadm control --reload-rules
sudo install -Dm644 packaging/modules-load/pass2key.conf /etc/modules-load.d/pass2key.conf
sudo modprobe uhid
sudo udevadm trigger /dev/uhid
```

Check your setup anytime with:

```bash
pass2key doctor
```

## Using `pass2key-ui`

```bash
pass2key-ui
```

- Plug in a USB drive and select it (or pick any directory). If the drive has no vault, you see a vault creation form; if a vault exists, you see the unlock form.
- Closing the window (your compositor's close shortcut, `Ctrl+W`, or **Arka plana al**) destroys the window while the process keeps running: an unlocked vault stays usable, the tray icon remains, and an approval request reopens the window. Launch `pass2key-ui` again to get it back; `pass2key-ui --background` starts without a window. To exit, use `Ctrl+Q`, the tray menu, or **Ayarlar → Uygulamadan Çık**.
- Dark (`#010101`) and light (`#ffffff`) themes, switchable from the sidebar.
- WebAuthn prompts appear both in the window and as interactive desktop notifications (`Onayla` / `Reddet`). Resolving a request in the app immediately dismisses the desktop notification.
- Account emails in the **Passkeys** tab are masked by default (`w******`) to prevent shoulder surfing, with a header toggle to reveal them when needed. Each entry can be edited inline to update its account label or attach an encrypted note.
- A native `StatusNotifierItem` (SNI) + `com.canonical.dbusmenu` system tray icon works across Waybar, KDE Plasma, GNOME AppIndicator, and Swaybar (left-click opens, middle-click locks, right-click opens the full menu).
- Locking your screen (`hyprlock` / `loginctl lock-session` / `ScreenSaver`) or suspending the system (`systemd-logind` `PrepareForSleep`) automatically locks the vault and zeroizes memory.
- Optional 24-word BIP-39 emergency recovery kits can be enabled or revoked anytime in **Ayarlar → Güvenlik & Kasa**.
- On Hyprland, the window auto-floats and stays freely resizable (`Super + Right-Click`). Optional window rules are included in [packaging/hypr/pass2key.conf](packaging/hypr/pass2key.conf).

## OpenSSH (`ed25519-sk`) & Linux `sudo` (`pam-u2f`)

With your USB vault unlocked in `pass2key-ui` or `pass2key start`:

```bash
# Create an Ed25519 FIDO2 SSH key directly on the USB vault
pass2key ssh-keygen --resident

# Register pass2key for Linux sudo / Polkit via pam-u2f
pass2key pam-setup
```

Each SSH login or `sudo` prompt triggers an explicit user presence confirmation in `pass2key`.

## CLI reference

Every command supports `--json` for scripting.

```bash
pass2key init --path /run/media/$USER/MYUSB --label "Personal"
pass2key start --vault /run/media/$USER/MYUSB
pass2key devices
pass2key credentials list --vault /run/media/$USER/MYUSB
pass2key credentials remove --vault /run/media/$USER/MYUSB --id <hex-prefix>
pass2key backup --vault /run/media/$USER/MYUSB --output ~/pass2key-backup.p2k
pass2key restore --backup ~/pass2key-backup.p2k --target /run/media/$USER/NEWUSB
pass2key sync --vault /run/media/$USER/USB1 --target /run/media/$USER/USB2
pass2key recovery generate --vault /run/media/$USER/MYUSB
pass2key recovery recover --vault /run/media/$USER/MYUSB
pass2key recovery disable --vault /run/media/$USER/MYUSB
pass2key ssh-keygen --resident
pass2key pam-setup
pass2key verify --vault /run/media/$USER/MYUSB
pass2key config --vault /run/media/$USER/MYUSB --auto-lock-secs 300
pass2key lock         # Lock and zeroize the running pass2key-ui session
pass2key unlock       # Restore or launch pass2key-ui
pass2key status       # Query pass2key-daemon live status
pass2key stop         # Stop pass2key-daemon
pass2key update-check # Check GitHub Releases on demand (zero telemetry)
pass2key doctor       # Inspect /dev/uhid, udev, libfido2, and browsers
pass2key version
```

### Background USB daemon & Waybar

Enable the user service so inserting a vault USB wakes `pass2key-ui` automatically and keeps `$XDG_RUNTIME_DIR/pass2key/status.json` updated:

```bash
systemctl --user enable --now pass2key.service
```

You can also toggle this from **Ayarlar → Arka Plan USB Servisi**. For Waybar, point a `custom/pass2key` module at [packaging/waybar/pass2key-waybar.sh](packaging/waybar/pass2key-waybar.sh).

## Vault layout and backups

```text
USB_ROOT/
└── .pass2key/
    ├── vault.p2k      # 76-byte authenticated header (AAD) + XChaCha20-Poly1305 ciphertext
    ├── vault.p2k.bak  # Automatic rollback copy from the previous committed write
    ├── history/       # Encrypted copies taken before anything is deleted or replaced (never pruned)
    └── config.toml    # Non-secret metadata (label, auto_lock_secs, format version)
```

Deleting or replacing a passkey, a CTAP reset, a restore over an existing vault and a damaged-file recovery each copy the previous ciphertext to `history/` first. Copies made before a password change still open with the old password; remove them yourself if that password leaked. A session also refuses to write if `vault.p2k` changed on disk since it last read it (another process, or another drive at the same path).

Credentials are portable across USB drives and computers because nothing in the vault binds to a USB serial number, filesystem UUID, or machine ID. Copying `.pass2key/vault.p2k` (or using `pass2key backup` / `restore`) moves your passkeys to another drive without exposing plaintext private keys.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `pass2key-core` | AAGUID, device identity, process memory hardening (`prctl`, `setrlimit`, `mlockall`) |
| `pass2key-crypto` | Argon2id, XChaCha20-Poly1305, ES256, Ed25519, HMAC-SHA-256, CTAP2 PIN Protocols 1 & 2 |
| `pass2key-vault` | Versioned binary vault format, atomic `syncfs` writes, rollback recovery, backups |
| `pass2key-ctap` | Platform-independent CTAP 2.1 state machine, canonical CBOR, `CredentialManagement` |
| `pass2key-hid` | CTAPHID packet framing, channel allocation, Linux `/dev/uhid` event loop |
| `pass2key-usb` | Linux `udev` removable storage discovery and hotplug monitoring |
| `pass2key-daemon` | `systemd --user` hotplug watcher and `0600` local Unix socket IPC |
| `pass2key-cli` | `clap` CLI for headless sessions, diagnostics, backups, and vault management |
| `pass2key-ui` | Native `egui`/`eframe` desktop interface for Wayland and Hyprland |

## Security model and limitations

`pass2key` is a software FIDO2 authenticator, which carries different trade-offs than a physical hardware security module (such as a YubiKey):

- Private keys live in host RAM while the vault is unlocked. A compromised OS, root attacker, or malicious process running in the same desktop session can read unlocked credentials or forge user confirmation.
- `pass2key` uses truthful W3C WebAuthn §8.2 `packed` self-attestation (signed by the newly created credential key with zero `x5c` certificate chain) and its own dedicated AAGUID (`7a9e41c3-8b2f-4d6a-915c-3e7204d8f619`). It never impersonates certified hardware vendors.
- Cloned backups share credential keys with independent signature counters; relying parties that strictly enforce monotonic `signCount` may flag stale clones.

Read [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) for the full threat analysis.

## Development and testing

```bash
# Format, pedantic Clippy, and all unit + adversarial fuzz tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Live end-to-end test over real /dev/uhid with libfido2 CLI tools
cargo test -p pass2key-hid --test live_libfido2_e2e -- --ignored --nocapture
```

## License

MIT — see [LICENSE](LICENSE).
