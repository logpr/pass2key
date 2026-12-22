//! `pass2key` command-line interface.

mod doctor;
mod runner;

#[cfg(unix)]
use std::io::Read;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use pass2key_core::{PASS2KEY_AAGUID, format_aaguid};
use pass2key_usb::list_usb_storage_devices;
use pass2key_vault::{
    UnlockedVault, create_encrypted_backup, has_vault, load_vault_config, restore_encrypted_backup,
    update_vault_config, verify_vault_integrity,
};
use serde::Serialize;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::doctor::{CheckStatus, run_diagnostics};

/// USB-based virtual FIDO2 authenticator for Linux.
#[derive(Debug, Parser)]
#[command(name = "pass2key", version, about)]
struct Cli {
    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize an encrypted pass2key vault on a USB drive without formatting it.
    Init {
        /// Mount path of the target USB drive (auto-detected if a single writable USB is mounted).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Optional friendly label for this vault.
        #[arg(long)]
        label: Option<String>,
    },
    /// Unlock a vault and start the virtual FIDO2 UHID authenticator.
    Start {
        /// Path to the USB mount containing `.pass2key/vault.p2k` (auto-detected if omitted).
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Run Phase 1 discovery-only mode (`authenticatorGetInfo` only, no vault required).
        #[arg(long)]
        phase1_only: bool,
        /// Optional custom HID device name.
        #[arg(long)]
        device_name: Option<String>,
        /// Automatically stop after N seconds.
        #[arg(long)]
        duration_secs: Option<u64>,
    },
    /// Stop the background pass2key daemon.
    Stop,
    /// Show daemon, USB, and live authenticator status.
    Status,
    /// Wake or launch `pass2key-ui` to unlock a USB vault.
    Unlock,
    /// Lock and zeroize the active `pass2key-ui` vault session immediately.
    Lock,
    /// List detected removable USB storage devices and pass2key vaults.
    Devices,
    /// Manage stored WebAuthn credentials in an encrypted vault.
    Credentials {
        #[command(subcommand)]
        action: CredentialsAction,
    },
    /// Create an encrypted vault backup (`vault.p2k` copy, never exports plaintext keys).
    Backup {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Output encrypted backup file path (e.g. `backup.p2k`).
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify and restore an encrypted `.p2k` backup onto a USB drive.
    Restore {
        /// Path to the encrypted `.p2k` backup file.
        #[arg(long)]
        backup: PathBuf,
        /// Target USB mount directory.
        #[arg(long)]
        target: Option<PathBuf>,
        /// Optional friendly label for the restored vault.
        #[arg(long)]
        label: Option<String>,
    },
    /// Synchronize passkeys bidirectionally between two encrypted USB vaults.
    Sync {
        /// Path to the primary USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Target backup USB mount directory (initialized automatically if empty).
        #[arg(long)]
        target: PathBuf,
    },
    /// Generate an `OpenSSH` `ed25519-sk` hardware-backed SSH key using the active pass2key UHID device.
    SshKeygen {
        /// Output key path (default: `~/.ssh/id_ed25519_sk`).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Store the SSH key as a discoverable (resident) credential inside the USB vault.
        #[arg(long, default_value_t = true)]
        resident: bool,
        /// Optional SSH key comment (e.g. `user@host`).
        #[arg(long)]
        comment: Option<String>,
    },
    /// Manage optional 24-word BIP-39 emergency recovery kits (`v2` vaults).
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
    /// Configure Linux `pam-u2f` (`sudo` / Polkit / lock-screen FIDO2 login) using pass2key.
    PamSetup {
        /// Output `u2f_keys` path (default: `~/.config/Yubico/u2f_keys`).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check GitHub Releases for a newer pass2key version (on-demand, zero telemetry).
    UpdateCheck,
    /// Verify encrypted vault AEAD authentication and CBOR integrity offline.
    Verify {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Inspect or modify non-secret vault configuration (`config.toml`).
    Config {
        /// Path to the USB mount containing `.pass2key/config.toml`.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Set a new friendly vault label.
        #[arg(long)]
        label: Option<String>,
        /// Set idle auto-lock timeout in seconds (`0` disables idle lock).
        #[arg(long)]
        auto_lock_secs: Option<u64>,
    },
    /// Diagnose UHID availability, permissions, libfido2, USB, and host compatibility.
    Doctor,
    /// Print pass2key version and authenticator identity metadata.
    Version,
}

#[derive(Debug, Subcommand)]
enum CredentialsAction {
    /// List credentials stored in a pass2key vault.
    List {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Permanently remove a credential from a pass2key vault.
    Remove {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Hex ID (or unambiguous hex prefix) of the credential to remove.
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum RecoveryAction {
    /// Generate (or rotate) an optional 24-word BIP-39 recovery phrase for a vault.
    Generate {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Revoke and remove the optional 24-word recovery key (rotates internal master key).
    Disable {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Recover a locked vault using its 24-word recovery phrase and set a new master password.
    Recover {
        /// Path to the USB mount containing `.pass2key/vault.p2k`.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct VersionInfo {
    name: &'static str,
    version: &'static str,
    phase: &'static str,
    aaguid: String,
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let pw = rpassword::read_password().context("failed to read password from terminal")?;
    Ok(Zeroizing::new(pw))
}

fn resolve_existing_vault_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if !has_vault(&path) {
            bail!(
                "no pass2key vault found at {} (expected .pass2key/vault.p2k)",
                path.display()
            );
        }
        return Ok(path);
    }

    let usb_devices = list_usb_storage_devices().unwrap_or_default();
    let with_vault: Vec<PathBuf> = usb_devices
        .into_iter()
        .filter(|d| d.has_vault)
        .filter_map(|d| d.mount_point)
        .collect();

    match with_vault.as_slice() {
        [single] => Ok(single.clone()),
        [] => bail!(
            "no mounted USB drive with a pass2key vault was detected; pass `--vault <PATH>` or initialize a USB drive with `pass2key init`"
        ),
        many => bail!(
            "multiple USB vaults detected ({}); specify one explicitly with `--vault <PATH>`",
            many.len()
        ),
    }
}

fn resolve_init_target(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }

    let usb_devices = list_usb_storage_devices().unwrap_or_default();
    let writable: Vec<PathBuf> = usb_devices
        .into_iter()
        .filter(|d| d.writable && !d.has_vault)
        .filter_map(|d| d.mount_point)
        .collect();

    match writable.as_slice() {
        [single] => Ok(single.clone()),
        [] => bail!(
            "no mounted writable USB drive detected; mount a USB drive or pass `--path <MOUNT_DIR>`"
        ),
        many => bail!(
            "multiple writable USB drives detected ({}); specify one explicitly with `--path <MOUNT_DIR>`",
            many.len()
        ),
    }
}

fn handle_init(path: Option<PathBuf>, label: Option<String>, json: bool) -> Result<()> {
    let target = resolve_init_target(path)?;
    if !target.is_dir() {
        bail!(
            "target path {} is not an accessible directory",
            target.display()
        );
    }

    let pw1 = prompt_password("Enter new master password: ")?;
    if pw1.is_empty() {
        bail!("master password cannot be empty");
    }
    let pw2 = prompt_password("Confirm master password: ")?;
    if pw1.as_str() != pw2.as_str() {
        bail!("passwords do not match");
    }

    let vault = UnlockedVault::init(
        &target,
        pw1.as_bytes(),
        label,
        pass2key_vault::VaultKdfParams::default_production(),
    )
    .with_context(|| format!("failed to initialize vault at {}", target.display()))?;

    if json {
        #[derive(Serialize)]
        struct InitOutput<'a> {
            status: &'static str,
            vault_root: &'a Path,
            label: &'a str,
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&InitOutput {
                status: "initialized",
                vault_root: vault.usb_root(),
                label: &vault.config().label,
            })?
        );
    } else {
        println!(
            "Initialized encrypted pass2key vault at {}/.pass2key/vault.p2k",
            vault.usb_root().display()
        );
        println!("Label: {}", vault.config().label);
    }
    Ok(())
}

fn handle_devices(json: bool) -> Result<()> {
    let devices = list_usb_storage_devices()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&devices)?);
        return Ok(());
    }
    if devices.is_empty() {
        println!("No removable USB storage devices detected.");
        return Ok(());
    }
    for dev in &devices {
        let mount = dev
            .mount_point
            .as_deref()
            .map_or_else(|| "<unmounted>".to_owned(), |p| p.display().to_string());
        let fs_type = dev.filesystem.as_deref().unwrap_or("unknown");
        let label = dev.label.as_deref().unwrap_or("-");
        let vault_tag = if dev.has_vault { "VAULT" } else { "no-vault" };
        let rw_tag = if dev.writable { "rw" } else { "ro" };
        println!(
            "{} | mount={} | fs={} | label={} | {} | {}",
            dev.device_node.display(),
            mount,
            fs_type,
            label,
            rw_tag,
            vault_tag
        );
    }
    Ok(())
}

fn handle_credentials(action: CredentialsAction, json: bool) -> Result<()> {
    match action {
        CredentialsAction::List { vault } => {
            let root = resolve_existing_vault_path(vault)?;
            let pw = prompt_password("Master password: ")?;
            let unlocked = UnlockedVault::open(&root, pw.as_bytes())
                .context("failed to unlock pass2key vault")?;
            let list = unlocked.list_credentials();
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No passkeys stored in this vault.");
            } else {
                for cred in &list {
                    let short_id = &cred.id_hex[..cred.id_hex.len().min(16)];
                    let user = cred.user_name.as_deref().unwrap_or("<anonymous>");
                    let kind = if cred.discoverable {
                        "discoverable"
                    } else {
                        "non-discoverable"
                    };
                    let prf = if cred.has_hmac_secret { " prf" } else { "" };
                    let note = cred
                        .note
                        .as_deref()
                        .map_or_else(String::new, |n| format!("  note=\"{n}\""));
                    println!(
                        "{short_id}  rp={}  user={}  alg={}  kind={}{prf}  signCount={}{note}",
                        cred.rp_id,
                        user,
                        cred.algorithm.label(),
                        kind,
                        cred.sign_count
                    );
                }
            }
            Ok(())
        }
        CredentialsAction::Remove { vault, id } => {
            let root = resolve_existing_vault_path(vault)?;
            let pw = prompt_password("Master password: ")?;
            let mut unlocked = UnlockedVault::open(&root, pw.as_bytes())
                .context("failed to unlock pass2key vault")?;

            eprint!("Permanently delete credential matching '{id}'? This cannot be undone [y/N]: ");
            let _ = io::stderr().flush();
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            let confirmed = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !confirmed {
                println!("Aborted.");
                return Ok(());
            }

            match unlocked.remove_credential_by_hex_prefix(&id)? {
                Some(removed) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&removed)?);
                    } else {
                        println!(
                            "Removed credential {} for {} ({}).",
                            &removed.id_hex[..removed.id_hex.len().min(16)],
                            removed.rp_id,
                            removed.user_name.as_deref().unwrap_or("<anonymous>")
                        );
                    }
                    Ok(())
                }
                None => bail!("no credential matched ID prefix '{id}'"),
            }
        }
    }
}

#[cfg(unix)]
fn runtime_socket_path(name: &str) -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("pass2key")
        .join(name)
}

#[cfg(unix)]
fn query_daemon_ipc(cmd: &str, json: bool) -> Result<()> {
    let sock = runtime_socket_path("daemon.sock");

    let mut stream = UnixStream::connect(&sock).with_context(|| {
        format!(
            "pass2key-daemon is not running (could not connect to {})",
            sock.display()
        )
    })?;
    stream.write_all(cmd.as_bytes())?;
    stream.write_all(b"\n")?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    if json {
        println!("{}", resp.trim());
    } else {
        println!("pass2key-daemon: {}", resp.trim());
    }
    Ok(())
}

#[cfg(not(unix))]
fn query_daemon_ipc(_cmd: &str, _json: bool) -> Result<()> {
    bail!("background daemon IPC is only supported on Linux/Unix")
}

#[cfg(unix)]
fn handle_ui_lock(json: bool) -> Result<()> {
    let sock = runtime_socket_path("ui.sock");
    let mut stream = UnixStream::connect(&sock)
        .with_context(|| format!("no running pass2key-ui session found ({})", sock.display()))?;
    stream.write_all(b"lock\n")?;
    if json {
        println!("{}", serde_json::json!({ "status": "locked" }));
    } else {
        println!("Locked active pass2key-ui vault session and zeroized memory.");
    }
    Ok(())
}

#[cfg(not(unix))]
fn handle_ui_lock(_json: bool) -> Result<()> {
    bail!("remote UI lock IPC is only supported on Linux/Unix")
}

fn handle_ui_unlock(json: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let sock = runtime_socket_path("ui.sock");
        if let Ok(mut stream) = UnixStream::connect(&sock) {
            let _ = stream.write_all(b"show\n");
            if json {
                println!("{}", serde_json::json!({ "status": "shown" }));
            } else {
                println!("Brought pass2key-ui window to front.");
            }
            return Ok(());
        }
    }

    let bin_name = if cfg!(target_os = "windows") {
        "pass2key-ui.exe"
    } else {
        "pass2key-ui"
    };
    let ui_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(bin_name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(bin_name));

    std::process::Command::new(&ui_bin)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("failed to launch {}", ui_bin.display()))?;

    if json {
        println!("{}", serde_json::json!({ "status": "launched" }));
    } else {
        println!("Launched {bin_name}.");
    }
    Ok(())
}

fn handle_recovery(action: RecoveryAction, json: bool) -> Result<()> {
    match action {
        RecoveryAction::Generate { vault } => {
            let root = resolve_existing_vault_path(vault)?;
            let pw = prompt_password("Master password: ")?;
            let mut unlocked = UnlockedVault::open(&root, pw.as_bytes())
                .context("failed to unlock pass2key vault")?;
            let phrase = unlocked
                .enable_recovery_key()
                .context("failed to enable 24-word recovery key")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "recovery_enabled",
                        "vault": root,
                        "recovery_phrase": phrase.as_str(),
                    }))?
                );
            } else {
                println!("Optional 24-word BIP-39 Recovery Kit enabled (vault upgraded to v2).");
                println!("Write these 24 words down offline and store them safely:\n");
                println!("  {}\n", phrase.as_str());
            }
            Ok(())
        }
        RecoveryAction::Disable { vault } => {
            let root = resolve_existing_vault_path(vault)?;
            let pw = prompt_password("Master password: ")?;
            let mut unlocked = UnlockedVault::open(&root, pw.as_bytes())
                .context("failed to unlock pass2key vault")?;
            unlocked
                .disable_recovery_key()
                .context("failed to disable recovery key")?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "status": "recovery_disabled", "vault": root })
                );
            } else {
                println!("Revoked 24-word recovery key and rotated internal vault master key.");
            }
            Ok(())
        }
        RecoveryAction::Recover { vault } => {
            let root = resolve_existing_vault_path(vault)?;
            eprint!("Enter 24-word recovery phrase: ");
            let _ = io::stderr().flush();
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            let phrase = Zeroizing::new(line);

            let new_pw1 = prompt_password("Enter new master password: ")?;
            if new_pw1.len() < 8 {
                bail!("new master password must be at least 8 characters");
            }
            let new_pw2 = prompt_password("Confirm new master password: ")?;
            if new_pw1.as_str() != new_pw2.as_str() {
                bail!("passwords do not match");
            }

            let recovered =
                UnlockedVault::recover_with_phrase(&root, phrase.as_str(), new_pw1.as_bytes())
                    .context(
                        "recovery failed (invalid 24-word phrase or vault has no recovery kit)",
                    )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "recovered",
                        "vault": root,
                        "credentials": recovered.credential_count(),
                    }))?
                );
            } else {
                println!(
                    "Vault recovered ({} passkeys) and master password updated.",
                    recovered.credential_count()
                );
            }
            Ok(())
        }
    }
}

fn handle_pam_setup(output: Option<PathBuf>) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = output;
        bail!("Linux PAM (`pam-u2f`) setup is only supported on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let target = output.unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map_or_else(|| PathBuf::from("."), PathBuf::from)
                .join(".config/Yubico/u2f_keys")
        });
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
        println!("Registering active pass2key FIDO2 authenticator with pamu2fcfg...");
        println!("Approve the WebAuthn prompt in pass2key when it appears.");
        let out = std::process::Command::new("pamu2fcfg")
            .args(["-u", &user])
            .output()
            .context("failed to run `pamu2fcfg` (install `pam-u2f` / `libpam-u2f`)")?;
        if !out.status.success() {
            bail!(
                "pamu2fcfg failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        std::fs::write(&target, &out.stdout)?;
        println!("\nSaved PAM U2F mapping to {}", target.display());
        println!(
            "To enable USB passkey approval for `sudo`, add this line at the top of /etc/pam.d/sudo:"
        );
        println!("  auth sufficient pam_u2f.so cue");
        Ok(())
    }
}

fn handle_update_check(json: bool) -> Result<()> {
    let url = "https://api.github.com/repos/logpr/pass2key/releases/latest";
    let out = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: pass2key",
            url,
        ])
        .output()
        .context("failed to execute `curl` to check GitHub Releases")?;
    if !out.status.success() {
        bail!(
            "release check failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let latest = val
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let release_url = val
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("https://github.com/logpr/pass2key/releases");
    let current = format!("v{}", env!("CARGO_PKG_VERSION"));
    let up_to_date = latest == current;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "current": current,
                "latest": latest,
                "up_to_date": up_to_date,
                "url": release_url,
            }))?
        );
    } else if up_to_date {
        println!("pass2key is up to date ({current}).");
    } else {
        println!("Update available: {latest} (installed: {current})");
        println!("Download: {release_url}");
    }
    Ok(())
}

fn handle_verify(vault: Option<PathBuf>, json: bool) -> Result<()> {
    let root = resolve_existing_vault_path(vault)?;
    let pw = prompt_password("Master password to verify vault: ")?;
    let report = verify_vault_integrity(&root, pw.as_bytes())
        .context("vault integrity verification failed")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Vault OK: {}", report.vault_path.display());
        println!("  Format version:  v{}", report.format_version);
        println!("  Label:           {}", report.config.label);
        println!("  Passkeys:        {}", report.credential_count);
        println!(
            "  CTAP2 PIN:       {}",
            if report.has_pin {
                "configured"
            } else {
                "not set"
            }
        );
        println!(
            "  Recovery kit:    {}",
            if report.has_recovery_key {
                "enabled (24-word BIP-39)"
            } else {
                "disabled"
            }
        );
        println!(
            "  Rollback backup: {}",
            if report.has_rollback_backup {
                "present (vault.p2k.bak)"
            } else {
                "none yet"
            }
        );
        if report.recovered_from_backup {
            println!("  WARNING: primary vault.p2k was damaged; verified via vault.p2k.bak.");
        }
    }
    Ok(())
}

fn handle_config(
    vault: Option<PathBuf>,
    label: Option<String>,
    auto_lock_secs: Option<u64>,
    json: bool,
) -> Result<()> {
    let root = resolve_existing_vault_path(vault)?;
    let cfg = if label.is_some() || auto_lock_secs.is_some() {
        update_vault_config(&root, label, auto_lock_secs)
            .context("failed to update vault config.toml")?
    } else {
        load_vault_config(&root).context("failed to read vault config.toml")?
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
    } else {
        println!("Vault:          {}", root.display());
        println!("Label:          {}", cfg.label);
        println!("Vault version:  v{}", cfg.vault_version);
        println!("Auto-lock secs: {}", cfg.auto_lock_secs);
    }
    Ok(())
}

fn handle_backup(vault: Option<PathBuf>, output: &Path, json: bool) -> Result<()> {
    let root = resolve_existing_vault_path(vault)?;
    let bytes = create_encrypted_backup(&root, output)
        .with_context(|| format!("failed to write encrypted backup to {}", output.display()))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "backed_up",
                "source": root,
                "output": output,
                "bytes": bytes,
            }))?
        );
    } else {
        println!(
            "Created encrypted backup ({bytes} bytes) at {}",
            output.display()
        );
    }
    Ok(())
}

fn handle_sync(vault: Option<PathBuf>, target: &Path, json: bool) -> Result<()> {
    let root = resolve_existing_vault_path(vault)?;
    if !target.is_dir() {
        bail!(
            "target path {} is not an accessible directory",
            target.display()
        );
    }
    let src_pw = prompt_password("Source vault master password: ")?;
    let mut src_vault = UnlockedVault::open(&root, src_pw.as_bytes())
        .context("failed to unlock source pass2key vault")?;

    let dst_pw_prompt = if has_vault(target) {
        "Target vault master password (press Enter to reuse source password): "
    } else {
        "New master password for target USB (press Enter to reuse source password): "
    };
    let dst_pw_input = prompt_password(dst_pw_prompt)?;
    let target_pw = if dst_pw_input.is_empty() {
        src_pw.as_bytes()
    } else {
        dst_pw_input.as_bytes()
    };

    let report = src_vault
        .sync_with_target(target, target_pw)
        .context("failed to synchronize USB vaults")?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Synchronized {} <-> {}", root.display(), target.display());
        if report.target_initialized {
            println!("  Target USB vault initialized.");
        }
        println!(
            "  Target: +{} added, {} updated",
            report.added_to_target, report.updated_on_target
        );
        println!(
            "  Source: +{} added, {} updated",
            report.added_to_source, report.updated_on_source
        );
    }
    Ok(())
}

fn handle_ssh_keygen(
    output: Option<PathBuf>,
    resident: bool,
    comment: Option<String>,
) -> Result<()> {
    let active_uhid = std::process::Command::new("fido2-token")
        .arg("-L")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("pass2key"));
    if !active_uhid {
        eprintln!(
            "Note: no active pass2key virtual UHID device detected in `fido2-token -L`.\n\
             Unlock your USB vault in `pass2key-ui` or `pass2key start` first."
        );
    }

    let key_path = output.unwrap_or_else(|| {
        std::env::var_os("HOME")
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
            .join(".ssh")
            .join("id_ed25519_sk")
    });
    if let Some(parent) = key_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut args = vec![
        "-t".to_owned(),
        "ed25519-sk".to_owned(),
        "-f".to_owned(),
        key_path.display().to_string(),
    ];
    if resident {
        args.push("-O".to_owned());
        args.push("resident".to_owned());
    }
    if let Some(c) = comment {
        args.push("-C".to_owned());
        args.push(c);
    }

    let status = std::process::Command::new("ssh-keygen")
        .args(&args)
        .status()
        .context("failed to execute `ssh-keygen` (is OpenSSH installed?)")?;
    if !status.success() {
        bail!("ssh-keygen exited with status {status}");
    }
    println!(
        "\nCreated OpenSSH FIDO2 key at {}. Use it with:\n  ssh -i {} user@host",
        key_path.display(),
        key_path.display()
    );
    Ok(())
}

fn handle_restore(
    backup: &Path,
    target: Option<PathBuf>,
    label: Option<String>,
    json: bool,
) -> Result<()> {
    let dest = resolve_init_target(target)?;
    let pw = prompt_password("Master password to verify backup: ")?;
    let restored = restore_encrypted_backup(backup, &dest, pw.as_bytes(), label)
        .context("failed to verify or restore encrypted backup")?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "restored",
                "target": restored.usb_root(),
                "credentials": restored.credential_count(),
            }))?
        );
    } else {
        println!(
            "Verified and restored vault ({} passkeys) to {}",
            restored.credential_count(),
            restored.usb_root().display()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    pass2key_core::harden_process_memory();
    init_logging();
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { path, label } => handle_init(path, label, cli.json),

        Commands::Start {
            vault,
            phase1_only,
            device_name,
            duration_secs,
        } => {
            if phase1_only {
                return runner::run_phase1_authenticator(device_name, duration_secs);
            }
            let root = resolve_existing_vault_path(vault)?;
            let pw = prompt_password("Master password to unlock vault: ")?;
            let unlocked = UnlockedVault::open(&root, pw.as_bytes())
                .context("failed to unlock pass2key vault")?;
            runner::run_phase2_authenticator(unlocked, device_name, duration_secs)
        }

        Commands::Devices => handle_devices(cli.json),

        Commands::Credentials { action } => handle_credentials(action, cli.json),

        Commands::Doctor => {
            let report = run_diagnostics();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("pass2key doctor\n");
                for check in &report.checks {
                    let tag = match check.status {
                        CheckStatus::Ok => "[OK]  ",
                        CheckStatus::Warn => "[WARN]",
                        CheckStatus::Fail => "[FAIL]",
                    };
                    println!("{tag} {}: {}", check.name, check.detail);
                    if let Some(ref rem) = check.remediation {
                        println!("       fix: {rem}");
                    }
                }
                println!();
                if report.ready_for_phase1 {
                    println!("Status: Ready to run virtual UHID FIDO2 authenticator.");
                } else {
                    println!("Status: Blocking issue(s) found. Resolve [FAIL] items above.");
                }
            }
            if !report.ready_for_phase1 {
                std::process::exit(1);
            }
            Ok(())
        }

        Commands::Version => {
            let info = VersionInfo {
                name: "pass2key",
                version: env!("CARGO_PKG_VERSION"),
                phase: "CTAP 2.1 (ES256 + Ed25519, ClientPIN, CredMgmt, hmac-secret, Native UI & Daemon)",
                aaguid: format_aaguid(&PASS2KEY_AAGUID),
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{} {}", info.name, info.version);
                println!("Capabilities: {}", info.phase);
                println!("AAGUID:       {}", info.aaguid);
            }
            Ok(())
        }

        Commands::Backup { vault, output } => handle_backup(vault, &output, cli.json),

        Commands::Restore {
            backup,
            target,
            label,
        } => handle_restore(&backup, target, label, cli.json),

        Commands::Sync { vault, target } => handle_sync(vault, &target, cli.json),

        Commands::SshKeygen {
            output,
            resident,
            comment,
        } => handle_ssh_keygen(output, resident, comment),

        Commands::Recovery { action } => handle_recovery(action, cli.json),

        Commands::PamSetup { output } => handle_pam_setup(output),

        Commands::UpdateCheck => handle_update_check(cli.json),

        Commands::Verify { vault } => handle_verify(vault, cli.json),

        Commands::Config {
            vault,
            label,
            auto_lock_secs,
        } => handle_config(vault, label, auto_lock_secs, cli.json),

        Commands::Status => query_daemon_ipc("status", cli.json),

        Commands::Stop => query_daemon_ipc("stop", cli.json),

        Commands::Lock => handle_ui_lock(cli.json),

        Commands::Unlock => handle_ui_unlock(cli.json),
    }
}
