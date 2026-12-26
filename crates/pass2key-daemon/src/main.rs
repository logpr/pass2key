//! Lightweight background daemon for `pass2key`.
//!
//! Responsibilities:
//! - Monitors removable USB storage insertion via Linux `udev`
//! - Auto-launches `pass2key-ui` when a USB drive containing `.pass2key/vault.p2k`
//!   is inserted (if `pass2key-ui` is not already running)
//! - Publishes live Waybar/bar status JSON to `$XDG_RUNTIME_DIR/pass2key/status.json`
//! - Exposes a `0600`-restricted Unix domain socket at
//!   `$XDG_RUNTIME_DIR/pass2key/daemon.sock` for `pass2key status` and `pass2key stop`

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use pass2key_core::harden_process_memory;
use pass2key_usb::{UsbWatcher, list_usb_storage_devices};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Deserialize)]
struct UiRuntimeState {
    unlocked: bool,
    uhid_active: bool,
    vault_label: Option<String>,
    credential_count: usize,
    has_pin: bool,
    auto_lock_remaining_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct WaybarStatus {
    text: String,
    tooltip: String,
    class: &'static str,
    vault_mounts: Vec<String>,
    ui_running: bool,
    unlocked: bool,
    uhid_active: bool,
    credential_count: usize,
    has_pin: bool,
    auto_lock_remaining_secs: Option<u64>,
}

fn runtime_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("pass2key")
}

fn ensure_private_runtime_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn is_ui_running() -> bool {
    // Ignore zombies left by other parents.
    Command::new("pgrep")
        .args(["-x", "-r", "R,S,D,T", "pass2key-ui"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn find_ui_binary() -> PathBuf {
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("pass2key-ui");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("pass2key-ui")
}

fn launch_ui_if_not_running(dir: &Path) {
    // If pass2key-ui is already running (possibly hidden in background), wake it via ui.sock.
    if let Ok(mut stream) = UnixStream::connect(dir.join("ui.sock")) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
        if stream.write_all(b"show\n").is_ok() {
            debug!("signaled running pass2key-ui via ui.sock");
            return;
        }
    }
    if is_ui_running() {
        debug!("pass2key-ui already running; skipping auto-launch");
        return;
    }
    let bin = find_ui_binary();
    match Command::new(&bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            info!(binary = %bin.display(), "auto-launched pass2key-ui for inserted USB vault");
            // Reap it when it exits: a zombie still looks "running" to pgrep.
            let _ = std::thread::Builder::new()
                .name("pass2key-reap-ui".to_owned())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
        Err(err) => {
            warn!(binary = %bin.display(), error = %err, "failed to auto-launch pass2key-ui");
        }
    }
}

fn read_ui_state(dir: &Path) -> Option<UiRuntimeState> {
    let text = fs::read_to_string(dir.join("ui-state.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_status_file(dir: &Path, vault_mounts: &[String]) {
    let ui_running = is_ui_running();
    let ui_state = if ui_running { read_ui_state(dir) } else { None };
    let (unlocked, uhid_active, credential_count, has_pin, auto_lock_remaining_secs) =
        match &ui_state {
            Some(s) => (
                s.unlocked,
                s.uhid_active,
                s.credential_count,
                s.has_pin,
                s.auto_lock_remaining_secs,
            ),
            None => (false, false, 0, false, None),
        };

    let (class, text, tooltip) = if uhid_active {
        let label = ui_state
            .as_ref()
            .and_then(|s| s.vault_label.as_deref())
            .unwrap_or("Kasa");
        let pin_str = if has_pin { "PIN aktif" } else { "PIN yok" };
        let timer_str = match auto_lock_remaining_secs {
            Some(rem) => format!(" • {:02}:{:02}", rem / 60, rem % 60),
            None => String::new(),
        };
        (
            "active",
            format!("P2K {credential_count}"),
            format!(
                "pass2key: UHID Aktif ({label}) • {credential_count} passkey • {pin_str}{timer_str}"
            ),
        )
    } else if unlocked {
        (
            "unlocked",
            "P2K".to_owned(),
            format!("pass2key: Kasa açık (UHID izni gerekli) • {credential_count} passkey"),
        )
    } else if !vault_mounts.is_empty() {
        (
            "locked",
            "P2K".to_owned(),
            format!("pass2key: kilitli USB ({})", vault_mounts.join(", ")),
        )
    } else {
        (
            "inactive",
            "P2K".to_owned(),
            "pass2key: USB kasa takılı değil".to_owned(),
        )
    };

    let status = WaybarStatus {
        text,
        tooltip,
        class,
        vault_mounts: vault_mounts.to_vec(),
        ui_running,
        unlocked,
        uhid_active,
        credential_count,
        has_pin,
        auto_lock_remaining_secs,
    };
    if let Ok(json) = serde_json::to_string(&status) {
        let tmp = dir.join("status.json.tmp");
        let dst = dir.join("status.json");
        if fs::write(&tmp, json.as_bytes()).is_ok() {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            let _ = fs::rename(&tmp, &dst);
        }
    }
}

fn spawn_signal_watcher() -> Result<Arc<AtomicBool>> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    std::thread::Builder::new()
        .name("pass2key-daemon-signal".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let mut sigint =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                std::future::poll_fn(|cx| {
                    if let Some(ref mut s) = sigint
                        && s.poll_recv(cx).is_ready()
                    {
                        return std::task::Poll::Ready(());
                    }
                    if let Some(ref mut s) = sigterm
                        && s.poll_recv(cx).is_ready()
                    {
                        return std::task::Poll::Ready(());
                    }
                    std::task::Poll::Pending
                })
                .await;
                flag.store(true, Ordering::SeqCst);
            });
        })
        .context("failed to spawn daemon signal watcher")?;
    Ok(shutdown)
}

fn handle_ipc_clients(listener: &UnixListener, dir: &Path, shutdown: &AtomicBool) {
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let mut line = String::new();
        let mut reader = BufReader::new(&stream);
        if reader.read_line(&mut line).is_ok() {
            if line.trim() == "stop" {
                let _ = stream.write_all(b"{\"status\":\"stopping\"}\n");
                shutdown.store(true, Ordering::SeqCst);
            } else {
                let status = fs::read_to_string(dir.join("status.json"))
                    .unwrap_or_else(|_| "{\"class\":\"inactive\"}\n".to_owned());
                let _ = stream.write_all(status.as_bytes());
                let _ = stream.write_all(b"\n");
            }
        }
    }
}

fn main() -> Result<()> {
    harden_process_memory();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let dir = runtime_dir();
    ensure_private_runtime_dir(&dir)?;

    let sock_path = dir.join("daemon.sock");
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind IPC socket at {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let shutdown = spawn_signal_watcher()?;
    let watcher = UsbWatcher::new().ok();

    let mut known_vaults: HashSet<String> = list_usb_storage_devices()
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.has_vault)
        .filter_map(|d| d.mount_point.map(|p| p.display().to_string()))
        .collect();

    let initial_list: Vec<String> = known_vaults.iter().cloned().collect();
    write_status_file(&dir, &initial_list);

    info!(
        socket = %sock_path.display(),
        "pass2key-daemon listening for USB vaults and local IPC"
    );

    let mut last_scan = Instant::now();
    let mut pending_rescan_until: Option<Instant> = None;

    while !shutdown.load(Ordering::SeqCst) {
        handle_ipc_clients(&listener, &dir, &shutdown);

        let hotplug = watcher
            .as_ref()
            .is_some_and(|w| !w.poll_events().is_empty());
        if hotplug {
            // Allow automounters (udisks2) up to 4 seconds to mount newly inserted USB partitions.
            pending_rescan_until = Some(Instant::now() + Duration::from_secs(4));
        }

        let fast_scan = pending_rescan_until.is_some_and(|until| Instant::now() < until);
        let interval = if fast_scan {
            Duration::from_millis(400)
        } else {
            Duration::from_secs(2)
        };

        if hotplug || last_scan.elapsed() >= interval {
            last_scan = Instant::now();
            let current: HashSet<String> = list_usb_storage_devices()
                .unwrap_or_default()
                .into_iter()
                .filter(|d| d.has_vault)
                .filter_map(|d| d.mount_point.map(|p| p.display().to_string()))
                .collect();

            let newly_inserted = current.iter().any(|m| !known_vaults.contains(m));
            if newly_inserted {
                launch_ui_if_not_running(&dir);
            }

            let list: Vec<String> = current.iter().cloned().collect();
            write_status_file(&dir, &list);
            known_vaults = current;
        }

        std::thread::sleep(Duration::from_millis(120));
    }

    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(dir.join("status.json"));
    info!("pass2key-daemon stopped cleanly");
    Ok(())
}
