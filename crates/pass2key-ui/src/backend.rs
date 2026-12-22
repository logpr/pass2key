//! Non-blocking background authenticator session, Hyprland auto-floating helper,
//! interactive notifications (`notify-send --action`), idle auto-lock, safe USB
//! eject (`udisksctl`), encrypted backup/restore, PIN/password ops, and systemd helper.

use std::env;
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use pass2key_core::DeviceIdentity;
use pass2key_ctap::{ConsentDecision, ConsentRequest};
#[cfg(target_os = "linux")]
use pass2key_ctap::{ConsentOperation, UserPresencePrompt, VaultAuthenticator};
#[cfg(target_os = "linux")]
use pass2key_hid::session::{UhidSessionConfig, run_uhid_session};
use pass2key_usb::{
    UsbStorageDevice, UsbWatcher, is_vault_still_present, list_usb_storage_devices,
};
use pass2key_vault::{
    CredentialSummary, SyncReport, UnlockedVault, VaultKdfParams, create_encrypted_backup,
    has_vault, inspect_vault, restore_encrypted_backup,
};
use tracing::info;
#[cfg(target_os = "linux")]
use tracing::warn;
use zeroize::Zeroizing;

fn set_private_mode(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
}

/// Active WebAuthn user presence prompt sent from the CTAP2 worker to the UI.
#[derive(Debug)]
pub struct PendingConsent {
    pub request: ConsentRequest,
    pub reply: mpsc::Sender<ConsentDecision>,
    pub resolved: Arc<AtomicBool>,
    pub received_at: Instant,
    pub selected_candidate: usize,
}

/// Host diagnostic item displayed in the System & UHID view.
#[derive(Debug, Clone)]
pub struct HostCheck {
    pub name: &'static str,
    pub ok: bool,
    pub warning: bool,
    pub detail: String,
}

/// Cached inspection state for a selected path (computed off the UI thread).
#[derive(Debug, Clone, Default)]
pub struct PathProbe {
    pub path: String,
    pub is_dir: bool,
    pub has_vault: bool,
    pub vault_label: Option<String>,
}

/// Non-secret persistent UI preferences saved at `~/.config/pass2key/ui.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiPrefs {
    /// Keep UHID authenticator running in background when the window is closed while unlocked.
    #[serde(default = "default_true")]
    pub keep_running_in_background: bool,
    /// Last manually selected folder or USB mount path.
    #[serde(default)]
    pub last_selected_path: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            keep_running_in_background: true,
            last_selected_path: None,
        }
    }
}

impl UiPrefs {
    fn file_path() -> Option<PathBuf> {
        #[cfg(target_os = "windows")]
        if let Some(appdata) = env::var_os("APPDATA")
            && !appdata.is_empty()
        {
            return Some(PathBuf::from(appdata).join("pass2key").join("ui.toml"));
        }
        #[cfg(target_os = "macos")]
        if let Some(home) = env::var_os("HOME") {
            return Some(PathBuf::from(home).join("Library/Application Support/pass2key/ui.toml"));
        }
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("pass2key").join("ui.toml"));
        }
        env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/pass2key/ui.toml"))
    }

    #[must_use]
    pub fn load() -> Self {
        let Some(path) = Self::file_path() else {
            return Self::default();
        };
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        toml::from_str(&text).unwrap_or_default()
    }

    /// Persist preferences atomically off the UI thread (`0600`).
    pub fn save_async(&self) {
        let Some(path) = Self::file_path() else {
            return;
        };
        let Ok(text) = toml::to_string_pretty(self) else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("pass2key-save-prefs".to_owned())
            .spawn(move || {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                    set_private_mode(parent, true);
                }
                let tmp = path.with_extension("toml.tmp");
                if fs::write(&tmp, text.as_bytes()).is_ok() {
                    set_private_mode(&tmp, false);
                    let _ = fs::rename(&tmp, &path);
                }
            });
    }
}

fn ui_runtime_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("pass2key")
}

#[must_use]
pub fn ui_sock_path() -> PathBuf {
    ui_runtime_dir().join("ui.sock")
}

#[must_use]
pub fn ui_state_path() -> PathBuf {
    ui_runtime_dir().join("ui-state.json")
}

/// Commands accepted over `$XDG_RUNTIME_DIR/pass2key/ui.sock` and the SNI tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIpcCommand {
    /// Restore and focus the `pass2key-ui` window.
    Show,
    /// Immediately lock and zeroize the active vault session (`pass2key lock`).
    Lock,
    /// Exit the `pass2key-ui` process cleanly (triggered from tray right-click menu).
    Quit,
}

/// Non-secret live UI/UHID snapshot written atomically to `$XDG_RUNTIME_DIR/pass2key/ui-state.json`
/// (`0600`) for `pass2key-daemon` and Waybar integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiRuntimeState {
    pub unlocked: bool,
    pub uhid_active: bool,
    pub vault_label: Option<String>,
    pub credential_count: usize,
    pub has_pin: bool,
    pub auto_lock_remaining_secs: Option<u64>,
}

/// Persist live UI state off the UI thread with `0600` permissions.
pub fn write_ui_state_async(state: UiRuntimeState) {
    let _ = std::thread::Builder::new()
        .name("pass2key-ui-state".to_owned())
        .spawn(move || {
            let dir = ui_runtime_dir();
            if fs::create_dir_all(&dir).is_err() {
                return;
            }
            set_private_mode(&dir, true);
            let path = ui_state_path();
            let tmp = dir.join("ui-state.json.tmp");
            if let Ok(json) = serde_json::to_vec(&state)
                && fs::write(&tmp, &json).is_ok()
            {
                set_private_mode(&tmp, false);
                let _ = fs::rename(&tmp, &path);
            }
        });
}

/// If another `pass2key-ui` instance is already running (e.g. hidden in background),
/// ask it to show and focus its window.
#[cfg(unix)]
#[must_use]
pub fn try_focus_existing_ui_instance() -> bool {
    let sock = ui_sock_path();
    let Ok(mut stream) = UnixStream::connect(&sock) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    if stream.write_all(b"show\n").is_err() {
        return false;
    }
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line).is_ok() && line.trim() == "ok"
}

#[cfg(not(unix))]
#[must_use]
pub const fn try_focus_existing_ui_instance() -> bool {
    false
}

/// Bind `$XDG_RUNTIME_DIR/pass2key/ui.sock` (`0600`) so launching `pass2key-ui`
/// again restores the background window and `pass2key lock` locks the session.
#[cfg(unix)]
pub fn spawn_ui_ipc_server(tx: mpsc::Sender<UiIpcCommand>, repaint_ctx: egui::Context) {
    let _ = std::thread::Builder::new()
        .name("pass2key-ui-ipc".to_owned())
        .spawn(move || {
            let dir = ui_runtime_dir();
            if fs::create_dir_all(&dir).is_err() {
                return;
            }
            set_private_mode(&dir, true);
            let sock = ui_sock_path();
            let _ = fs::remove_file(&sock);
            let Ok(listener) = UnixListener::bind(&sock) else {
                return;
            };
            set_private_mode(&sock, false);

            for incoming in listener.incoming().flatten() {
                let mut stream = incoming;
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                if reader.read_line(&mut line).is_ok() {
                    match line.trim() {
                        "show" => {
                            let _ = stream.write_all(b"ok\n");
                            restore_hyprland_window_blocking();
                            let _ = tx.send(UiIpcCommand::Show);
                            repaint_ctx.request_repaint();
                        }
                        "lock" => {
                            let _ = stream.write_all(b"ok\n");
                            let _ = tx.send(UiIpcCommand::Lock);
                            repaint_ctx.request_repaint();
                        }
                        _ => {}
                    }
                }
            }
        });
}

#[cfg(not(unix))]
pub fn spawn_ui_ipc_server(_tx: mpsc::Sender<UiIpcCommand>, _repaint_ctx: egui::Context) {}

/// Remove the single-instance UI socket and runtime state on clean process exit.
pub fn remove_ui_sock() {
    let _ = fs::remove_file(ui_sock_path());
    let _ = fs::remove_file(ui_state_path());
}

fn find_my_hyprland_window_addr() -> Option<(String, bool)> {
    env::var_os("HYPRLAND_INSTANCE_SIGNATURE")?;
    let my_pid = u64::from(std::process::id());
    let out = Command::new("hyprctl")
        .args(["-j", "clients"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let clients = serde_json::from_slice::<serde_json::Value>(&out.stdout).ok()?;
    let win = clients
        .as_array()?
        .iter()
        .find(|c| c.get("pid").and_then(serde_json::Value::as_u64) == Some(my_pid))?;
    let addr = win.get("address")?.as_str()?.to_owned();
    let floating = win
        .get("floating")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Some((addr, floating))
}

/// Ask Hyprland (when running inside a Hyprland session) to float and center
/// this process's window while keeping it freely resizable (`Super + Right-Click`).
pub fn spawn_hyprland_auto_float() {
    if env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("pass2key-hypr-float".to_owned())
        .spawn(move || {
            for _ in 0..30 {
                std::thread::sleep(Duration::from_millis(60));
                if let Some((addr, already_floating)) = find_my_hyprland_window_addr() {
                    if !already_floating {
                        let target = format!("address:{addr}");
                        let _ = Command::new("hyprctl")
                            .args(["dispatch", "setfloating", &target])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                        let _ = Command::new("hyprctl")
                            .args(["dispatch", "centerwindow"])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    return;
                }
            }
        });
}

/// Move this window silently to Hyprland's `special:pass2key` scratchpad so the
/// unlocked FIDO2 UHID authenticator stays active in the background with 0% CPU.
#[must_use]
pub fn is_hyprland_session() -> bool {
    env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
}

pub fn spawn_hyprland_hide_to_background() {
    if !is_hyprland_session() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("pass2key-hypr-hide".to_owned())
        .spawn(|| {
            if let Some((addr, _)) = find_my_hyprland_window_addr() {
                let arg = format!("special:pass2key,address:{addr}");
                let _ = Command::new("hyprctl")
                    .args(["dispatch", "movetoworkspacesilent", &arg])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        });
}

pub(crate) fn restore_hyprland_window_blocking() {
    if !is_hyprland_session() {
        return;
    }
    let Some((addr, _)) = find_my_hyprland_window_addr() else {
        return;
    };
    let active_ws = Command::new("hyprctl")
        .args(["-j", "activeworkspace"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .and_then(|v| v.get("id").and_then(serde_json::Value::as_i64))
        .unwrap_or(1);

    let move_arg = format!("{active_ws},address:{addr}");
    let focus_arg = format!("address:{addr}");
    let _ = Command::new("hyprctl")
        .args(["dispatch", "movetoworkspace", &move_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("hyprctl")
        .args(["dispatch", "focuswindow", &focus_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("hyprctl")
        .args(["dispatch", "centerwindow"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(target_os = "linux")]
struct GuiConsentPrompt {
    consent_tx: mpsc::Sender<PendingConsent>,
    last_activity: Arc<Mutex<Instant>>,
    repaint_ctx: egui::Context,
}

#[cfg(target_os = "linux")]
impl UserPresencePrompt for GuiConsentPrompt {
    fn confirm(&mut self, request: &ConsentRequest, cancel: &AtomicBool) -> ConsentDecision {
        if let Ok(mut ts) = self.last_activity.lock() {
            *ts = Instant::now();
        }

        let (reply_tx, reply_rx) = mpsc::channel();
        let resolved = Arc::new(AtomicBool::new(false));
        let notif_handle = spawn_interactive_consent_notification(
            request,
            reply_tx.clone(),
            Arc::clone(&resolved),
        );

        let pending = PendingConsent {
            request: request.clone(),
            reply: reply_tx,
            resolved: Arc::clone(&resolved),
            received_at: Instant::now(),
            selected_candidate: 0,
        };
        let _ = self.consent_tx.send(pending);
        self.repaint_ctx.request_repaint();

        let deadline = Instant::now() + Duration::from_secs(60);
        let decision = loop {
            if cancel.load(Ordering::SeqCst) {
                break ConsentDecision::Cancelled;
            }
            if Instant::now() >= deadline {
                break ConsentDecision::TimedOut;
            }
            if let Ok(decision) = reply_rx.recv_timeout(Duration::from_millis(80)) {
                break decision;
            }
        };

        resolved.store(true, Ordering::SeqCst);
        if let Some(handle) = notif_handle {
            handle.dismiss();
        }
        if let Ok(mut ts) = self.last_activity.lock() {
            *ts = Instant::now();
        }
        self.repaint_ctx.request_repaint();
        decision
    }
}

#[cfg(target_os = "linux")]
struct InteractiveNotificationHandle {
    child: Arc<Mutex<Option<std::process::Child>>>,
    notif_id: Arc<AtomicU32>,
}

#[cfg(target_os = "linux")]
impl InteractiveNotificationHandle {
    /// Immediately close the freedesktop desktop notification and terminate
    /// the waiting `notify-send` helper process so notifications never linger
    /// after an in-app approval, denial, cancel, or timeout.
    fn dismiss(self) {
        let id = self.notif_id.swap(0, Ordering::SeqCst);
        if id != 0 {
            close_desktop_notification(id);
        }
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
fn close_desktop_notification(id: u32) {
    if id == 0 {
        return;
    }
    let id_str = id.to_string();
    let busctl_ok = Command::new("busctl")
        .args([
            "--user",
            "call",
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "CloseNotification",
            "u",
            &id_str,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !busctl_ok {
        let _ = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.CloseNotification",
                &id_str,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(target_os = "linux")]
fn spawn_interactive_consent_notification(
    request: &ConsentRequest,
    reply_tx: mpsc::Sender<ConsentDecision>,
    resolved: Arc<AtomicBool>,
) -> Option<InteractiveNotificationHandle> {
    let (title, approve_label, deny_label) = match request.operation {
        ConsentOperation::MakeCredential => ("pass2key — Yeni Passkey", "Ekle", "Ekleme"),
        ConsentOperation::GetAssertion => ("pass2key — Passkey Girişi", "Onayla", "Reddet"),
        ConsentOperation::ExcludeListCheck => ("pass2key — Passkey Kontrolü", "Onayla", "Reddet"),
        ConsentOperation::Selection => ("pass2key — Anahtar Seçimi", "Onayla", "Reddet"),
        ConsentOperation::Reset => ("pass2key — KASA SIFIRLAMA", "Tümünü Sil", "İptal"),
    };

    let body = if request.operation == ConsentOperation::Reset {
        "UYARI: Tüm passkey'ler ve CTAP2 PIN kalıcı olarak silinecek!".to_owned()
    } else if request.candidates.len() > 1 {
        format!(
            "Site: {}\n{} hesap mevcut (seçmek için pencereyi kullanabilirsiniz)",
            request.rp_id,
            request.candidates.len()
        )
    } else if let Some(ref user) = request.user_name
        && !user.is_empty()
    {
        format!("Site: {}\nHesap: {user}", request.rp_id)
    } else {
        format!("Site: {}", request.rp_id)
    };

    let mut child = Command::new("notify-send")
        .args([
            "-a",
            "pass2key",
            "-u",
            "critical",
            "-t",
            "60000",
            "-p",
            "--action",
            &format!("approve={approve_label}"),
            "--action",
            &format!("deny={deny_label}"),
            "--wait",
            title,
            &body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let stdout = child.stdout.take()?;
    let shared_child = Arc::new(Mutex::new(Some(child)));
    let notif_id = Arc::new(AtomicU32::new(0));
    let waiter_id = Arc::clone(&notif_id);
    let waiter_child = Arc::clone(&shared_child);

    let _ = std::thread::Builder::new()
        .name("pass2key-notif-action".to_owned())
        .spawn(move || {
            let reader = BufReader::new(stdout);
            let mut got_id = false;
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !got_id && let Ok(parsed_id) = trimmed.parse::<u32>() {
                    got_id = true;
                    if resolved.load(Ordering::SeqCst) {
                        close_desktop_notification(parsed_id);
                    } else {
                        waiter_id.store(parsed_id, Ordering::SeqCst);
                    }
                    continue;
                }
                match trimmed {
                    "approve" => {
                        waiter_id.store(0, Ordering::SeqCst);
                        let _ = reply_tx.send(ConsentDecision::Approved);
                        break;
                    }
                    "deny" => {
                        waiter_id.store(0, Ordering::SeqCst);
                        let _ = reply_tx.send(ConsentDecision::Denied);
                        break;
                    }
                    _ => {}
                }
            }
            if let Ok(mut guard) = waiter_child.lock()
                && let Some(mut ch) = guard.take()
            {
                let _ = ch.wait();
            }
        });

    Some(InteractiveNotificationHandle {
        child: shared_child,
        notif_id,
    })
}

/// Live unlocked vault + UHID session + USB unplug & idle auto-lock guard.
///
/// All reads called from the egui UI thread (`is_unlocked`, `credentials`,
/// `has_pin`, `remaining_lock_secs`) are strictly non-blocking so USB `syncfs`
/// or Argon2id operations on worker threads can never freeze the Wayland event loop.
pub struct ActiveVaultSession {
    pub usb_root: PathBuf,
    pub label: String,
    pub vault: Arc<Mutex<Option<UnlockedVault>>>,
    pub uhid_running: Arc<AtomicBool>,
    pub uhid_error: Arc<Mutex<Option<String>>>,
    cached_unlocked: Arc<AtomicBool>,
    cached_has_pin: Arc<AtomicBool>,
    cached_has_recovery: Arc<AtomicBool>,
    cached_creds: Arc<Mutex<Vec<CredentialSummary>>>,
    auto_lock_secs: Arc<AtomicU64>,
    last_activity: Arc<Mutex<Instant>>,
    shutdown: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    uhid_thread: Option<JoinHandle<()>>,
    guard_thread: Option<JoinHandle<()>>,
    #[cfg(target_os = "linux")]
    consent_tx: mpsc::Sender<PendingConsent>,
    #[cfg(target_os = "linux")]
    repaint_ctx: egui::Context,
}

impl ActiveVaultSession {
    pub fn start(
        unlocked: UnlockedVault,
        consent_tx: mpsc::Sender<PendingConsent>,
        repaint_ctx: egui::Context,
    ) -> Self {
        let usb_root = unlocked.usb_root().to_path_buf();
        let label = unlocked.config().label.clone();
        let initial_has_pin = unlocked.has_pin();
        let initial_has_recovery = unlocked.has_recovery_key();
        let initial_creds = unlocked.list_credentials();
        let auto_lock_secs = Arc::new(AtomicU64::new(unlocked.config().auto_lock_secs));
        let shared_vault = Arc::new(Mutex::new(Some(unlocked)));
        let cached_unlocked = Arc::new(AtomicBool::new(true));
        let cached_has_pin = Arc::new(AtomicBool::new(initial_has_pin));
        let cached_has_recovery = Arc::new(AtomicBool::new(initial_has_recovery));
        let cached_creds = Arc::new(Mutex::new(initial_creds));
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let uhid_running = Arc::new(AtomicBool::new(false));
        let uhid_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let g_root = usb_root.clone();
        let g_vault = Arc::clone(&shared_vault);
        let g_unlocked = Arc::clone(&cached_unlocked);
        let g_activity = Arc::clone(&last_activity);
        let g_auto_lock = Arc::clone(&auto_lock_secs);
        let g_shutdown = Arc::clone(&shutdown);
        let g_cancel = Arc::clone(&cancel_flag);
        let g_ctx = repaint_ctx.clone();

        let guard_thread = std::thread::Builder::new()
            .name("pass2key-ui-usb-guard".to_owned())
            .spawn(move || {
                let mut tick = 0u8;
                while !g_shutdown.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(50));
                    tick = tick.wrapping_add(1);
                    if tick % 10 != 0 {
                        continue;
                    }

                    let usb_gone = !is_vault_still_present(&g_root);
                    let limit = g_auto_lock.load(Ordering::SeqCst);
                    let idle_expired = limit > 0
                        && g_activity
                            .lock()
                            .is_ok_and(|ts| ts.elapsed() >= Duration::from_secs(limit));

                    if usb_gone || idle_expired {
                        if usb_gone {
                            info!(path = %g_root.display(), "USB removed — locking vault");
                        } else {
                            info!(limit, "idle timeout reached — auto-locking vault");
                        }
                        g_cancel.store(true, Ordering::SeqCst);
                        g_shutdown.store(true, Ordering::SeqCst);
                        g_unlocked.store(false, Ordering::SeqCst);
                        if let Ok(mut guard) = g_vault.lock() {
                            *guard = None;
                        }
                        let reason = if usb_gone {
                            "USB sürücüsü çıkarıldı, kasa kilitlendi."
                        } else {
                            "Boşta kalma süresi doldu, kasa otomatik kilitlendi."
                        };
                        send_desktop_notification("pass2key — Kasa Kilitlendi", reason);
                        g_ctx.request_repaint();
                        break;
                    }
                }
            })
            .ok();

        #[cfg(not(target_os = "linux"))]
        let _ = consent_tx;
        let mut session = Self {
            usb_root,
            label,
            vault: shared_vault,
            uhid_running,
            uhid_error,
            cached_unlocked,
            cached_has_pin,
            cached_has_recovery,
            cached_creds,
            auto_lock_secs,
            last_activity,
            shutdown,
            cancel_flag,
            uhid_thread: None,
            guard_thread,
            #[cfg(target_os = "linux")]
            consent_tx,
            #[cfg(target_os = "linux")]
            repaint_ctx,
        };
        session.try_start_uhid();
        session
    }

    /// Opportunistically refresh UI snapshots via non-blocking `try_lock`.
    /// Never stalls the Wayland UI thread even while Argon2id or USB `syncfs` runs.
    pub fn try_refresh_cache(&self) {
        if let Ok(guard) = self.vault.try_lock() {
            match guard.as_ref() {
                Some(v) => {
                    self.cached_unlocked.store(true, Ordering::SeqCst);
                    self.cached_has_pin.store(v.has_pin(), Ordering::SeqCst);
                    self.cached_has_recovery
                        .store(v.has_recovery_key(), Ordering::SeqCst);
                    let creds = v.list_credentials();
                    if let Ok(mut c) = self.cached_creds.lock() {
                        *c = creds;
                    }
                }
                None => {
                    self.cached_unlocked.store(false, Ordering::SeqCst);
                }
            }
        }
    }

    pub fn touch_activity(&self) {
        if let Ok(mut ts) = self.last_activity.try_lock() {
            *ts = Instant::now();
        }
    }

    #[must_use]
    pub fn auto_lock_secs(&self) -> u64 {
        self.auto_lock_secs.load(Ordering::SeqCst)
    }

    /// Remaining seconds until idle auto-lock (`None` when auto-lock is disabled).
    #[must_use]
    pub fn remaining_lock_secs(&self) -> Option<u64> {
        let limit = self.auto_lock_secs.load(Ordering::SeqCst);
        if limit == 0 {
            return None;
        }
        let elapsed = self
            .last_activity
            .try_lock()
            .map_or(0, |ts| ts.elapsed().as_secs());
        Some(limit.saturating_sub(elapsed))
    }

    /// Update idle auto-lock immediately in memory and persist `config.toml` off-thread.
    pub fn spawn_set_auto_lock_secs(&self, secs: u64, ctx: egui::Context) {
        self.auto_lock_secs.store(secs, Ordering::SeqCst);
        self.touch_activity();
        let vault = Arc::clone(&self.vault);
        let _ = std::thread::Builder::new()
            .name("pass2key-set-autolock".to_owned())
            .spawn(move || {
                if let Ok(mut guard) = vault.lock()
                    && let Some(v) = guard.as_mut()
                {
                    let _ = v.set_auto_lock_secs(secs);
                }
                ctx.request_repaint();
            });
    }

    #[must_use]
    pub fn has_pin(&self) -> bool {
        self.cached_has_pin.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn has_recovery_key(&self) -> bool {
        self.cached_has_recovery.load(Ordering::SeqCst)
    }

    /// Enable or rotate the optional 24-word BIP-39 emergency recovery key off-thread.
    pub fn spawn_enable_recovery_key(
        &self,
        ctx: egui::Context,
    ) -> mpsc::Receiver<Result<Zeroizing<String>, String>> {
        self.touch_activity();
        let (tx, rx) = mpsc::channel();
        let vault = Arc::clone(&self.vault);
        let has_recovery = Arc::clone(&self.cached_has_recovery);
        let _ = std::thread::Builder::new()
            .name("pass2key-enable-recovery".to_owned())
            .spawn(move || {
                let res = match vault.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(v) => match v.enable_recovery_key() {
                            Ok(phrase) => {
                                has_recovery.store(true, Ordering::SeqCst);
                                Ok(phrase)
                            }
                            Err(e) => Err(e.to_string()),
                        },
                        None => Err("kasa kilitli".to_owned()),
                    },
                    Err(_) => Err("vault lock poisoned".to_owned()),
                };
                let _ = tx.send(res);
                ctx.request_repaint();
            });
        rx
    }

    /// Revoke the optional 24-word recovery key (and rotate internal master key) off-thread.
    pub fn spawn_disable_recovery_key(
        &self,
        ctx: egui::Context,
    ) -> mpsc::Receiver<Result<(), String>> {
        self.touch_activity();
        let (tx, rx) = mpsc::channel();
        let vault = Arc::clone(&self.vault);
        let has_recovery = Arc::clone(&self.cached_has_recovery);
        let _ = std::thread::Builder::new()
            .name("pass2key-disable-recovery".to_owned())
            .spawn(move || {
                let res = match vault.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(v) => match v.disable_recovery_key() {
                            Ok(()) => {
                                has_recovery.store(false, Ordering::SeqCst);
                                Ok(())
                            }
                            Err(e) => Err(e.to_string()),
                        },
                        None => Err("kasa kilitli".to_owned()),
                    },
                    Err(_) => Err("vault lock poisoned".to_owned()),
                };
                let _ = tx.send(res);
                ctx.request_repaint();
            });
        rx
    }

    /// Persist a new CTAP2 PIN off-thread (never blocks the UI on USB `syncfs`).
    pub fn spawn_set_ctap_pin(
        &self,
        pin: Zeroizing<String>,
        ctx: egui::Context,
    ) -> mpsc::Receiver<Result<(), String>> {
        self.touch_activity();
        let (tx, rx) = mpsc::channel();
        let vault = Arc::clone(&self.vault);
        let has_pin = Arc::clone(&self.cached_has_pin);
        let _ = std::thread::Builder::new()
            .name("pass2key-set-pin".to_owned())
            .spawn(move || {
                let res = match vault.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(v) => match v.set_pin(pin.as_bytes()) {
                            Ok(()) => {
                                has_pin.store(true, Ordering::SeqCst);
                                Ok(())
                            }
                            Err(e) => Err(e.to_string()),
                        },
                        None => Err("kasa kilitli".to_owned()),
                    },
                    Err(_) => Err("vault lock poisoned".to_owned()),
                };
                let _ = tx.send(res);
                ctx.request_repaint();
            });
        rx
    }

    #[cfg(target_os = "linux")]
    pub fn try_start_uhid(&mut self) {
        if self.uhid_running.load(Ordering::SeqCst) {
            return;
        }
        if let Some(prev) = self.uhid_thread.take() {
            let _ = std::thread::Builder::new()
                .name("pass2key-reap-uhid".to_owned())
                .spawn(move || {
                    let _ = prev.join();
                });
        }
        if let Ok(mut err) = self.uhid_error.try_lock() {
            *err = None;
        }

        let t_vault = Arc::clone(&self.vault);
        let t_activity = Arc::clone(&self.last_activity);
        let t_shutdown = Arc::clone(&self.shutdown);
        let t_cancel = Arc::clone(&self.cancel_flag);
        let t_running = Arc::clone(&self.uhid_running);
        let t_err = Arc::clone(&self.uhid_error);
        let t_consent = self.consent_tx.clone();
        let t_ctx = self.repaint_ctx.clone();

        self.uhid_thread = std::thread::Builder::new()
            .name("pass2key-ui-uhid".to_owned())
            .spawn(move || {
                let prompt = GuiConsentPrompt {
                    consent_tx: t_consent,
                    last_activity: t_activity,
                    repaint_ctx: t_ctx.clone(),
                };
                let auth = VaultAuthenticator::new(t_vault, prompt, Arc::clone(&t_cancel));
                t_running.store(true, Ordering::SeqCst);
                t_ctx.request_repaint();

                let res = run_uhid_session(
                    &UhidSessionConfig {
                        identity: DeviceIdentity::default(),
                        duration: None,
                    },
                    auth,
                    &t_shutdown,
                    &t_cancel,
                );

                t_running.store(false, Ordering::SeqCst);
                if let Err(err) = res {
                    let msg = err.to_string();
                    warn!(error = %msg, "UHID session could not start or terminated");
                    if let Ok(mut guard) = t_err.lock() {
                        *guard = Some(msg);
                    }
                }
                t_ctx.request_repaint();
            })
            .ok();
    }

    #[cfg(not(target_os = "linux"))]
    pub fn try_start_uhid(&mut self) {
        self.uhid_running.store(false, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.cached_unlocked.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn credentials(&self) -> Vec<CredentialSummary> {
        self.cached_creds
            .try_lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Update a credential's account name and note off-thread.
    pub fn spawn_update_credential_metadata(
        &self,
        id_hex: String,
        user_name: Option<String>,
        note: Option<String>,
        ctx: egui::Context,
    ) {
        self.touch_activity();
        let vault = Arc::clone(&self.vault);
        let cached_creds = Arc::clone(&self.cached_creds);
        let _ = std::thread::Builder::new()
            .name("pass2key-edit-cred".to_owned())
            .spawn(move || {
                if let Ok(mut guard) = vault.lock()
                    && let Some(v) = guard.as_mut()
                    && v.update_credential_metadata(&id_hex, user_name, note)
                        .is_ok()
                {
                    let updated = v.list_credentials();
                    if let Ok(mut c) = cached_creds.lock() {
                        *c = updated;
                    }
                }
                ctx.request_repaint();
            });
    }

    /// Synchronize the active unlocked vault bidirectionally with another USB mount
    /// or directory off-thread.
    pub fn spawn_sync_with_target(
        &self,
        target_root: PathBuf,
        target_password: Zeroizing<String>,
        ctx: egui::Context,
    ) -> mpsc::Receiver<Result<SyncReport, String>> {
        self.touch_activity();
        let (tx, rx) = mpsc::channel();
        let vault = Arc::clone(&self.vault);
        let cached_creds = Arc::clone(&self.cached_creds);
        let cached_has_pin = Arc::clone(&self.cached_has_pin);
        let _ = std::thread::Builder::new()
            .name("pass2key-usb-sync".to_owned())
            .spawn(move || {
                let res = match vault.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(v) => {
                            match v.sync_with_target(&target_root, target_password.as_bytes()) {
                                Ok(report) => {
                                    cached_has_pin.store(v.has_pin(), Ordering::SeqCst);
                                    let updated = v.list_credentials();
                                    if let Ok(mut c) = cached_creds.lock() {
                                        *c = updated;
                                    }
                                    Ok(report)
                                }
                                Err(err) => Err(err.to_string()),
                            }
                        }
                        None => Err("kasa kilitli".to_owned()),
                    },
                    Err(_) => Err("vault lock poisoned".to_owned()),
                };
                let _ = tx.send(res);
                ctx.request_repaint();
            });
        rx
    }

    /// Delete a credential off-thread so USB `syncfs` never stalls the UI.
    pub fn spawn_remove_credential(&self, id_hex: String, ctx: egui::Context) {
        self.touch_activity();
        let vault = Arc::clone(&self.vault);
        let cached_creds = Arc::clone(&self.cached_creds);
        let _ = std::thread::Builder::new()
            .name("pass2key-del-cred".to_owned())
            .spawn(move || {
                if let Ok(mut guard) = vault.lock()
                    && let Some(v) = guard.as_mut()
                    && v.remove_credential_by_hex_prefix(&id_hex).is_ok()
                {
                    let updated = v.list_credentials();
                    if let Ok(mut c) = cached_creds.lock() {
                        *c = updated;
                    }
                }
                ctx.request_repaint();
            });
    }

    /// Immediately signal cancellation/shutdown and perform thread joins +
    /// vault zeroization on a detached background thread (zero UI stall).
    pub fn stop_and_lock_async(mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        self.cached_unlocked.store(false, Ordering::SeqCst);
        let _ = std::thread::Builder::new()
            .name("pass2key-lock-cleanup".to_owned())
            .spawn(move || {
                self.stop_and_lock_blocking();
            });
    }

    /// Synchronously stop threads and zeroize the vault (for worker threads and `on_exit`).
    pub fn stop_and_lock_blocking(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        self.cached_unlocked.store(false, Ordering::SeqCst);
        if let Some(h) = self.uhid_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.guard_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut guard) = self.vault.lock() {
            *guard = None;
        }
    }
}

impl Drop for ActiveVaultSession {
    fn drop(&mut self) {
        self.stop_and_lock_blocking();
    }
}

/// Non-blocking 24-word BIP-39 emergency recovery + new master password setup.
pub fn spawn_recover_with_phrase(
    path: PathBuf,
    recovery_phrase: Zeroizing<String>,
    new_password: Zeroizing<String>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<UnlockedVault, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-vault-recover".to_owned())
        .spawn(move || {
            let res = UnlockedVault::recover_with_phrase(
                &path,
                recovery_phrase.as_str(),
                new_password.as_bytes(),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking Argon2id vault unlock.
pub fn spawn_unlock_vault(
    path: PathBuf,
    password: Zeroizing<String>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<UnlockedVault, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-vault-unlock".to_owned())
        .spawn(move || {
            let res = UnlockedVault::open(&path, password.as_bytes()).map_err(|e| e.to_string());
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking Argon2id vault init.
pub fn spawn_init_vault(
    path: PathBuf,
    password: Zeroizing<String>,
    label: Option<String>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<UnlockedVault, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-vault-init".to_owned())
        .spawn(move || {
            let res = UnlockedVault::init(
                &path,
                password.as_bytes(),
                label,
                VaultKdfParams::default_production(),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking master password rotation on the active vault.
pub fn spawn_change_password(
    vault: Arc<Mutex<Option<UnlockedVault>>>,
    current_pw: Zeroizing<String>,
    new_pw: Zeroizing<String>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<(), String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-pw-change".to_owned())
        .spawn(move || {
            let res = match vault.lock() {
                Ok(mut guard) => match guard.as_mut() {
                    Some(v) => v
                        .change_password(current_pw.as_bytes(), new_pw.as_bytes())
                        .map_err(|e| e.to_string()),
                    None => Err("kasa kilitli".to_owned()),
                },
                Err(_) => Err("vault lock poisoned".to_owned()),
            };
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking save dialog + encrypted `.p2k` backup export.
pub fn spawn_encrypted_backup(
    usb_root: PathBuf,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Option<Result<PathBuf, String>>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-backup".to_owned())
        .spawn(move || {
            let dest = rfd::FileDialog::new()
                .set_file_name("pass2key-backup.p2k")
                .add_filter("pass2key Encrypted Vault", &["p2k"])
                .save_file();
            let outcome = dest.map(|d| {
                create_encrypted_backup(&usb_root, &d)
                    .map(|_| d)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(outcome);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking file picker for `.p2k` encrypted backup restore.
pub fn spawn_pick_backup_file(repaint_ctx: egui::Context) -> mpsc::Receiver<Option<PathBuf>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-pick-backup".to_owned())
        .spawn(move || {
            let picked = rfd::FileDialog::new()
                .add_filter("pass2key Encrypted Vault", &["p2k"])
                .pick_file();
            let _ = tx.send(picked);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking verify + restore encrypted `.p2k` backup onto `target_root`.
pub fn spawn_restore_backup(
    backup_file: PathBuf,
    target_root: PathBuf,
    password: Zeroizing<String>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<UnlockedVault, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-restore".to_owned())
        .spawn(move || {
            let res =
                restore_encrypted_backup(&backup_file, &target_root, password.as_bytes(), None)
                    .map_err(|e| e.to_string());
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Stop & zeroize the active vault session off-thread, then safely unmount
/// the backing USB block device via `udisksctl unmount` (zero UI blocking).
pub fn spawn_lock_and_eject_usb(
    mut session: ActiveVaultSession,
    devices: Vec<UsbStorageDevice>,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<(), String>> {
    let (tx, rx) = mpsc::channel();
    let usb_root = session.usb_root.clone();
    session.cancel_flag.store(true, Ordering::SeqCst);
    session.shutdown.store(true, Ordering::SeqCst);
    session.cached_unlocked.store(false, Ordering::SeqCst);

    let _ = std::thread::Builder::new()
        .name("pass2key-usb-eject".to_owned())
        .spawn(move || {
            session.stop_and_lock_blocking();
            drop(session);

            let devnode = devices
                .into_iter()
                .find(|d| d.mount_point.as_deref() == Some(usb_root.as_path()))
                .map(|d| d.device_node);

            let res = if let Some(node) = devnode {
                let out = Command::new("udisksctl")
                    .args(["unmount", "-b", &node.display().to_string()])
                    .stdin(Stdio::null())
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        send_desktop_notification(
                            "pass2key — USB Güvenle Çıkarılabilir",
                            "Kasa kilitlendi ve USB sürücü ayrıldı.",
                        );
                        Ok(())
                    }
                    Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
                    Err(e) => Err(format!("udisksctl çalıştırılamadı: {e}")),
                }
            } else {
                Err("Seçili konum bir USB blok aygıtı değil; kasa kilitlendi.".to_owned())
            };
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

/// Non-blocking host diagnostics + systemd user daemon status check.
pub fn spawn_host_and_daemon_checks(
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<(Vec<HostCheck>, bool)> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-host-checks".to_owned())
        .spawn(move || {
            let checks = run_host_checks();
            let daemon = is_autostart_daemon_active();
            let _ = tx.send((checks, daemon));
            repaint_ctx.request_repaint();
        });
    rx
}

/// Check if user systemd daemon (`pass2key.service`) is enabled/active.
#[must_use]
pub fn is_autostart_daemon_active() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "pass2key.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Toggle the user systemd USB hotplug daemon (`~/.config/systemd/user/pass2key.service`).
pub fn spawn_toggle_autostart_daemon(
    enable: bool,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<bool, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-systemd-toggle".to_owned())
        .spawn(move || {
            let res = toggle_user_systemd_service(enable);
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

fn toggle_user_systemd_service(enable: bool) -> Result<bool, String> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME bulunamadı".to_owned())?;
    let unit_dir = home.join(".config/systemd/user");
    let unit_path = unit_dir.join("pass2key.service");

    if enable {
        fs::create_dir_all(&unit_dir).map_err(|e| e.to_string())?;
        let daemon_bin = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("pass2key-daemon")))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("/usr/bin/pass2key-daemon"));
        let unit = format!(
            "[Unit]\nDescription=pass2key USB Vault Hotplug Daemon\nAfter=graphical-session.target\n\n\
             [Service]\nType=simple\nExecStart={}\nRestart=on-failure\nRestartSec=3\n\n\
             [Install]\nWantedBy=graphical-session.target\n",
            daemon_bin.display()
        );
        fs::write(&unit_path, unit).map_err(|e| e.to_string())?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let out = Command::new("systemctl")
            .args(["--user", "enable", "--now", "pass2key.service"])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(true)
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    } else {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "pass2key.service"])
            .status();
        Ok(false)
    }
}

/// Background USB hotplug monitor that wakes the UI only when a USB block
/// device is actually added or removed (zero idle repaints while occluded).
pub fn spawn_usb_hotplug_notifier(repaint_ctx: egui::Context) -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-ui-hotplug".to_owned())
        .spawn(move || {
            let Ok(watcher) = UsbWatcher::new() else {
                return;
            };
            loop {
                std::thread::sleep(Duration::from_millis(500));
                if !watcher.poll_events().is_empty() {
                    if tx.send(()).is_err() {
                        break;
                    }
                    repaint_ctx.request_repaint();
                }
            }
        });
    rx
}

pub fn spawn_usb_and_path_scan(
    selected_path: String,
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<(Vec<UsbStorageDevice>, PathProbe)> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-usb-scan".to_owned())
        .spawn(move || {
            let devices = list_usb_storage_devices().unwrap_or_default();
            let current_valid =
                !selected_path.trim().is_empty() && Path::new(selected_path.trim()).is_dir();
            let effective_path = if current_valid {
                selected_path
            } else {
                devices
                    .iter()
                    .find(|d| d.has_vault)
                    .or_else(|| devices.iter().find(|d| d.writable))
                    .and_then(|d| d.mount_point.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            };
            let probe = probe_path(&effective_path);
            let _ = tx.send((devices, probe));
            repaint_ctx.request_repaint();
        });
    rx
}

pub fn spawn_folder_picker(repaint_ctx: egui::Context) -> mpsc::Receiver<Option<PathBuf>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-folder-picker".to_owned())
        .spawn(move || {
            let picked = rfd::FileDialog::new().pick_folder();
            let _ = tx.send(picked);
            repaint_ctx.request_repaint();
        });
    rx
}

#[must_use]
pub fn probe_path(path_str: &str) -> PathProbe {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return PathProbe::default();
    }
    let p = Path::new(trimmed);
    let is_dir = p.is_dir();
    let vault_present = is_dir && has_vault(p);
    let vault_label = if vault_present {
        inspect_vault(p).ok().map(|i| i.config.label)
    } else {
        None
    };
    PathProbe {
        path: trimmed.to_owned(),
        is_dir,
        has_vault: vault_present,
        vault_label,
    }
}

pub fn send_desktop_notification(title: &str, body: &str) {
    let _ = Command::new("notify-send")
        .args(["-a", "pass2key", "-u", "normal", title, body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[must_use]
pub fn run_host_checks() -> Vec<HostCheck> {
    #[cfg(target_os = "linux")]
    {
        vec![
            check_uhid(),
            check_udev_rule(),
            check_systemd_fido(),
            check_binary("libfido2 (fido2-token)", "fido2-token"),
            check_browsers(),
            check_wayland(),
        ]
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![HostCheck {
            name: "Platform",
            ok: true,
            warning: true,
            detail: format!(
                "{} — Taşınabilir USB kasa yönetimi aktif (sanal FIDO2 UHID şu an Linux'ta desteklenir)",
                env::consts::OS
            ),
        }]
    }
}

#[cfg(target_os = "linux")]
fn check_uhid() -> HostCheck {
    let path = Path::new("/dev/uhid");
    let Ok(meta) = fs::metadata(path) else {
        return HostCheck {
            name: "/dev/uhid Aygıtı",
            ok: false,
            warning: false,
            detail: "/dev/uhid bulunamadı (uhid çekirdek modülü yüklü değil)".to_owned(),
        };
    };
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o006) != 0 {
        return HostCheck {
            name: "/dev/uhid Aygıtı",
            ok: false,
            warning: true,
            detail: format!("/dev/uhid herkesin erişimine açık (mode {mode:04o}) — güvensiz!"),
        };
    }
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => HostCheck {
            name: "/dev/uhid Aygıtı",
            ok: true,
            warning: false,
            detail: format!("Okuma/yazma izni hazır (mode {mode:04o})"),
        },
        Err(err) => HostCheck {
            name: "/dev/uhid Aygıtı",
            ok: false,
            warning: false,
            detail: format!("Erişim reddedildi (mode {mode:04o}): {err}"),
        },
    }
}

#[cfg(target_os = "linux")]
fn check_udev_rule() -> HostCheck {
    let p = Path::new("/etc/udev/rules.d/70-pass2key-uhid.rules");
    if p.exists() {
        HostCheck {
            name: "pass2key udev Kuralı",
            ok: true,
            warning: false,
            detail: format!("Kurulu: {}", p.display()),
        }
    } else {
        HostCheck {
            name: "pass2key udev Kuralı",
            ok: false,
            warning: true,
            detail: "Kurulu değil (/etc/udev/rules.d/70-pass2key-uhid.rules)".to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
fn check_systemd_fido() -> HostCheck {
    let ok = Path::new("/usr/lib/udev/rules.d/60-fido-id.rules").exists()
        && Path::new("/usr/lib/udev/rules.d/70-uaccess.rules").exists();
    HostCheck {
        name: "systemd FIDO uaccess",
        ok,
        warning: !ok,
        detail: if ok {
            "0xF1D0 hidraw aygıtları aktif oturum için otomatik yetkilendirilir".to_owned()
        } else {
            "systemd FIDO udev kuralları eksik".to_owned()
        },
    }
}

#[cfg(target_os = "linux")]
fn check_binary(name: &'static str, bin: &str) -> HostCheck {
    let found = find_in_path(bin);
    HostCheck {
        name,
        ok: found,
        warning: !found,
        detail: if found {
            format!("`{bin}` bulundu")
        } else {
            format!("`{bin}` PATH içinde bulunamadı")
        },
    }
}

#[cfg(target_os = "linux")]
fn check_browsers() -> HostCheck {
    let mut found = Vec::new();
    for (bin, label) in [
        ("chromium", "Chromium"),
        ("google-chrome-stable", "Chrome"),
        ("firefox", "Firefox"),
    ] {
        if find_in_path(bin) && !found.contains(&label) {
            found.push(label);
        }
    }
    HostCheck {
        name: "Tarayıcılar",
        ok: !found.is_empty(),
        warning: found.is_empty(),
        detail: if found.is_empty() {
            "Desteklenen tarayıcı algılanmadı".to_owned()
        } else {
            format!("Algılandı: {}", found.join(", "))
        },
    }
}

#[cfg(target_os = "linux")]
fn check_wayland() -> HostCheck {
    let wl = env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "<yok>".to_owned());
    let de = env::var("XDG_CURRENT_DESKTOP").unwrap_or_else(|_| "<bilinmiyor>".to_owned());
    HostCheck {
        name: "Masaüstü Oturumu",
        ok: true,
        warning: false,
        detail: format!("Wayland={wl}, Masaüstü={de}"),
    }
}

#[cfg(target_os = "linux")]
fn find_in_path(bin: &str) -> bool {
    let Some(path) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path).any(|dir| dir.join(bin).is_file())
}

const UDEV_RULE_CONTENT: &str =
    "KERNEL==\"uhid\", SUBSYSTEM==\"misc\", GROUP=\"pass2key\", MODE=\"0660\", TAG+=\"uaccess\"\n";

pub const UDEV_SETUP_CMD: &str = "sudo groupadd -f --system pass2key && printf 'KERNEL==\"uhid\", SUBSYSTEM==\"misc\", GROUP=\"pass2key\", MODE=\"0660\", TAG+=\"uaccess\"\\n' | sudo tee /etc/udev/rules.d/70-pass2key-uhid.rules >/dev/null && sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uhid";

pub const OPENSSH_KEYGEN_CMD: &str = "ssh-keygen -t ed25519-sk -O resident -f ~/.ssh/id_ed25519_sk";

pub const PAM_SETUP_CMD: &str =
    "mkdir -p ~/.config/Yubico && pamu2fcfg -u \"$USER\" > ~/.config/Yubico/u2f_keys";

/// Explicit on-demand GitHub Releases version check (zero telemetry — runs only when clicked).
pub fn spawn_check_latest_release(
    repaint_ctx: egui::Context,
) -> mpsc::Receiver<Result<String, String>> {
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("pass2key-update-check".to_owned())
        .spawn(move || {
            let url = "https://api.github.com/repos/logpr/pass2key/releases/latest";
            let out = Command::new("curl")
                .args([
                    "-fsSL",
                    "--max-time",
                    "6",
                    "-H",
                    "Accept: application/vnd.github+json",
                    "-H",
                    "User-Agent: pass2key",
                    url,
                ])
                .stdin(Stdio::null())
                .output();
            let res = match out {
                Ok(o) if o.status.success() => {
                    match serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                        Ok(val) => match val.get("tag_name").and_then(serde_json::Value::as_str) {
                            Some(tag) => {
                                let current = format!("v{}", env!("CARGO_PKG_VERSION"));
                                if tag == current {
                                    Ok(format!("Güncelsiniz ({current})"))
                                } else {
                                    Ok(format!("Yeni sürüm mevcut: {tag} (mevcut: {current})"))
                                }
                            }
                            None => Err("GitHub yanıtında sürüm etiketi bulunamadı.".to_owned()),
                        },
                        Err(e) => Err(format!("Yanıt çözümlenemedi: {e}")),
                    }
                }
                Ok(o) => Err(format!(
                    "Sürüm kontrolü başarısız ({}): {}",
                    o.status,
                    String::from_utf8_lossy(&o.stderr).trim()
                )),
                Err(e) => Err(format!("curl çalıştırılamadı: {e}")),
            };
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    rx
}

pub fn spawn_pkexec_uhid_setup(repaint_ctx: egui::Context) -> mpsc::Receiver<Result<(), String>> {
    let (tx, rx) = mpsc::channel();
    let script = format!(
        "modprobe uhid 2>/dev/null || true; \
         groupadd -f --system pass2key; \
         printf '%s' '{UDEV_RULE_CONTENT}' > /etc/udev/rules.d/70-pass2key-uhid.rules; \
         chmod 0644 /etc/udev/rules.d/70-pass2key-uhid.rules; \
         udevadm control --reload-rules; \
         udevadm trigger /dev/uhid; \
         udevadm settle --timeout=3 2>/dev/null || true"
    );

    let _ = std::thread::Builder::new()
        .name("pass2key-pkexec-setup".to_owned())
        .spawn(move || {
            let outcome = Command::new("pkexec")
                .args(["/bin/sh", "-c", &script])
                .output();

            let result = match outcome {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                    if out.status.code() == Some(126) || out.status.code() == Some(127) {
                        Err("Yetkilendirme iptal edildi veya Polkit ajanı bulunamadı.".to_owned())
                    } else if stderr.is_empty() {
                        Err(format!("pkexec çıkış kodu: {:?}", out.status.code()))
                    } else {
                        Err(stderr)
                    }
                }
                Err(err) => Err(format!("pkexec çalıştırılamadı: {err}")),
            };

            let _ = tx.send(result);
            repaint_ctx.request_repaint();
        });

    rx
}
