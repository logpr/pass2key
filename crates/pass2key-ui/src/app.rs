//! Application state and actions. Lives for the whole process, independently of
//! the window, so closing the window never drops the unlocked vault.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::Key;
use pass2key_usb::UsbStorageDevice;
use pass2key_vault::UnlockedVault;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    ActiveVaultSession, HostCheck, PathProbe, PendingConsent, UiIpcCommand, UiPrefs,
    UiRuntimeState, send_desktop_notification, spawn_host_and_daemon_checks, spawn_init_vault,
    spawn_lock_and_eject_usb, spawn_recover_with_phrase, spawn_restore_backup, spawn_ui_ipc_server,
    spawn_unlock_vault, spawn_usb_and_path_scan, spawn_usb_hotplug_notifier, write_ui_state_async,
};
use crate::desktop::{TrayHandle, spawn_logind_lock_watcher, spawn_sni_tray};
use crate::vault_tools::VaultToolsState;
use crate::window::Waker;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Vault,
    Passkeys,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOpKind {
    Unlock,
    Init,
    Restore,
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySort {
    Site,
    Recent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDisplayMode {
    Masked,
    Visible,
}

pub struct PasskeyEditDraft {
    pub id_hex: String,
    pub user_name: String,
    pub note: String,
}

#[allow(clippy::struct_excessive_bools)]
pub struct Pass2KeyApp {
    pub active_tab: NavTab,
    pub prefs: UiPrefs,
    pub quit_requested: bool,
    pub want_window: bool,
    pub opened_for_consent: bool,
    pub notified_background: bool,
    pub ipc_rx: mpsc::Receiver<UiIpcCommand>,
    pub session_lock_rx: mpsc::Receiver<String>,
    pub tray: TrayHandle,
    pub last_published_state: Option<UiRuntimeState>,
    pub last_state_publish: Instant,
    pub usb_devices: Vec<UsbStorageDevice>,
    pub hotplug_rx: mpsc::Receiver<()>,
    pub last_usb_refresh: Instant,
    pub usb_scan_rx: Option<mpsc::Receiver<(Vec<UsbStorageDevice>, PathProbe)>>,

    pub selected_path: String,
    pub path_probe: PathProbe,
    pub password_input: String,
    pub password_confirm: String,
    pub recovery_mode: bool,
    pub recovery_phrase_input: String,
    pub label_input: String,
    pub form_error: Option<String>,
    pub restore_error: Option<String>,
    pub system_error: Option<String>,

    pub session: Option<ActiveVaultSession>,
    pub settings: VaultToolsState,
    pub consent_rx: mpsc::Receiver<PendingConsent>,
    pub consent_tx: mpsc::Sender<PendingConsent>,
    pub active_consent: Option<PendingConsent>,

    pub vault_op_rx: Option<(VaultOpKind, mpsc::Receiver<Result<UnlockedVault, String>>)>,
    pub folder_picker_rx: Option<mpsc::Receiver<Option<PathBuf>>>,
    pub uhid_setup_rx: Option<mpsc::Receiver<Result<(), String>>>,
    pub eject_rx: Option<mpsc::Receiver<Result<(), String>>>,
    pub daemon_toggle_rx: Option<mpsc::Receiver<Result<bool, String>>>,
    pub host_checks_rx: Option<mpsc::Receiver<(Vec<HostCheck>, bool)>>,
    pub daemon_active: bool,

    pub search_query: String,
    pub focus_search_next: bool,
    pub account_display: AccountDisplayMode,
    pub passkey_sort: PasskeySort,
    pub editing_cred: Option<PasskeyEditDraft>,
    pub pending_delete_id: Option<String>,
    pub host_checks: Vec<HostCheck>,
}

impl Pass2KeyApp {
    pub fn new() -> Self {
        let prefs = UiPrefs::load();
        let initial_path = prefs.last_selected_path.clone().unwrap_or_default();
        let (consent_tx, consent_rx) = mpsc::channel();
        let initial_scan = spawn_usb_and_path_scan(initial_path.clone(), Waker);
        let initial_host = spawn_host_and_daemon_checks(Waker);
        let hotplug_rx = spawn_usb_hotplug_notifier(Waker);
        let (ipc_tx, ipc_rx) = mpsc::channel();
        spawn_ui_ipc_server(ipc_tx.clone(), Waker);
        let tray = spawn_sni_tray(ipc_tx, Waker);
        let session_lock_rx = spawn_logind_lock_watcher(Waker);

        Self {
            active_tab: NavTab::Vault,
            prefs,
            quit_requested: false,
            want_window: false,
            opened_for_consent: false,
            notified_background: false,
            ipc_rx,
            session_lock_rx,
            tray,
            last_published_state: None,
            last_state_publish: Instant::now(),
            usb_devices: Vec::new(),
            hotplug_rx,
            last_usb_refresh: Instant::now(),
            usb_scan_rx: Some(initial_scan),
            selected_path: initial_path,
            path_probe: PathProbe::default(),
            password_input: String::new(),
            password_confirm: String::new(),
            recovery_mode: false,
            recovery_phrase_input: String::new(),
            label_input: "pass2key USB".to_owned(),
            form_error: None,
            restore_error: None,
            system_error: None,
            session: None,
            settings: VaultToolsState::default(),
            consent_rx,
            consent_tx,
            active_consent: None,
            vault_op_rx: None,
            folder_picker_rx: None,
            uhid_setup_rx: None,
            eject_rx: None,
            daemon_toggle_rx: None,
            host_checks_rx: Some(initial_host),
            daemon_active: false,
            search_query: String::new(),
            focus_search_next: false,
            account_display: AccountDisplayMode::Masked,
            passkey_sort: PasskeySort::Site,
            editing_cred: None,
            pending_delete_id: None,
            host_checks: Vec::new(),
        }
    }

    pub fn trigger_usb_scan(&mut self) {
        if self.usb_scan_rx.is_some() {
            return;
        }
        self.last_usb_refresh = Instant::now();
        self.usb_scan_rx = Some(spawn_usb_and_path_scan(self.selected_path.clone(), Waker));
    }

    pub fn trigger_host_checks(&mut self) {
        if self.host_checks_rx.is_some() {
            return;
        }
        self.host_checks_rx = Some(spawn_host_and_daemon_checks(Waker));
    }

    pub fn clear_password_fields(&mut self) {
        self.password_input.zeroize();
        self.password_confirm.zeroize();
        self.recovery_phrase_input.zeroize();
        self.settings.clear_secrets();
    }

    pub fn start_recovery_unlock(&mut self) {
        if self.vault_op_rx.is_some() {
            return;
        }
        self.form_error = None;
        if !self.path_probe.is_dir {
            self.form_error = Some("Geçerli bir USB veya dizin seçin.".to_owned());
            return;
        }
        if self.recovery_phrase_input.split_whitespace().count() != 24 {
            self.form_error = Some("24 kelimelik kurtarma ifadesinin tamamını girin.".to_owned());
            return;
        }
        if self.password_input.len() < 8 {
            self.form_error = Some("Yeni ana parola en az 8 karakter olmalıdır.".to_owned());
            return;
        }
        if self.password_input != self.password_confirm {
            self.form_error = Some("Yeni parolalar eşleşmiyor.".to_owned());
            return;
        }
        let phrase = Zeroizing::new(std::mem::take(&mut self.recovery_phrase_input));
        let new_pw = Zeroizing::new(std::mem::take(&mut self.password_input));
        self.password_confirm.zeroize();
        let rx =
            spawn_recover_with_phrase(PathBuf::from(&self.path_probe.path), phrase, new_pw, Waker);
        self.vault_op_rx = Some((VaultOpKind::Recover, rx));
    }

    pub fn start_unlock(&mut self) {
        if self.vault_op_rx.is_some() {
            return;
        }
        self.form_error = None;
        if !self.path_probe.is_dir {
            self.form_error = Some("Geçerli bir USB veya dizin seçin.".to_owned());
            return;
        }
        if self.password_input.is_empty() {
            self.form_error = Some("Ana parola boş bırakılamaz.".to_owned());
            return;
        }
        let pw = Zeroizing::new(std::mem::take(&mut self.password_input));
        self.password_confirm.zeroize();
        let rx = spawn_unlock_vault(PathBuf::from(&self.path_probe.path), pw, Waker);
        self.vault_op_rx = Some((VaultOpKind::Unlock, rx));
    }

    pub fn start_init(&mut self) {
        if self.vault_op_rx.is_some() {
            return;
        }
        self.form_error = None;
        if !self.path_probe.is_dir {
            self.form_error = Some("Geçerli bir USB veya dizin seçin.".to_owned());
            return;
        }
        if self.password_input.len() < 8 {
            self.form_error = Some("Ana parola en az 8 karakter olmalıdır.".to_owned());
            return;
        }
        if self.password_input != self.password_confirm {
            self.form_error = Some("Girilen parolalar eşleşmiyor.".to_owned());
            return;
        }
        let pw = Zeroizing::new(std::mem::take(&mut self.password_input));
        self.password_confirm.zeroize();
        let label =
            (!self.label_input.trim().is_empty()).then(|| self.label_input.trim().to_owned());
        let rx = spawn_init_vault(PathBuf::from(&self.path_probe.path), pw, label, Waker);
        self.vault_op_rx = Some((VaultOpKind::Init, rx));
    }

    pub fn start_restore(&mut self, backup_file: PathBuf, pw: Zeroizing<String>) {
        if self.vault_op_rx.is_some() || !self.path_probe.is_dir {
            return;
        }
        self.restore_error = None;
        let rx = spawn_restore_backup(backup_file, PathBuf::from(&self.path_probe.path), pw, Waker);
        self.vault_op_rx = Some((VaultOpKind::Restore, rx));
    }

    pub fn lock_active_session(&mut self) {
        self.clear_password_fields();
        self.search_query.zeroize();
        self.settings.active_panel = None;
        self.settings.security_feedback = None;
        if let Some(sess) = self.session.take() {
            sess.stop_and_lock_async();
            self.active_consent = None;
            self.editing_cred = None;
            self.pending_delete_id = None;
        }
    }

    pub fn lock_and_eject_usb(&mut self) {
        let Some(sess) = self.session.take() else {
            return;
        };
        self.clear_password_fields();
        self.search_query.zeroize();
        self.settings.active_panel = None;
        self.settings.security_feedback = None;
        self.active_consent = None;
        self.pending_delete_id = None;
        self.eject_rx = Some(spawn_lock_and_eject_usb(
            sess,
            self.usb_devices.clone(),
            Waker,
        ));
    }

    pub fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let (ctrl_l, ctrl_f) = ctx.input(|i| {
            (
                i.modifiers.ctrl && i.key_pressed(Key::L),
                i.modifiers.ctrl && i.key_pressed(Key::F),
            )
        });
        let (close, quit) = ctx.input(|i| {
            (
                i.modifiers.ctrl && i.key_pressed(Key::W),
                i.modifiers.ctrl && i.key_pressed(Key::Q),
            )
        });
        if close {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if quit {
            self.quit_requested = true;
        }
        if ctrl_l && self.session.is_some() {
            self.lock_active_session();
        }
        if ctrl_f && self.session.is_some() {
            self.active_tab = NavTab::Passkeys;
            self.focus_search_next = true;
        }
    }

    pub fn poll_vault_and_system_ops(&mut self) {
        self.settings.poll();

        if let Some((kind, ref rx)) = self.vault_op_rx
            && let Ok(result) = rx.try_recv()
        {
            self.vault_op_rx = None;
            match result {
                Ok(unlocked) => {
                    self.form_error = None;
                    self.restore_error = None;
                    self.settings.restore_file = None;
                    let lbl = unlocked.config().label.clone();
                    let session =
                        ActiveVaultSession::start(unlocked, self.consent_tx.clone(), Waker);
                    self.session = Some(session);
                    self.path_probe.has_vault = true;
                    self.path_probe.vault_label = Some(lbl);
                    if kind == VaultOpKind::Unlock
                        || kind == VaultOpKind::Restore
                        || kind == VaultOpKind::Recover
                    {
                        self.recovery_mode = false;
                        self.active_tab = NavTab::Passkeys;
                    } else {
                        self.trigger_usb_scan();
                    }
                }
                Err(err) => {
                    if kind == VaultOpKind::Restore {
                        self.restore_error = Some(err);
                    } else {
                        self.form_error = Some(err);
                    }
                }
            }
        }

        if let Some(ref rx) = self.uhid_setup_rx
            && let Ok(result) = rx.try_recv()
        {
            self.uhid_setup_rx = None;
            self.trigger_host_checks();
            match result {
                Ok(()) => {
                    self.system_error = None;
                    if let Some(ref mut sess) = self.session {
                        sess.try_start_uhid();
                    }
                }
                Err(err) => self.system_error = Some(err),
            }
        }

        if let Some(ref rx) = self.eject_rx
            && let Ok(res) = rx.try_recv()
        {
            self.eject_rx = None;
            if let Err(err) = res {
                self.form_error = Some(err);
            }
            self.trigger_usb_scan();
        }

        if let Some(ref rx) = self.daemon_toggle_rx
            && let Ok(res) = rx.try_recv()
        {
            self.daemon_toggle_rx = None;
            match res {
                Ok(active) => {
                    self.daemon_active = active;
                    self.system_error = None;
                }
                Err(err) => self.system_error = Some(err),
            }
        }

        if let Some(ref rx) = self.host_checks_rx
            && let Ok((checks, daemon)) = rx.try_recv()
        {
            self.host_checks_rx = None;
            self.host_checks = checks;
            self.daemon_active = daemon;
        }
    }

    pub fn poll_background_events(&mut self) {
        if let Some(ref sess) = self.session {
            sess.try_refresh_cache();
        }

        if let Some(ref rx) = self.usb_scan_rx
            && let Ok((devices, probe)) = rx.try_recv()
        {
            self.usb_scan_rx = None;
            self.usb_devices = devices;
            if probe.path != self.selected_path {
                self.selected_path.clone_from(&probe.path);
            }
            self.path_probe = probe;
        }

        if let Some(ref rx) = self.folder_picker_rx
            && let Ok(picked) = rx.try_recv()
        {
            self.folder_picker_rx = None;
            if let Some(dir) = picked {
                self.selected_path = dir.display().to_string();
                self.prefs.last_selected_path = Some(self.selected_path.clone());
                self.prefs.save_async();
                self.form_error = None;
                self.clear_password_fields();
                self.trigger_usb_scan();
            }
        }

        self.poll_vault_and_system_ops();

        if let Some(ref active) = self.active_consent
            && active.resolved.load(Ordering::SeqCst)
        {
            self.active_consent = None;
        }
        if self.active_consent.is_none()
            && let Ok(pending) = self.consent_rx.try_recv()
            && !pending.resolved.load(Ordering::SeqCst)
        {
            self.active_consent = Some(pending);
            self.want_window = true;
        }

        if let Some(ref sess) = self.session
            && !sess.is_unlocked()
        {
            if let Some(old) = self.session.take() {
                old.stop_and_lock_async();
            }
            self.active_consent = None;
            self.clear_password_fields();
            self.trigger_usb_scan();
        }

        while let Ok(cmd) = self.ipc_rx.try_recv() {
            match cmd {
                UiIpcCommand::Show => self.want_window = true,
                UiIpcCommand::Lock => self.lock_active_session(),
                UiIpcCommand::Quit => self.quit_requested = true,
            }
        }

        while let Ok(reason) = self.session_lock_rx.try_recv() {
            if self.session.is_some() {
                self.lock_active_session();
                send_desktop_notification("pass2key — Kasa Kilitlendi", &reason);
            }
        }

        self.maybe_publish_runtime_state();

        let mut hotplug_changed = false;
        while self.hotplug_rx.try_recv().is_ok() {
            hotplug_changed = true;
        }
        if hotplug_changed {
            self.trigger_usb_scan();
        }
    }

    /// Periodic drive rescan while a focused window is open.
    pub fn rescan_if_stale(&mut self) {
        if self.last_usb_refresh.elapsed() >= Duration::from_secs(4) {
            self.trigger_usb_scan();
        }
    }

    pub fn maybe_publish_runtime_state(&mut self) {
        let current = match &self.session {
            Some(sess) => UiRuntimeState {
                unlocked: sess.is_unlocked(),
                uhid_active: sess.uhid_running.load(Ordering::SeqCst),
                vault_label: Some(sess.label.clone()),
                credential_count: sess.credentials().len(),
                has_pin: sess.has_pin(),
                auto_lock_remaining_secs: sess.remaining_lock_secs(),
            },
            None => UiRuntimeState {
                unlocked: false,
                uhid_active: false,
                vault_label: None,
                credential_count: 0,
                has_pin: false,
                auto_lock_remaining_secs: None,
            },
        };
        let changed = self.last_published_state.as_ref() != Some(&current);
        if changed && self.last_state_publish.elapsed() >= Duration::from_millis(500)
            || self.last_published_state.is_none()
            || (self.last_published_state.as_ref().map(|s| s.unlocked) != Some(current.unlocked))
        {
            let tray_text = if current.uhid_active {
                format!(
                    "UHID Aktif ({} passkey) • Sol tık: Aç • Orta tık: Kilitle",
                    current.credential_count
                )
            } else if current.unlocked {
                "Kasa Açık • Sol tık: Aç • Orta tık: Kilitle".to_owned()
            } else {
                "Kasa Kilitli • Sol tık: Aç".to_owned()
            };
            self.tray.set_status(current.unlocked, &tray_text);
            self.last_published_state = Some(current.clone());
            self.last_state_publish = Instant::now();
            write_ui_state_async(current);
        }
    }
}

impl Pass2KeyApp {
    /// Forget typed secrets and revealed data once nobody is looking.
    pub fn on_window_closed(&mut self) {
        self.clear_password_fields();
        self.settings.active_panel = None;
        self.account_display = AccountDisplayMode::Masked;
        self.editing_cred = None;
        self.pending_delete_id = None;
        self.recovery_mode = false;
    }

    /// Zeroize the vault and join its threads before the process exits.
    pub fn lock_active_session_blocking(&mut self) {
        self.clear_password_fields();
        if let Some(mut sess) = self.session.take() {
            sess.stop_and_lock_blocking();
        }
    }
}
