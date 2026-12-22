//! Native Wayland/Hyprland floating, resizable desktop application for `pass2key`.
//!
//! - Pure `#010101` OLED aesthetic + GitHub Green (`#238636`) + `Noto Sans Mono`
//! - Auto-floats on Hyprland via `hyprctl` while staying fully resizable (`Super + Right-Click`)
//! - 100% non-blocking UI thread (all KDF, USB `syncfs`, udev, systemd, and eject run off-thread)
//! - Clean 3-tab structure: `Kasa`, `Passkeys`, and dedicated `Ayarlar`

mod backend;
mod desktop;
mod theme;
mod vault_tools;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Align, Color32, CornerRadius, Frame, Key, Layout, Margin, RichText, Stroke, Vec2};
use pass2key_core::{PASS2KEY_AAGUID, format_aaguid, harden_process_memory};
use pass2key_ctap::{ConsentDecision, ConsentOperation};
use pass2key_usb::UsbStorageDevice;
use pass2key_vault::{CredentialSummary, UnlockedVault};
use tracing_subscriber::EnvFilter;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    ActiveVaultSession, HostCheck, PathProbe, PendingConsent, UiIpcCommand, UiPrefs,
    UiRuntimeState, is_hyprland_session, remove_ui_sock, send_desktop_notification,
    spawn_folder_picker, spawn_host_and_daemon_checks, spawn_hyprland_auto_float,
    spawn_hyprland_hide_to_background, spawn_init_vault, spawn_lock_and_eject_usb,
    spawn_pkexec_uhid_setup, spawn_recover_with_phrase, spawn_restore_backup,
    spawn_toggle_autostart_daemon, spawn_ui_ipc_server, spawn_unlock_vault,
    spawn_usb_and_path_scan, spawn_usb_hotplug_notifier, try_focus_existing_ui_instance,
    write_ui_state_async,
};
use crate::desktop::{TrayHandle, spawn_logind_lock_watcher, spawn_sni_tray};
use crate::theme::{
    ACCENT_AMBER, ACCENT_RED, BG_BASE, BG_CARD, BG_CHROME, BG_INPUT, BORDER_SUBTLE, DANGER_FILL,
    GH_GREEN, GH_GREEN_BRIGHT, GH_GREEN_HOVER, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
    accent_card, apply_theme, badge, centered_badge, centered_column, danger_button,
    draw_rp_avatar, ghost_button, hairline_divider, primary_button, secondary_button, styled_input,
    surface_card,
};
use crate::vault_tools::{DaemonUiState, SettingsAction, SettingsContext, VaultToolsState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Vault,
    Passkeys,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultOpKind {
    Unlock,
    Init,
    Restore,
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasskeySort {
    Site,
    Recent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountDisplayMode {
    Masked,
    Visible,
}

struct PasskeyEditDraft {
    id_hex: String,
    user_name: String,
    note: String,
}

#[allow(clippy::struct_excessive_bools)]
struct Pass2KeyApp {
    active_tab: NavTab,
    prefs: UiPrefs,
    allow_exit: bool,
    ipc_rx: mpsc::Receiver<UiIpcCommand>,
    session_lock_rx: mpsc::Receiver<String>,
    tray: TrayHandle,
    last_published_state: Option<UiRuntimeState>,
    last_state_publish: Instant,
    usb_devices: Vec<UsbStorageDevice>,
    hotplug_rx: mpsc::Receiver<()>,
    last_usb_refresh: Instant,
    usb_scan_rx: Option<mpsc::Receiver<(Vec<UsbStorageDevice>, PathProbe)>>,

    selected_path: String,
    path_probe: PathProbe,
    password_input: String,
    password_confirm: String,
    recovery_mode: bool,
    recovery_phrase_input: String,
    label_input: String,
    form_error: Option<String>,
    restore_error: Option<String>,
    system_error: Option<String>,

    session: Option<ActiveVaultSession>,
    settings: VaultToolsState,
    consent_rx: mpsc::Receiver<PendingConsent>,
    consent_tx: mpsc::Sender<PendingConsent>,
    active_consent: Option<PendingConsent>,

    vault_op_rx: Option<(VaultOpKind, mpsc::Receiver<Result<UnlockedVault, String>>)>,
    folder_picker_rx: Option<mpsc::Receiver<Option<PathBuf>>>,
    uhid_setup_rx: Option<mpsc::Receiver<Result<(), String>>>,
    eject_rx: Option<mpsc::Receiver<Result<(), String>>>,
    daemon_toggle_rx: Option<mpsc::Receiver<Result<bool, String>>>,
    host_checks_rx: Option<mpsc::Receiver<(Vec<HostCheck>, bool)>>,
    daemon_active: bool,

    search_query: String,
    focus_search_next: bool,
    account_display: AccountDisplayMode,
    passkey_sort: PasskeySort,
    editing_cred: Option<PasskeyEditDraft>,
    pending_delete_id: Option<String>,
    host_checks: Vec<HostCheck>,
}

impl Pass2KeyApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_theme(&cc.egui_ctx);
        spawn_hyprland_auto_float();

        let prefs = UiPrefs::load();
        let initial_path = prefs.last_selected_path.clone().unwrap_or_default();
        let (consent_tx, consent_rx) = mpsc::channel();
        let initial_scan = spawn_usb_and_path_scan(initial_path.clone(), cc.egui_ctx.clone());
        let initial_host = spawn_host_and_daemon_checks(cc.egui_ctx.clone());
        let hotplug_rx = spawn_usb_hotplug_notifier(cc.egui_ctx.clone());
        let (ipc_tx, ipc_rx) = mpsc::channel();
        spawn_ui_ipc_server(ipc_tx.clone(), cc.egui_ctx.clone());
        let tray = spawn_sni_tray(ipc_tx, cc.egui_ctx.clone());
        let session_lock_rx = spawn_logind_lock_watcher(cc.egui_ctx.clone());

        Self {
            active_tab: NavTab::Vault,
            prefs,
            allow_exit: false,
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

    fn trigger_usb_scan(&mut self, ctx: &egui::Context) {
        if self.usb_scan_rx.is_some() {
            return;
        }
        self.last_usb_refresh = Instant::now();
        self.usb_scan_rx = Some(spawn_usb_and_path_scan(
            self.selected_path.clone(),
            ctx.clone(),
        ));
    }

    fn trigger_host_checks(&mut self, ctx: &egui::Context) {
        if self.host_checks_rx.is_some() {
            return;
        }
        self.host_checks_rx = Some(spawn_host_and_daemon_checks(ctx.clone()));
    }

    fn clear_password_fields(&mut self) {
        self.password_input.zeroize();
        self.password_confirm.zeroize();
        self.recovery_phrase_input.zeroize();
        self.settings.clear_secrets();
    }

    fn start_recovery_unlock(&mut self, ctx: &egui::Context) {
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
        let rx = spawn_recover_with_phrase(
            PathBuf::from(&self.path_probe.path),
            phrase,
            new_pw,
            ctx.clone(),
        );
        self.vault_op_rx = Some((VaultOpKind::Recover, rx));
    }

    fn start_unlock(&mut self, ctx: &egui::Context) {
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
        let rx = spawn_unlock_vault(PathBuf::from(&self.path_probe.path), pw, ctx.clone());
        self.vault_op_rx = Some((VaultOpKind::Unlock, rx));
    }

    fn start_init(&mut self, ctx: &egui::Context) {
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
        let rx = spawn_init_vault(PathBuf::from(&self.path_probe.path), pw, label, ctx.clone());
        self.vault_op_rx = Some((VaultOpKind::Init, rx));
    }

    fn start_restore(&mut self, backup_file: PathBuf, pw: Zeroizing<String>, ctx: &egui::Context) {
        if self.vault_op_rx.is_some() || !self.path_probe.is_dir {
            return;
        }
        self.restore_error = None;
        let rx = spawn_restore_backup(
            backup_file,
            PathBuf::from(&self.path_probe.path),
            pw,
            ctx.clone(),
        );
        self.vault_op_rx = Some((VaultOpKind::Restore, rx));
    }

    fn lock_active_session(&mut self) {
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

    fn lock_and_eject_usb(&mut self, ctx: &egui::Context) {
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
            ctx.clone(),
        ));
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let (ctrl_l, ctrl_f) = ctx.input(|i| {
            (
                i.modifiers.ctrl && i.key_pressed(Key::L),
                i.modifiers.ctrl && i.key_pressed(Key::F),
            )
        });
        if ctrl_l && self.session.is_some() {
            self.lock_active_session();
        }
        if ctrl_f && self.session.is_some() {
            self.active_tab = NavTab::Passkeys;
            self.focus_search_next = true;
        }
    }

    fn poll_vault_and_system_ops(&mut self, ctx: &egui::Context) {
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
                        ActiveVaultSession::start(unlocked, self.consent_tx.clone(), ctx.clone());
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
                        self.trigger_usb_scan(ctx);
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
            self.trigger_host_checks(ctx);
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
            self.trigger_usb_scan(ctx);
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

    fn poll_background_events(&mut self, ctx: &egui::Context) {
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
                self.trigger_usb_scan(ctx);
            }
        }

        self.poll_vault_and_system_ops(ctx);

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
        }

        if let Some(ref sess) = self.session
            && !sess.is_unlocked()
        {
            if let Some(old) = self.session.take() {
                old.stop_and_lock_async();
            }
            self.active_consent = None;
            self.clear_password_fields();
            self.trigger_usb_scan(ctx);
        }

        while let Ok(cmd) = self.ipc_rx.try_recv() {
            match cmd {
                UiIpcCommand::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                UiIpcCommand::Lock => {
                    self.lock_active_session();
                }
                UiIpcCommand::Quit => {
                    self.allow_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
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
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if hotplug_changed || (focused && self.last_usb_refresh.elapsed() >= Duration::from_secs(4))
        {
            self.trigger_usb_scan(ctx);
        }
    }

    fn maybe_publish_runtime_state(&mut self) {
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

    fn render_top_status(&mut self, ui: &mut egui::Ui) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if self.session.is_some()
                && ui
                    .add(
                        egui::Button::new(
                            RichText::new("Kilitle")
                                .size(11.5)
                                .strong()
                                .color(ACCENT_RED),
                        )
                        .fill(Color32::from_rgba_unmultiplied(248, 81, 73, 20))
                        .stroke(Stroke::new(
                            1.0_f32,
                            Color32::from_rgba_unmultiplied(248, 81, 73, 100),
                        ))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(0.0, 26.0)),
                    )
                    .clicked()
            {
                self.lock_active_session();
            }

            let (dot_color, status_text) = match &self.session {
                Some(s) if s.uhid_running.load(Ordering::SeqCst) => (GH_GREEN_BRIGHT, "UHID Aktif"),
                Some(_) => (ACCENT_AMBER, "Kasa Açık"),
                None => (TEXT_MUTED, "Kilitli"),
            };

            ui.horizontal(|ui| {
                if let Some(ref sess) = self.session
                    && let Some(rem) = sess.remaining_lock_secs()
                {
                    let mins = rem / 60;
                    let secs = rem % 60;
                    ui.label(
                        RichText::new(format!("{mins:02}:{secs:02}"))
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                }
                ui.label(RichText::new(status_text).size(11.5).color(TEXT_SECONDARY));
                let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.5, dot_color);
            });
        });
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_centered(|ui| {
            ui.label(
                RichText::new("pass2key")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );

            ui.add_space(24.0);

            let cred_count = self.session.as_ref().map_or(0, |s| s.credentials().len());
            let tabs = [
                (NavTab::Vault, "Kasa".to_owned()),
                (
                    NavTab::Passkeys,
                    if cred_count > 0 {
                        format!("Passkeys ({cred_count})")
                    } else {
                        "Passkeys".to_owned()
                    },
                ),
                (NavTab::Settings, "Ayarlar".to_owned()),
            ];

            for (tab, label) in tabs {
                let active = self.active_tab == tab;
                let fill = if active {
                    GH_GREEN
                } else {
                    Color32::TRANSPARENT
                };
                let text_color = if active {
                    Color32::WHITE
                } else {
                    TEXT_SECONDARY
                };
                let btn =
                    egui::Button::new(RichText::new(label).size(12.0).strong().color(text_color))
                        .fill(fill)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(0.0, 26.0));
                if ui.add(btn).clicked() {
                    if self.active_tab != tab {
                        self.clear_password_fields();
                        self.form_error = None;
                        self.restore_error = None;
                    }
                    self.active_tab = tab;
                    if let Some(ref s) = self.session {
                        s.touch_activity();
                    }
                    if tab == NavTab::Settings {
                        self.trigger_host_checks(ctx);
                    }
                }
            }

            self.render_top_status(ui);
        });
    }

    fn render_usb_chips(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let devices = self.usb_devices.clone();
        if devices.is_empty() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for dev in &devices {
                let mount_str = dev
                    .mount_point
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let is_selected = !mount_str.is_empty() && self.selected_path == mount_str;
                let name = dev
                    .label
                    .clone()
                    .or_else(|| dev.model.clone())
                    .unwrap_or_else(|| dev.device_node.display().to_string());
                let fs_tag = dev.filesystem.as_deref().unwrap_or("usb");
                let chip_text = format!("{name} ({fs_tag})");

                let fill = if is_selected {
                    Color32::from_rgba_unmultiplied(35, 134, 54, 34)
                } else {
                    BG_CARD
                };
                let stroke = if is_selected {
                    Stroke::new(1.0_f32, GH_GREEN_HOVER)
                } else {
                    Stroke::new(1.0_f32, BORDER_SUBTLE)
                };
                let color = if is_selected {
                    GH_GREEN_BRIGHT
                } else {
                    TEXT_SECONDARY
                };

                let btn =
                    egui::Button::new(RichText::new(chip_text).size(11.5).strong().color(color))
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(0.0, 30.0));
                if ui.add_enabled(!mount_str.is_empty(), btn).clicked() {
                    self.selected_path.clone_from(&mount_str);
                    self.prefs.last_selected_path = Some(mount_str);
                    self.prefs.save_async();
                    self.form_error = None;
                    self.clear_password_fields();
                    self.trigger_usb_scan(ctx);
                }
            }
        });
        ui.add_space(8.0);
    }

    fn render_usb_selector_strip(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.render_usb_chips(ui, ctx);

        let path_display = if self.selected_path.trim().is_empty() {
            "USB bellek takın veya bir klasör seçin".to_owned()
        } else {
            self.selected_path.trim().to_owned()
        };
        let path_exists = self.path_probe.is_dir;
        let vault_exists = self.path_probe.has_vault;

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("KONUM").size(10.0).strong().color(TEXT_MUTED));
                    if vault_exists {
                        badge(ui, "KASA MEVCUT", GH_GREEN_BRIGHT);
                    } else if path_exists {
                        badge(ui, "YENİ", TEXT_SECONDARY);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ghost_button(ui, "Yenile", 0.0).clicked() {
                            self.trigger_usb_scan(ctx);
                        }
                        let picking = self.folder_picker_rx.is_some();
                        if ghost_button(ui, "Klasör", 0.0).clicked() && !picking {
                            self.folder_picker_rx = Some(spawn_folder_picker(ctx.clone()));
                        }
                    });
                });
                ui.add_space(6.0);
                Frame::new()
                    .fill(BG_INPUT)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(path_display).size(12.5).color(
                                if path_exists {
                                    TEXT_PRIMARY
                                } else {
                                    TEXT_MUTED
                                },
                            ));
                        });
                    });
            });
    }

    fn render_active_session_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(ref sess) = self.session else {
            return;
        };
        let uhid_ok = sess.uhid_running.load(Ordering::SeqCst);
        let uhid_err = sess.uhid_error.try_lock().ok().and_then(|g| g.clone());
        let label = sess.label.clone();
        let root_display = sess.usb_root.display().to_string();
        let cred_count = sess.credentials().len();
        let has_pin = sess.has_pin();
        let lock_secs = sess.auto_lock_secs();
        let setting_up = self.uhid_setup_rx.is_some();

        let border = if uhid_ok {
            GH_GREEN_HOVER
        } else {
            ACCENT_AMBER
        };

        let mut want_lock = false;
        let mut want_eject = false;
        let mut want_passkeys = false;
        let mut want_settings = false;
        let mut want_uhid_setup = false;

        ui.add_space(18.0);
        accent_card(border).show(ui, |ui| {
            ui.set_width(ui.available_width());
            Self::render_active_session_header(
                ui,
                uhid_ok,
                &label,
                &root_display,
                cred_count,
                has_pin,
                lock_secs,
            );

            if uhid_err.is_some() {
                ui.add_space(12.0);
                Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(210, 153, 34, 16))
                    .stroke(Stroke::new(1.0_f32, ACCENT_AMBER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let btn_text = if setting_up {
                            "Yetkilendiriliyor…"
                        } else {
                            "Tarayıcı Erişimini Etkinleştir"
                        };
                        if primary_button(ui, btn_text, 0.0).clicked() && !setting_up {
                            want_uhid_setup = true;
                        }
                    });
            }

            ui.add_space(16.0);
            hairline_divider(ui);
            ui.add_space(16.0);

            ui.columns(3, |cols| {
                if primary_button(&mut cols[0], "Passkeys", 0.0).clicked() {
                    want_passkeys = true;
                }
                if secondary_button(&mut cols[1], "Kilitle", 0.0).clicked() {
                    want_lock = true;
                }
                if danger_button(&mut cols[2], "Güvenli Çıkar", 0.0).clicked() {
                    want_eject = true;
                }
            });
        });

        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            let link = ui.add(
                egui::Button::new(
                    RichText::new("PIN, parola ve yedekleme ayarları  →  Ayarlar")
                        .size(11.5)
                        .color(TEXT_MUTED),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::NONE),
            );
            if link.clicked() {
                want_settings = true;
            }
        });

        if want_uhid_setup && self.uhid_setup_rx.is_none() {
            self.system_error = None;
            self.uhid_setup_rx = Some(spawn_pkexec_uhid_setup(ctx.clone()));
        }
        if want_passkeys {
            self.active_tab = NavTab::Passkeys;
        } else if want_settings {
            self.active_tab = NavTab::Settings;
            self.trigger_host_checks(ctx);
        } else if want_eject {
            self.lock_and_eject_usb(ctx);
        } else if want_lock {
            self.lock_active_session();
        }
    }

    fn render_active_session_header(
        ui: &mut egui::Ui,
        uhid_ok: bool,
        label: &str,
        root_display: &str,
        cred_count: usize,
        has_pin: bool,
        lock_secs: u64,
    ) {
        if uhid_ok {
            centered_badge(ui, "FIDO2 UHID AKTİF", GH_GREEN_BRIGHT);
        } else {
            centered_badge(ui, "UHID İZNİ GEREKLİ", ACCENT_AMBER);
        }
        ui.vertical_centered(|ui| {
            ui.add_space(10.0);
            ui.label(RichText::new(label).size(22.0).strong());
            ui.add_space(4.0);
            Frame::new()
                .fill(BG_INPUT)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 4))
                .show(ui, |ui| {
                    ui.label(RichText::new(root_display).size(11.5).color(TEXT_SECONDARY));
                });
            ui.add_space(10.0);
            let pin_text = if has_pin { "PIN Aktif" } else { "PIN Yok" };
            let lock_text = match lock_secs {
                0 => "Kilit: Kapalı".to_owned(),
                s if s % 60 == 0 => format!("Kilit: {} dk", s / 60),
                s => format!("Kilit: {s} sn"),
            };
            ui.label(
                RichText::new(format!(
                    "{cred_count} passkey  •  {pin_text}  •  {lock_text}"
                ))
                .size(12.0)
                .color(GH_GREEN_BRIGHT),
            );
        });
    }

    fn render_unlock_only_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let vault_label = self
            .path_probe
            .vault_label
            .clone()
            .unwrap_or_else(|| "Şifreli Kasa".to_owned());
        let busy = self.vault_op_rx.is_some();

        surface_card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Kasa Kilidini Aç").size(18.0).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(vault_label).size(12.5).color(GH_GREEN_BRIGHT));
            });

            ui.add_space(14.0);
            if self.recovery_mode {
                self.render_recovery_unlock_fields(ui, ctx, busy);
            } else {
                ui.label(RichText::new("Ana Parola").size(11.5).color(TEXT_SECONDARY));
                ui.add_space(2.0);
                let pw_resp = styled_input(
                    ui,
                    &mut self.password_input,
                    "Kasa ana parolasını girin",
                    true,
                );

                if let Some(ref err) = self.form_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).size(11.5).color(ACCENT_RED));
                }

                ui.add_space(14.0);
                let enter = pw_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                let label = if busy { "Açılıyor…" } else { "Kilidi Aç" };
                if (primary_button(ui, label, 0.0).clicked() || enter) && !busy {
                    self.start_unlock(ctx);
                }
            }
        });

        ui.add_space(8.0);
        ui.vertical_centered(|ui| {
            let toggle_txt = if self.recovery_mode {
                "← Ana parola ile kilidi aç"
            } else {
                "Parolamı unuttum • 24 kelimelik kurtarma anahtarıyla aç"
            };
            let link = ui.add(
                egui::Button::new(RichText::new(toggle_txt).size(11.5).color(TEXT_MUTED))
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE),
            );
            if link.clicked() {
                self.recovery_mode = !self.recovery_mode;
                self.form_error = None;
                self.clear_password_fields();
            }
        });
    }

    fn render_recovery_unlock_fields(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        busy: bool,
    ) {
        ui.label(
            RichText::new("24 Kelimelik Kurtarma İfadesi (BIP-39)")
                .size(11.5)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(2.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.recovery_phrase_input)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text("24 kelimeyi boşlukla ayırarak girin…")
                .margin(Margin::symmetric(10, 8)),
        );
        ui.add_space(8.0);
        ui.label(
            RichText::new("Yeni Ana Parola (en az 8 karakter)")
                .size(11.5)
                .color(TEXT_SECONDARY),
        );
        let _ = styled_input(ui, &mut self.password_input, "Yeni ana parola", true);
        ui.add_space(6.0);
        let confirm_resp = styled_input(
            ui,
            &mut self.password_confirm,
            "Yeni ana parola tekrar",
            true,
        );
        if let Some(ref err) = self.form_error {
            ui.add_space(6.0);
            ui.label(RichText::new(err).size(11.5).color(ACCENT_RED));
        }
        ui.add_space(12.0);
        let enter = confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        let lbl = if busy {
            "Kurtarılıyor…"
        } else {
            "Kurtar ve Yeni Parolayı Kaydet"
        };
        if (primary_button(ui, lbl, 0.0).clicked() || enter) && !busy {
            self.start_recovery_unlock(ctx);
        }
    }

    fn render_create_only_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let busy = self.vault_op_rx.is_some();

        surface_card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Yeni Kasa Oluştur").size(18.0).strong());
                ui.add_space(2.0);
                ui.label(
                    RichText::new("Bu konumda kasa bulunamadı • USB formatlanmaz")
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            });

            ui.add_space(14.0);
            ui.label(
                RichText::new("Kasa Etiketi")
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            let _ = styled_input(ui, &mut self.label_input, "pass2key USB", false);

            ui.add_space(8.0);
            ui.label(
                RichText::new("Ana Parola (en az 8 karakter)")
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            let _ = styled_input(ui, &mut self.password_input, "Güçlü bir parola girin", true);

            ui.add_space(8.0);
            ui.label(
                RichText::new("Ana Parola (Tekrar)")
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            let confirm_resp = styled_input(
                ui,
                &mut self.password_confirm,
                "Parolayı tekrar girin",
                true,
            );

            if let Some(ref err) = self.form_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(11.5).color(ACCENT_RED));
            }

            ui.add_space(14.0);
            let enter = confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let label = if busy {
                "Oluşturuluyor…"
            } else {
                "Şifreli Kasa Oluştur"
            };
            if (primary_button(ui, label, 0.0).clicked() || enter) && !busy {
                self.start_init(ctx);
            }
        });

        ui.add_space(8.0);
        ui.vertical_centered(|ui| {
            let link = ui.add(
                egui::Button::new(
                    RichText::new("Mevcut .p2k yedeğinden geri yükle  →  Ayarlar")
                        .size(11.5)
                        .color(TEXT_MUTED),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::NONE),
            );
            if link.clicked() {
                self.active_tab = NavTab::Settings;
                self.trigger_host_checks(ctx);
            }
        });
    }

    fn render_vault_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            centered_column(ui, 490.0, |ui| {
                ui.add_space(6.0);

                if self.session.is_some() {
                    self.render_active_session_card(ui, ctx);
                    return;
                }

                self.render_usb_selector_strip(ui, ctx);
                ui.add_space(12.0);

                if !self.path_probe.is_dir {
                    surface_card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("USB Bellek Bekleniyor").size(16.0).strong());
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "Devam etmek için bir USB bellek takın veya yukarıdan bir klasör seçin.",
                                )
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                            );
                        });
                    });
                } else if self.path_probe.has_vault {
                    self.render_unlock_only_card(ui, ctx);
                } else {
                    self.render_create_only_card(ui, ctx);
                }
            });
        });
    }

    fn render_credential_row(
        ui: &mut egui::Ui,
        cred: &CredentialSummary,
        account_display: AccountDisplayMode,
        editing_cred: &mut Option<PasskeyEditDraft>,
        saved_edit: &mut Option<PasskeyEditDraft>,
        pending_delete_id: &mut Option<String>,
        delete_confirmed_id: &mut Option<String>,
    ) {
        let short_id = &cred.id_hex[..cred.id_hex.len().min(10)];
        let is_confirming = pending_delete_id.as_deref() == Some(cred.id_hex.as_str());
        let is_editing = editing_cred
            .as_ref()
            .is_some_and(|e| e.id_hex == cred.id_hex);

        ui.horizontal(|ui| {
            draw_rp_avatar(ui, &cred.rp_id);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&cred.rp_id).size(13.5).strong());
                    if cred.discoverable {
                        badge(ui, "Discoverable", GH_GREEN_BRIGHT);
                    } else {
                        badge(ui, "Standart", TEXT_SECONDARY);
                    }
                    badge(ui, cred.algorithm.label(), TEXT_SECONDARY);
                    if cred.has_hmac_secret {
                        badge(ui, "PRF", GH_GREEN_BRIGHT);
                    }
                });
                let user_display = match (cred.user_name.as_deref(), account_display) {
                    (Some(u), AccountDisplayMode::Masked) if !u.is_empty() => mask_account(u),
                    (Some(u), AccountDisplayMode::Visible) if !u.is_empty() => u.to_owned(),
                    _ => "<kullanıcı yok>".to_owned(),
                };
                let date_info = match cred.last_used_at_unix {
                    Some(ts) => format!("Son: {}", format_unix_date(ts)),
                    None => format!("Eklendi: {}", format_unix_date(cred.created_at_unix)),
                };
                ui.label(
                    RichText::new(format!(
                        "{user_display}  ·  {} imza  ·  {date_info}  ·  {short_id}…",
                        cred.sign_count
                    ))
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
                if let Some(ref note) = cred.note
                    && !note.is_empty()
                {
                    ui.label(
                        RichText::new(format!("Not: {note}"))
                            .size(10.5)
                            .color(TEXT_MUTED),
                    );
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if is_confirming {
                    let del_btn = egui::Button::new(
                        RichText::new("Kalıcı Sil")
                            .size(11.5)
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(DANGER_FILL)
                    .stroke(Stroke::new(1.0_f32, ACCENT_RED))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(88.0, 32.0));
                    if ui.add(del_btn).clicked() {
                        *delete_confirmed_id = Some(cred.id_hex.clone());
                    }
                    if ghost_button(ui, "Vazgeç", 0.0).clicked() {
                        *pending_delete_id = None;
                    }
                } else {
                    if ghost_button(ui, "Sil", 54.0).clicked() {
                        *pending_delete_id = Some(cred.id_hex.clone());
                        *editing_cred = None;
                    }
                    let edit_lbl = if is_editing { "Kapat" } else { "Düzenle" };
                    if ghost_button(ui, edit_lbl, 68.0).clicked() {
                        *pending_delete_id = None;
                        if is_editing {
                            *editing_cred = None;
                        } else {
                            *editing_cred = Some(PasskeyEditDraft {
                                id_hex: cred.id_hex.clone(),
                                user_name: cred.user_name.clone().unwrap_or_default(),
                                note: cred.note.clone().unwrap_or_default(),
                            });
                        }
                    }
                }
            });
        });

        if is_editing {
            render_credential_edit_drawer(ui, editing_cred, saved_edit);
        }
    }

    fn render_locked_passkeys_notice(&mut self, ui: &mut egui::Ui) {
        ui.add_space(28.0);
        surface_card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Kasa Kilitli").size(17.0).strong());
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Passkey'leri görüntülemek için önce 'Kasa' sekmesinden kilidi açın.",
                    )
                    .size(12.0)
                    .color(TEXT_SECONDARY),
                );
                ui.add_space(16.0);
                if primary_button(ui, "Kasa Ekranına Git", 210.0).clicked() {
                    self.active_tab = NavTab::Vault;
                }
            });
        });
    }

    fn render_passkeys_header(
        &mut self,
        ui: &mut egui::Ui,
        total: usize,
        discoverable: usize,
        total_signs: u64,
    ) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Passkeys").size(19.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mask_lbl = match self.account_display {
                    AccountDisplayMode::Masked => "E-posta: Gizli",
                    AccountDisplayMode::Visible => "E-posta: Açık",
                };
                if ghost_button(ui, mask_lbl, 0.0).clicked() {
                    self.account_display = match self.account_display {
                        AccountDisplayMode::Masked => AccountDisplayMode::Visible,
                        AccountDisplayMode::Visible => AccountDisplayMode::Masked,
                    };
                }
                let sort_lbl = match self.passkey_sort {
                    PasskeySort::Site => "Sıra: Site",
                    PasskeySort::Recent => "Sıra: Son Kullanım",
                };
                if ghost_button(ui, sort_lbl, 0.0).clicked() {
                    self.passkey_sort = match self.passkey_sort {
                        PasskeySort::Site => PasskeySort::Recent,
                        PasskeySort::Recent => PasskeySort::Site,
                    };
                }
                ui.label(
                    RichText::new(format!(
                        "{total} kayıt  ·  {discoverable} discoverable  ·  {total_signs} imza"
                    ))
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
            });
        });
    }

    fn render_passkeys_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                centered_column(ui, 740.0, |ui| {
                    let Some(ref sess) = self.session else {
                        self.render_locked_passkeys_notice(ui);
                        return;
                    };

                    let all_creds = sess.credentials();
                    let total = all_creds.len();
                    let discoverable = all_creds.iter().filter(|c| c.discoverable).count();
                    let total_signs: u64 = all_creds.iter().map(|c| u64::from(c.sign_count)).sum();

                    self.render_passkeys_header(ui, total, discoverable, total_signs);

                    ui.add_space(12.0);
                    let search_resp = styled_input(
                        ui,
                        &mut self.search_query,
                        "Site (rpId) veya kullanıcı adı ara… (Ctrl+F)",
                        false,
                    );
                    if self.focus_search_next {
                        search_resp.request_focus();
                        self.focus_search_next = false;
                    }
                    ui.add_space(14.0);

                    let filtered =
                        filter_and_sort_creds(all_creds, &self.search_query, self.passkey_sort);

                    if filtered.is_empty() {
                        Self::render_passkeys_empty_state(ui, total == 0);
                        ui.add_space(16.0);
                        return;
                    }

                    let mut delete_confirmed_id: Option<String> = None;
                    let mut saved_edit: Option<PasskeyEditDraft> = None;
                    let account_display = self.account_display;
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(18, 18))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.set_min_height(84.0);
                            for (idx, cred) in filtered.iter().enumerate() {
                                if idx > 0 {
                                    ui.add_space(12.0);
                                    hairline_divider(ui);
                                    ui.add_space(12.0);
                                }
                                Self::render_credential_row(
                                    ui,
                                    cred,
                                    account_display,
                                    &mut self.editing_cred,
                                    &mut saved_edit,
                                    &mut self.pending_delete_id,
                                    &mut delete_confirmed_id,
                                );
                            }
                        });
                    ui.add_space(18.0);

                    if let Some(edit) = saved_edit {
                        self.editing_cred = None;
                        if let Some(ref sess) = self.session {
                            sess.spawn_update_credential_metadata(
                                edit.id_hex,
                                Some(edit.user_name),
                                Some(edit.note),
                                ctx.clone(),
                            );
                        }
                    }
                    if let Some(id_to_delete) = delete_confirmed_id {
                        self.pending_delete_id = None;
                        if let Some(ref sess) = self.session {
                            sess.spawn_remove_credential(id_to_delete, ctx.clone());
                        }
                    }
                });
            });
    }

    fn render_passkeys_empty_state(ui: &mut egui::Ui, vault_empty: bool) {
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(24, 44))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    let (title, hint) = if vault_empty {
                        (
                            "Henüz kayıtlı passkey yok",
                            "Tarayıcıda github.com, npmjs.com veya webauthn.io üzerinden passkey eklediğinizde burada listelenir.",
                        )
                    } else {
                        (
                            "Eşleşen passkey bulunamadı",
                            "Arama filtresini temizleyerek tüm kayıtları görebilirsiniz.",
                        )
                    };
                    ui.label(RichText::new(title).size(15.0).strong());
                    ui.add_space(6.0);
                    ui.label(RichText::new(hint).size(11.5).color(TEXT_MUTED));
                });
            });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let daemon_state = if self.daemon_toggle_rx.is_some() {
            DaemonUiState::Busy
        } else if self.daemon_active {
            DaemonUiState::Active
        } else {
            DaemonUiState::Inactive
        };
        let sctx = SettingsContext {
            session: self.session.as_ref(),
            path_probe: &self.path_probe,
            host_checks: &self.host_checks,
            daemon_state,
            keep_in_background: self.prefs.keep_running_in_background,
            uhid_setting_up: self.uhid_setup_rx.is_some(),
            restore_busy: matches!(self.vault_op_rx, Some((VaultOpKind::Restore, _))),
            system_error: self.system_error.as_deref(),
            restore_error: self.restore_error.as_deref(),
        };

        if let Some(action) = self.settings.render_settings_page(ui, ctx, &sctx) {
            match action {
                SettingsAction::GoToVault => self.active_tab = NavTab::Vault,
                SettingsAction::StartRestore {
                    backup_file,
                    password,
                } => self.start_restore(backup_file, password, ctx),
                SettingsAction::ToggleKeepInBackground(enabled) => {
                    self.prefs.keep_running_in_background = enabled;
                    self.prefs.save_async();
                }
                SettingsAction::QuitApp => {
                    self.allow_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                SettingsAction::ToggleDaemon(enable) if self.daemon_toggle_rx.is_none() => {
                    self.daemon_toggle_rx =
                        Some(spawn_toggle_autostart_daemon(enable, ctx.clone()));
                }
                SettingsAction::SetupUhid if self.uhid_setup_rx.is_none() => {
                    self.system_error = None;
                    self.uhid_setup_rx = Some(spawn_pkexec_uhid_setup(ctx.clone()));
                }
                SettingsAction::RefreshDiagnostics => self.trigger_host_checks(ctx),
                SettingsAction::ToggleDaemon(_) | SettingsAction::SetupUhid => {}
            }
        }
    }

    fn render_consent_modal(&mut self, ctx: &egui::Context) {
        let Some(ref mut pending) = self.active_consent else {
            return;
        };

        // Dimmed full-screen backdrop scrim so underlying content never bleeds out.
        let screen_rect = ctx.screen_rect();
        egui::Area::new(egui::Id::new("pass2key-consent-scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(1, 1, 1, 212),
                );
            });

        let multi = pending.request.candidates.len() > 1;
        let is_reset = pending.request.operation == ConsentOperation::Reset;
        let (enter_key, esc_key) =
            ctx.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
        let mut decision = if enter_key && !is_reset {
            Some(approve_decision(multi, pending.selected_candidate))
        } else if esc_key {
            Some(ConsentDecision::Denied)
        } else {
            None
        };

        let border = if is_reset { ACCENT_RED } else { GH_GREEN_HOVER };
        egui::Window::new("WebAuthn Onayı")
            .order(egui::Order::Foreground)
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(440.0, if multi { 295.0 } else { 246.0 }))
            .frame(accent_card(border))
            .show(ctx, |ui| {
                if let Some(d) = render_consent_body(ui, pending, multi) {
                    decision = Some(d);
                }
            });

        if let Some(d) = decision
            && let Some(completed) = self.active_consent.take()
        {
            completed.resolved.store(true, Ordering::SeqCst);
            let _ = completed.reply.send(d);
        }
    }
}

fn filter_and_sort_creds(
    all_creds: Vec<CredentialSummary>,
    search_query: &str,
    sort: PasskeySort,
) -> Vec<CredentialSummary> {
    let query = search_query.trim().to_ascii_lowercase();
    let mut filtered: Vec<_> = all_creds
        .into_iter()
        .filter(|c| {
            query.is_empty()
                || c.rp_id.to_ascii_lowercase().contains(&query)
                || c.user_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
                || c.note
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
        })
        .collect();
    match sort {
        PasskeySort::Site => filtered.sort_by(|a, b| a.rp_id.cmp(&b.rp_id)),
        PasskeySort::Recent => filtered
            .sort_by_key(|c| std::cmp::Reverse(c.last_used_at_unix.unwrap_or(c.created_at_unix))),
    }
    filtered
}

fn render_credential_edit_drawer(
    ui: &mut egui::Ui,
    editing_cred: &mut Option<PasskeyEditDraft>,
    saved_edit: &mut Option<PasskeyEditDraft>,
) {
    let mut cancel = false;
    if let Some(draft) = editing_cred.as_mut() {
        ui.add_space(8.0);
        Frame::new()
            .fill(BG_BASE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let _ = styled_input(ui, &mut draft.user_name, "Hesap / E-posta", false);
                let resp = styled_input(
                    ui,
                    &mut draft.note,
                    "Şifreli not (örn. İş hesabı, Prod SSH)",
                    false,
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                ui.horizontal(|ui| {
                    if primary_button(ui, "Kaydet", 104.0).clicked() || enter {
                        *saved_edit = Some(PasskeyEditDraft {
                            id_hex: draft.id_hex.clone(),
                            user_name: draft.user_name.clone(),
                            note: draft.note.clone(),
                        });
                    }
                    if ghost_button(ui, "İptal", 76.0).clicked() {
                        cancel = true;
                    }
                });
            });
    }
    if cancel {
        *editing_cred = None;
    }
}

/// Mask an email or username to only its first character followed by `******`.
fn mask_account(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.chars().next() {
        Some(first) => format!("{first}******"),
        None => "<kullanıcı yok>".to_owned(),
    }
}

/// Convert UNIX epoch seconds into `YYYY-MM-DD` (UTC) without external date crates.
fn format_unix_date(unix_secs: u64) -> String {
    // Howard Hinnant's civil_from_days algorithm.
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

const fn approve_decision(multi: bool, selected_candidate: usize) -> ConsentDecision {
    if multi {
        ConsentDecision::ApprovedAccount(selected_candidate)
    } else {
        ConsentDecision::Approved
    }
}

fn render_consent_body(
    ui: &mut egui::Ui,
    pending: &mut PendingConsent,
    multi: bool,
) -> Option<ConsentDecision> {
    let (op_title, approve_text, deny_text) = match pending.request.operation {
        ConsentOperation::MakeCredential => ("Yeni Passkey Kaydı", "Ekle (Enter)", "Ekleme (Esc)"),
        ConsentOperation::GetAssertion => ("Passkey ile Giriş", "Onayla (Enter)", "Reddet (Esc)"),
        ConsentOperation::ExcludeListCheck => {
            ("Passkey Kontrolü", "Onayla (Enter)", "Reddet (Esc)")
        }
        ConsentOperation::Selection => (
            "Güvenlik Anahtarını Onayla",
            "Onayla (Enter)",
            "Reddet (Esc)",
        ),
        ConsentOperation::Reset => (
            "KASA SIFIRLAMA ONAYI",
            "Tüm Passkey + PIN Sil",
            "İptal (Esc)",
        ),
    };
    let is_reset = pending.request.operation == ConsentOperation::Reset;
    let elapsed = pending.received_at.elapsed().as_secs_f32();
    let remaining_secs = 60u64.saturating_sub(pending.received_at.elapsed().as_secs());
    let progress = (1.0 - (elapsed / 60.0)).clamp(0.0, 1.0);

    ui.horizontal(|ui| {
        if is_reset {
            badge(ui, "TEHLİKELİ İŞLEM", ACCENT_RED);
        } else {
            badge(ui, "ONAY GEREKLİ", GH_GREEN_BRIGHT);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{remaining_secs}s"))
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
        });
    });
    ui.add_space(6.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(op_title).size(17.0).strong());
    });
    ui.add_space(8.0);

    Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(&pending.request.rp_id)
                        .size(15.0)
                        .strong()
                        .color(GH_GREEN_BRIGHT),
                );
            });
            if multi {
                ui.add_space(6.0);
                for cand in &pending.request.candidates {
                    let label = cand
                        .user_name
                        .as_deref()
                        .or(cand.user_display_name.as_deref())
                        .unwrap_or("<hesap>");
                    let chosen = pending.selected_candidate == cand.index;
                    if ui
                        .selectable_label(chosen, RichText::new(label).size(12.0))
                        .clicked()
                    {
                        pending.selected_candidate = cand.index;
                    }
                }
            } else if let Some(ref user) = pending.request.user_name {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(user).size(12.0).color(TEXT_SECONDARY));
                });
            }
        });

    ui.add_space(8.0);
    ui.add(
        egui::ProgressBar::new(progress)
            .desired_height(3.0)
            .fill(GH_GREEN_HOVER),
    );
    ui.add_space(10.0);

    render_consent_buttons(
        ui,
        is_reset,
        multi,
        pending.selected_candidate,
        approve_text,
        deny_text,
    )
}

fn render_consent_buttons(
    ui: &mut egui::Ui,
    is_reset: bool,
    multi: bool,
    selected_candidate: usize,
    approve_text: &str,
    deny_text: &str,
) -> Option<ConsentDecision> {
    let mut decision = None;
    ui.columns(2, |cols| {
        if is_reset {
            if danger_button(&mut cols[0], approve_text, 0.0).clicked() {
                decision = Some(ConsentDecision::Approved);
            }
            if secondary_button(&mut cols[1], deny_text, 0.0).clicked() {
                decision = Some(ConsentDecision::Denied);
            }
        } else {
            if primary_button(&mut cols[0], approve_text, 0.0).clicked() {
                decision = Some(approve_decision(multi, selected_candidate));
            }
            if danger_button(&mut cols[1], deny_text, 0.0).clicked() {
                decision = Some(ConsentDecision::Denied);
            }
        }
    });
    decision
}

impl eframe::App for Pass2KeyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_exit
            && self.prefs.keep_running_in_background
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if is_hyprland_session() {
                spawn_hyprland_hide_to_background();
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
            let body = if self.session.is_some() {
                "FIDO2 UHID aktif. Pencereyi tekrar açmak için pass2key-ui çalıştırın."
            } else {
                "Arka planda beklemede. Pencereyi açmak için pass2key-ui çalıştırın."
            };
            send_desktop_notification("pass2key arka planda çalışıyor", body);
        }

        self.poll_background_events(ctx);
        self.handle_shortcuts(ctx);

        // Only schedule periodic repaints when needed (active consent modal or
        // visible countdown). When unfocused/hidden behind a browser, idle at 0 FPS
        // and let background threads call `ctx.request_repaint()` on events.
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
        if self.active_consent.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if focused {
            if self
                .session
                .as_ref()
                .is_some_and(|s| s.remaining_lock_secs().is_some())
            {
                ctx.request_repaint_after(Duration::from_secs(1));
            } else if self.session.is_none() {
                ctx.request_repaint_after(Duration::from_secs(4));
            }
        }

        egui::TopBottomPanel::top("pass2key-header")
            .exact_height(50.0)
            .frame(
                Frame::new()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(20, 10)),
            )
            .show(ctx, |ui| {
                self.render_top_bar(ui, ctx);
            });

        egui::TopBottomPanel::bottom("pass2key-footer")
            .exact_height(26.0)
            .frame(
                Frame::new()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(20, 5)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "pass2key v{}  •  Ctrl+L Kilitle  •  Ctrl+F Ara",
                            env!("CARGO_PKG_VERSION")
                        ))
                        .size(10.5)
                        .color(TEXT_MUTED),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("AAGUID {}", format_aaguid(&PASS2KEY_AAGUID)))
                                .size(10.5)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_BASE).inner_margin(Margin::same(18)))
            .show(ctx, |ui| match self.active_tab {
                NavTab::Vault => self.render_vault_tab(ui, ctx),
                NavTab::Passkeys => self.render_passkeys_tab(ui, ctx),
                NavTab::Settings => self.render_settings_tab(ui, ctx),
            });

        self.render_consent_modal(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.clear_password_fields();
        if let Some(mut sess) = self.session.take() {
            sess.stop_and_lock_blocking();
        }
        remove_ui_sock();
    }
}

fn main() -> eframe::Result<()> {
    harden_process_memory();

    // If an instance is already running (e.g. hidden in background with an active
    // UHID session), bring its window to the current workspace and exit cleanly.
    if try_focus_existing_ui_instance() {
        return Ok(());
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    // Resizable (`Super + Right-Click` works freely); `spawn_hyprland_auto_float`
    // floats and centers the window automatically on Hyprland.
    // `vsync: false` (`SwapInterval::DontWait`) prevents Mesa EGL's `eglSwapBuffers`
    // from blocking the main thread on withheld Wayland `wl_surface.frame` callbacks
    // when the window is occluded behind a browser or on another workspace — which
    // otherwise starves `xdg_wm_base.ping` and triggers Hyprland's ANR dialog.
    let options = eframe::NativeOptions {
        vsync: false,
        viewport: egui::ViewportBuilder::default()
            .with_title("pass2key")
            .with_app_id("pass2key")
            .with_resizable(true)
            .with_inner_size([860.0, 600.0])
            .with_min_inner_size([680.0, 480.0]),
        ..Default::default()
    };

    eframe::run_native(
        "pass2key",
        options,
        Box::new(|cc| Ok(Box::new(Pass2KeyApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::{format_unix_date, mask_account};

    #[test]
    fn masks_account_email_preserving_only_first_character() {
        assert_eq!(mask_account("alice@example.com"), "a******");
        assert_eq!(mask_account("octocat"), "o******");
        assert_eq!(mask_account("ömer@ornek.tr"), "ö******");
        assert_eq!(mask_account("   "), "<kullanıcı yok>");
    }

    #[test]
    fn formats_unix_dates_accurately() {
        assert_eq!(format_unix_date(0), "1970-01-01");
        assert_eq!(format_unix_date(1_767_225_600), "2026-01-01");
    }
}
