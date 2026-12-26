//! Settings page: vault security, backups, appearance and system integration.

use std::path::{Path, PathBuf};
use std::sync::mpsc;

use eframe::egui;
use egui::{Key, RichText};
use pass2key_vault::SyncReport;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    ActiveVaultSession, HostCheck, OPENSSH_KEYGEN_CMD, PAM_SETUP_CMD, PathProbe, UDEV_SETUP_CMD,
    spawn_change_password, spawn_check_latest_release, spawn_encrypted_backup, spawn_folder_picker,
    spawn_pick_backup_file,
};
use crate::theme::{Kind, body, button, divider, input, pal, panel, row, small, title};
use crate::views::page_title;
use crate::window::Waker;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveToolPanel {
    Pin,
    Password,
}

/// Outbound actions requested by the Settings view for the main app to execute.
#[derive(Debug)]
pub enum SettingsAction {
    GoToVault,
    StartRestore {
        backup_file: PathBuf,
        password: Zeroizing<String>,
    },
    SetTheme(bool),
    ToggleKeepInBackground(bool),
    QuitApp,
    ToggleDaemon(bool),
    SetupUhid,
    RefreshDiagnostics,
}

/// Visual state for the background systemd USB hotplug service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonUiState {
    Active,
    Inactive,
    Busy,
}

/// Context passed into the Settings view for read-only display.
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsContext<'a> {
    pub session: Option<&'a ActiveVaultSession>,
    pub path_probe: &'a PathProbe,
    pub host_checks: &'a [HostCheck],
    pub daemon_state: DaemonUiState,
    pub keep_in_background: bool,
    pub light_theme: bool,
    pub uhid_setting_up: bool,
    pub restore_busy: bool,
    pub system_error: Option<&'a str>,
    pub restore_error: Option<&'a str>,
}

#[derive(Default)]
pub struct VaultToolsState {
    pub active_panel: Option<ActiveToolPanel>,
    pub show_diagnostics: bool,
    pub pin_input: String,
    pub pin_confirm: String,
    pub cur_pw: String,
    pub new_pw: String,
    pub new_pw_confirm: String,
    pub restore_file: Option<PathBuf>,
    pub restore_pw: String,
    pub sync_target_dir: Option<PathBuf>,
    pub sync_pw: String,
    pub security_feedback: Option<(bool, String)>,
    pub backup_feedback: Option<(bool, String)>,
    pub generated_recovery_phrase: Option<Zeroizing<String>>,
    pub recovery_enable_rx: Option<mpsc::Receiver<Result<Zeroizing<String>, String>>>,
    pub recovery_disable_rx: Option<mpsc::Receiver<Result<(), String>>>,
    pub update_check_rx: Option<mpsc::Receiver<Result<String, String>>>,
    pub update_status: Option<(bool, String)>,
    pub ssh_copied: bool,
    pub pam_copied: bool,
    pub pin_save_rx: Option<mpsc::Receiver<Result<(), String>>>,
    pub pw_change_rx: Option<mpsc::Receiver<Result<(), String>>>,
    pub backup_rx: Option<mpsc::Receiver<Option<Result<PathBuf, String>>>>,
    pub pick_backup_rx: Option<mpsc::Receiver<Option<PathBuf>>>,
    pub pick_sync_dir_rx: Option<mpsc::Receiver<Option<PathBuf>>>,
    pub sync_rx: Option<mpsc::Receiver<Result<SyncReport, String>>>,
}

impl VaultToolsState {
    pub fn clear_secrets(&mut self) {
        self.pin_input.zeroize();
        self.pin_confirm.zeroize();
        self.cur_pw.zeroize();
        self.new_pw.zeroize();
        self.new_pw_confirm.zeroize();
        self.restore_pw.zeroize();
        self.sync_pw.zeroize();
        self.generated_recovery_phrase = None;
    }

    #[allow(clippy::too_many_lines)]
    pub fn poll(&mut self) {
        if let Some(ref rx) = self.pin_save_rx
            && let Ok(res) = rx.try_recv()
        {
            self.pin_save_rx = None;
            match res {
                Ok(()) => {
                    self.security_feedback = Some((true, "CTAP2 PIN kaydedildi.".to_owned()));
                    self.active_panel = None;
                }
                Err(err) => self.security_feedback = Some((false, err)),
            }
        }
        if let Some(ref rx) = self.pw_change_rx
            && let Ok(res) = rx.try_recv()
        {
            self.pw_change_rx = None;
            match res {
                Ok(()) => {
                    self.security_feedback = Some((true, "Ana parola güncellendi.".to_owned()));
                    self.active_panel = None;
                }
                Err(err) => self.security_feedback = Some((false, err)),
            }
        }
        if let Some(ref rx) = self.recovery_enable_rx
            && let Ok(res) = rx.try_recv()
        {
            self.recovery_enable_rx = None;
            match res {
                Ok(phrase) => {
                    self.generated_recovery_phrase = Some(phrase);
                    self.security_feedback = Some((
                        true,
                        "24 kelimelik kurtarma anahtarı oluşturuldu — güvenli bir yere kaydedin."
                            .to_owned(),
                    ));
                }
                Err(err) => self.security_feedback = Some((false, err)),
            }
        }
        if let Some(ref rx) = self.recovery_disable_rx
            && let Ok(res) = rx.try_recv()
        {
            self.recovery_disable_rx = None;
            match res {
                Ok(()) => {
                    self.generated_recovery_phrase = None;
                    self.security_feedback = Some((
                        true,
                        "Kurtarma anahtarı iptal edildi ve iç anahtar yenilendi.".to_owned(),
                    ));
                }
                Err(err) => self.security_feedback = Some((false, err)),
            }
        }
        if let Some(ref rx) = self.update_check_rx
            && let Ok(res) = rx.try_recv()
        {
            self.update_check_rx = None;
            match res {
                Ok(msg) => self.update_status = Some((true, msg)),
                Err(err) => self.update_status = Some((false, err)),
            }
        }
        if let Some(ref rx) = self.backup_rx
            && let Ok(outcome) = rx.try_recv()
        {
            self.backup_rx = None;
            if let Some(res) = outcome {
                match res {
                    Ok(path) => {
                        self.backup_feedback = Some((
                            true,
                            format!("Şifreli yedek kaydedildi: {}", path.display()),
                        ));
                    }
                    Err(err) => self.backup_feedback = Some((false, err)),
                }
            }
        }
        if let Some(ref rx) = self.pick_backup_rx
            && let Ok(picked) = rx.try_recv()
        {
            self.pick_backup_rx = None;
            if let Some(file) = picked {
                self.restore_file = Some(file);
                self.restore_pw.zeroize();
                self.backup_feedback = None;
            }
        }
        if let Some(ref rx) = self.pick_sync_dir_rx
            && let Ok(picked) = rx.try_recv()
        {
            self.pick_sync_dir_rx = None;
            if let Some(dir) = picked {
                self.sync_target_dir = Some(dir);
                self.sync_pw.zeroize();
                self.backup_feedback = None;
            }
        }
        if let Some(ref rx) = self.sync_rx
            && let Ok(res) = rx.try_recv()
        {
            self.sync_rx = None;
            match res {
                Ok(report) => {
                    self.sync_target_dir = None;
                    let init_tag = if report.target_initialized {
                        "yeni kasa oluşturuldu, "
                    } else {
                        ""
                    };
                    self.backup_feedback = Some((
                        true,
                        format!(
                            "USB senkronizasyonu tamamlandı ({init_tag}hedef +{} / ~{}, kaynak +{} / ~{}).",
                            report.added_to_target,
                            report.updated_on_target,
                            report.added_to_source,
                            report.updated_on_source
                        ),
                    ));
                }
                Err(err) => self.backup_feedback = Some((false, err)),
            }
        }
    }

    pub fn render_settings_page(
        &mut self,
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        page_title(ui, "Ayarlar", "");

        section(ui, "Güvenlik");
        self.security_section(ui, sctx.session, &mut action);
        section(ui, "Yedekleme");
        self.backup_section(ui, sctx, &mut action);
        section(ui, "Uygulama");
        Self::app_section(ui, sctx, &mut action);
        section(ui, "Sistem");
        self.system_section(ui, sctx, &mut action);
        action
    }

    fn security_section(
        &mut self,
        ui: &mut egui::Ui,
        session: Option<&ActiveVaultSession>,
        action: &mut Option<SettingsAction>,
    ) {
        let Some(sess) = session else {
            row(
                ui,
                "Kasa kilitli",
                "Otomatik kilit, PIN ve parola ayarları için kasayı açın.",
                120.0,
                |ui| {
                    if button(ui, "Kasaya git", Kind::Secondary, false).clicked() {
                        *action = Some(SettingsAction::GoToVault);
                    }
                },
            );
            return;
        };

        Self::auto_lock_row(ui, sess);
        divider(ui);
        self.pin_row(ui, sess);
        divider(ui);
        self.password_row(ui, sess);
        divider(ui);
        self.recovery_row(ui, sess);

        let write_error = sess.op_error.try_lock().ok().and_then(|e| e.clone());
        if let Some(err) = write_error {
            feedback(ui, false, &err);
        }
        if let Some((ok, ref msg)) = self.security_feedback {
            feedback(ui, ok, msg);
        }
    }

    fn auto_lock_row(ui: &mut egui::Ui, sess: &ActiveVaultSession) {
        let current = sess.auto_lock_secs();
        row(
            ui,
            "Otomatik kilit",
            "Boşta kalınca kasa kilitlenir.",
            250.0,
            |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (secs, label) in [(0, "Kapalı"), (900, "15 dk"), (300, "5 dk"), (60, "1 dk")] {
                    if button(ui, label, choice(current == secs), false).clicked() {
                        sess.spawn_set_auto_lock_secs(secs, Waker);
                    }
                }
            },
        );
    }

    fn toggle_panel(&mut self, panel: ActiveToolPanel) {
        let open = self.active_panel == Some(panel);
        self.security_feedback = None;
        self.clear_secrets();
        self.active_panel = (!open).then_some(panel);
    }

    fn pin_row(&mut self, ui: &mut egui::Ui, sess: &ActiveVaultSession) {
        let has_pin = sess.has_pin();
        let open = self.active_panel == Some(ActiveToolPanel::Pin);
        let detail = if has_pin {
            "Ayarlı. Doğrulama isteyen siteler bu PIN'i sorar."
        } else {
            "Ayarlı değil. GitHub ve Google gibi siteler PIN isteyebilir."
        };
        row(ui, "Güvenlik anahtarı PIN'i", detail, 110.0, |ui| {
            let label = if open {
                "Kapat"
            } else if has_pin {
                "Değiştir"
            } else {
                "Ayarla"
            };
            if button(ui, label, Kind::Secondary, false).clicked() {
                self.toggle_panel(ActiveToolPanel::Pin);
            }
        });
        if self.active_panel != Some(ActiveToolPanel::Pin) {
            return;
        }
        let busy = self.pin_save_rx.is_some();
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let _ = input(ui, "Yeni PIN (4–63 karakter)", &mut self.pin_input, true);
            let confirm = input(ui, "PIN, tekrar", &mut self.pin_confirm, true);
            let enter = confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let label = if busy {
                "Kaydediliyor…"
            } else {
                "PIN'i kaydet"
            };
            if (button(ui, label, Kind::Primary, false).clicked() || enter) && !busy {
                if self.pin_input.len() < 4 || self.pin_input.len() > 63 {
                    self.security_feedback =
                        Some((false, "PIN 4 ile 63 karakter arasında olmalı.".to_owned()));
                } else if self.pin_input != self.pin_confirm {
                    self.security_feedback = Some((false, "PIN alanları eşleşmiyor.".to_owned()));
                } else {
                    let pin = Zeroizing::new(std::mem::take(&mut self.pin_input));
                    self.pin_confirm.zeroize();
                    self.security_feedback = None;
                    self.pin_save_rx = Some(sess.spawn_set_ctap_pin(pin, Waker));
                }
            }
        });
    }

    fn password_row(&mut self, ui: &mut egui::Ui, sess: &ActiveVaultSession) {
        let open = self.active_panel == Some(ActiveToolPanel::Password);
        row(
            ui,
            "Ana parola",
            "Kasayı yeni parolayla yeniden şifreler.",
            110.0,
            |ui| {
                let label = if open { "Kapat" } else { "Değiştir" };
                if button(ui, label, Kind::Secondary, false).clicked() {
                    self.toggle_panel(ActiveToolPanel::Password);
                }
            },
        );
        if self.active_panel != Some(ActiveToolPanel::Password) {
            return;
        }
        let busy = self.pw_change_rx.is_some();
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let _ = input(ui, "Mevcut parola", &mut self.cur_pw, true);
            let _ = input(ui, "Yeni parola (en az 8 karakter)", &mut self.new_pw, true);
            let confirm = input(ui, "Yeni parola, tekrar", &mut self.new_pw_confirm, true);
            ui.add(
                egui::Label::new(small(
                    "history klasöründeki eski kopyalar eski parolayla açılmaya devam eder.",
                ))
                .wrap(),
            );
            let enter = confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let label = if busy {
                "Şifreleniyor…"
            } else {
                "Parolayı değiştir"
            };
            if (button(ui, label, Kind::Primary, false).clicked() || enter) && !busy {
                if self.new_pw.len() < 8 {
                    self.security_feedback =
                        Some((false, "Yeni parola en az 8 karakter olmalı.".to_owned()));
                } else if self.new_pw != self.new_pw_confirm {
                    self.security_feedback = Some((false, "Yeni parolalar eşleşmiyor.".to_owned()));
                } else {
                    let cur = Zeroizing::new(std::mem::take(&mut self.cur_pw));
                    let new = Zeroizing::new(std::mem::take(&mut self.new_pw));
                    self.new_pw_confirm.zeroize();
                    self.security_feedback = None;
                    self.pw_change_rx =
                        Some(spawn_change_password(sess.vault.clone(), cur, new, Waker));
                }
            }
        });
    }

    fn recovery_row(&mut self, ui: &mut egui::Ui, sess: &ActiveVaultSession) {
        let enabled = sess.has_recovery_key();
        let busy = self.recovery_enable_rx.is_some() || self.recovery_disable_rx.is_some();
        let detail = if enabled {
            "Açık. Parolanızı unutursanız 24 kelimeyle açabilirsiniz."
        } else {
            "Kapalı. Unutulan parolayı 24 kelimeyle kurtarmayı sağlar."
        };
        row(ui, "Kurtarma anahtarı", detail, 190.0, |ui| {
            let label = if busy {
                "Bekleyin…"
            } else if enabled {
                "Yenile"
            } else {
                "Etkinleştir"
            };
            if button(ui, label, Kind::Secondary, false).clicked() && !busy {
                self.security_feedback = None;
                self.recovery_enable_rx = Some(sess.spawn_enable_recovery_key(Waker));
            }
            if enabled && button(ui, "Kapat", Kind::Danger, false).clicked() && !busy {
                self.security_feedback = None;
                self.recovery_disable_rx = Some(sess.spawn_disable_recovery_key(Waker));
            }
        });

        let Some(phrase) = self.generated_recovery_phrase.clone() else {
            return;
        };
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(title("Bu kelimeler yalnızca bir kez gösterilir", 13.0));
            ui.label(small("Kağıda yazıp güvenli bir yerde saklayın."));
            ui.add(
                egui::Label::new(RichText::new(phrase.as_str()).monospace().color(pal().text))
                    .wrap(),
            );
            ui.horizontal(|ui| {
                if button(ui, "Kopyala", Kind::Secondary, false).clicked() {
                    ui.ctx().copy_text(phrase.to_string());
                }
                if button(ui, "Kaydettim, gizle", Kind::Primary, false).clicked() {
                    self.generated_recovery_phrase = None;
                }
            });
        });
    }

    fn backup_section(
        &mut self,
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
        action: &mut Option<SettingsAction>,
    ) {
        let source = sctx.session.map(|s| s.usb_root.clone()).or_else(|| {
            sctx.path_probe
                .has_vault
                .then(|| PathBuf::from(&sctx.path_probe.path))
        });
        let backing_up = self.backup_rx.is_some();
        row(
            ui,
            "Yedek al",
            "Şifreli kasanın .p2k kopyasını kaydeder.",
            130.0,
            |ui| {
                let label = if backing_up {
                    "Yedekleniyor…"
                } else {
                    "Yedek al"
                };
                ui.add_enabled_ui(source.is_some() && !backing_up, |ui| {
                    if button(ui, label, Kind::Secondary, false).clicked()
                        && let Some(src) = source.clone()
                    {
                        self.backup_feedback = None;
                        self.backup_rx = Some(spawn_encrypted_backup(src, Waker));
                    }
                });
            },
        );
        divider(ui);

        let detail = if sctx.session.is_some() {
            "Geri yüklemek için önce kasayı kilitleyin."
        } else {
            "Seçili konuma .p2k yedeğini yazar."
        };
        row(ui, "Yedekten geri yükle", detail, 130.0, |ui| {
            let can_pick =
                sctx.session.is_none() && sctx.path_probe.is_dir && self.pick_backup_rx.is_none();
            ui.add_enabled_ui(can_pick, |ui| {
                if button(ui, "Dosya seç", Kind::Secondary, false).clicked() {
                    self.backup_feedback = None;
                    self.pick_backup_rx = Some(spawn_pick_backup_file(Waker));
                }
            });
        });
        if let Some(file) = self.restore_file.clone() {
            self.restore_form(ui, &file, sctx, action);
        }
        divider(ui);
        self.sync_row(ui, sctx.session);

        if let Some(err) = sctx.restore_error {
            feedback(ui, false, err);
        } else if let Some((ok, ref msg)) = self.backup_feedback {
            feedback(ui, ok, msg);
        }
    }

    fn restore_form(
        &mut self,
        ui: &mut egui::Ui,
        file: &Path,
        sctx: &SettingsContext<'_>,
        action: &mut Option<SettingsAction>,
    ) {
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(body(format!("Yedek: {}", file.display()))).wrap());
            ui.add(egui::Label::new(body(format!("Hedef: {}", sctx.path_probe.path))).wrap());
            if sctx.path_probe.has_vault {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Hedefte zaten bir kasa var. Yedek onun yerine geçer; eski kasa \
                             .pass2key/history içine kopyalanır.",
                        )
                        .color(pal().warn),
                    )
                    .wrap(),
                );
            }
            let field = input(ui, "Yedeğin ana parolası", &mut self.restore_pw, true);
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.horizontal(|ui| {
                let label = if sctx.restore_busy {
                    "Doğrulanıyor…"
                } else {
                    "Doğrula ve geri yükle"
                };
                if (button(ui, label, Kind::Primary, false).clicked() || enter)
                    && !sctx.restore_busy
                {
                    if self.restore_pw.is_empty() {
                        self.backup_feedback = Some((false, "Yedek parolasını girin.".to_owned()));
                    } else {
                        *action = Some(SettingsAction::StartRestore {
                            backup_file: file.to_path_buf(),
                            password: Zeroizing::new(std::mem::take(&mut self.restore_pw)),
                        });
                    }
                }
                if button(ui, "Vazgeç", Kind::Quiet, false).clicked() {
                    self.restore_file = None;
                    self.restore_pw.zeroize();
                }
            });
        });
    }

    fn sync_row(&mut self, ui: &mut egui::Ui, session: Option<&ActiveVaultSession>) {
        let syncing = self.sync_rx.is_some();
        row(
            ui,
            "İkinci bellekle eşitle",
            "İki kasayı birleştirir; hiçbir passkey silinmez.",
            130.0,
            |ui| {
                let can_pick = session.is_some() && self.pick_sync_dir_rx.is_none() && !syncing;
                ui.add_enabled_ui(can_pick, |ui| {
                    if button(ui, "Hedef seç", Kind::Secondary, false).clicked() {
                        self.backup_feedback = None;
                        self.pick_sync_dir_rx = Some(spawn_folder_picker(Waker));
                    }
                });
            },
        );

        let (Some(sess), Some(target)) = (session, self.sync_target_dir.clone()) else {
            return;
        };
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(body(format!("Hedef: {}", target.display()))).wrap());
            let field = input(ui, "Hedef kasanın parolası", &mut self.sync_pw, true);
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.horizontal(|ui| {
                let label = if syncing {
                    "Eşitleniyor…"
                } else {
                    "Eşitle"
                };
                if (button(ui, label, Kind::Primary, false).clicked() || enter) && !syncing {
                    if self.sync_pw.is_empty() {
                        self.backup_feedback =
                            Some((false, "Hedef kasanın parolasını girin.".to_owned()));
                    } else {
                        let pw = Zeroizing::new(std::mem::take(&mut self.sync_pw));
                        self.backup_feedback = None;
                        self.sync_rx = Some(sess.spawn_sync_with_target(target.clone(), pw, Waker));
                    }
                }
                if button(ui, "Vazgeç", Kind::Quiet, false).clicked() {
                    self.sync_target_dir = None;
                    self.sync_pw.zeroize();
                }
            });
        });
    }

    fn app_section(
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
        action: &mut Option<SettingsAction>,
    ) {
        row(ui, "Tema", "", 130.0, |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if button(ui, "Açık", choice(sctx.light_theme), false).clicked() {
                *action = Some(SettingsAction::SetTheme(true));
            }
            if button(ui, "Koyu", choice(!sctx.light_theme), false).clicked() {
                *action = Some(SettingsAction::SetTheme(false));
            }
        });
        divider(ui);
        row(
            ui,
            "Pencere kapanınca çalışmaya devam et",
            "Açık kasa kullanılabilir kalır; simge sistem tepsisinde durur.",
            130.0,
            |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let on = sctx.keep_in_background;
                if button(ui, "Açık", choice(on), false).clicked() {
                    *action = Some(SettingsAction::ToggleKeepInBackground(true));
                }
                if button(ui, "Kapalı", choice(!on), false).clicked() {
                    *action = Some(SettingsAction::ToggleKeepInBackground(false));
                }
            },
        );
        divider(ui);
        row(
            ui,
            "Uygulamadan çık",
            "Kasayı kilitler ve tamamen kapatır (Ctrl+Q).",
            90.0,
            |ui| {
                if button(ui, "Çık", Kind::Danger, false).clicked() {
                    *action = Some(SettingsAction::QuitApp);
                }
            },
        );
    }

    fn system_section(
        &mut self,
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
        action: &mut Option<SettingsAction>,
    ) {
        let detail = match sctx.daemon_state {
            DaemonUiState::Active => "Açık. Kasalı bellek takılınca pencere açılır.",
            DaemonUiState::Inactive => "Kapalı. Bellek takıldığında hiçbir şey olmaz.",
            DaemonUiState::Busy => "İşleniyor…",
        };
        row(ui, "Bellek algılama servisi", detail, 130.0, |ui| {
            let (label, enable) = match sctx.daemon_state {
                DaemonUiState::Active => ("Durdur", false),
                _ => ("Etkinleştir", true),
            };
            ui.add_enabled_ui(sctx.daemon_state != DaemonUiState::Busy, |ui| {
                if button(ui, label, Kind::Secondary, false).clicked() {
                    *action = Some(SettingsAction::ToggleDaemon(enable));
                }
            });
        });
        divider(ui);

        let uhid_ok = sctx.host_checks.first().is_some_and(|c| c.ok);
        let detail = if uhid_ok {
            "Hazır. Tarayıcılar anahtarı görebilir."
        } else {
            "İzin gerekiyor (/dev/uhid)."
        };
        row(ui, "Tarayıcı erişimi", detail, 260.0, |ui| {
            let label = if sctx.uhid_setting_up {
                "Kuruluyor…"
            } else if uhid_ok {
                "Yeniden kur"
            } else {
                "Etkinleştir"
            };
            if button(ui, label, Kind::Secondary, false).clicked() && !sctx.uhid_setting_up {
                *action = Some(SettingsAction::SetupUhid);
            }
            if button(ui, "Komutu kopyala", Kind::Quiet, false).clicked() {
                ui.ctx().copy_text(UDEV_SETUP_CMD.to_owned());
            }
        });
        if let Some(err) = sctx.system_error {
            feedback(ui, false, err);
        }
        divider(ui);

        for (name, command, copied) in [
            (
                "SSH anahtarı (ed25519-sk)",
                OPENSSH_KEYGEN_CMD,
                &mut self.ssh_copied,
            ),
            ("sudo girişi (pam-u2f)", PAM_SETUP_CMD, &mut self.pam_copied),
        ] {
            row(ui, name, command, 150.0, |ui| {
                let label = if *copied {
                    "Kopyalandı"
                } else {
                    "Komutu kopyala"
                };
                if button(ui, label, Kind::Quiet, false).clicked() {
                    ui.ctx().copy_text(command.to_owned());
                    *copied = true;
                }
            });
            divider(ui);
        }

        let checking = self.update_check_rx.is_some();
        let status = self.update_status.as_ref().map_or(
            "Yalnızca siz istediğinizde GitHub'a bakılır.",
            |(_, msg)| msg.as_str(),
        );
        let version = format!("Sürüm {}", env!("CARGO_PKG_VERSION"));
        let status = status.to_owned();
        row(ui, &version, &status, 140.0, |ui| {
            let label = if checking {
                "Bakılıyor…"
            } else {
                "Güncelleme ara"
            };
            if button(ui, label, Kind::Quiet, false).clicked() && !checking {
                self.update_status = None;
                self.update_check_rx = Some(spawn_check_latest_release(Waker));
            }
        });
        divider(ui);
        self.diagnostics_row(ui, sctx.host_checks, action);
    }

    fn diagnostics_row(
        &mut self,
        ui: &mut egui::Ui,
        checks: &[HostCheck],
        action: &mut Option<SettingsAction>,
    ) {
        let ready = checks.iter().filter(|c| c.ok).count();
        let detail = format!("{} kontrolün {ready} tanesi hazır.", checks.len());
        row(ui, "Sistem tanılama", &detail, 180.0, |ui| {
            let label = if self.show_diagnostics {
                "Gizle"
            } else {
                "Ayrıntılar"
            };
            if button(ui, label, Kind::Quiet, false).clicked() {
                self.show_diagnostics = !self.show_diagnostics;
            }
            if button(ui, "Yenile", Kind::Quiet, false).clicked() {
                *action = Some(SettingsAction::RefreshDiagnostics);
            }
        });
        if !self.show_diagnostics {
            return;
        }
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            for check in checks {
                let (state, color) = if check.ok {
                    ("Hazır", pal().ok)
                } else if check.warning {
                    ("Uyarı", pal().warn)
                } else {
                    ("Gerekli", pal().danger)
                };
                ui.label(title(format!("{} · {state}", check.name), 13.0).color(color));
                ui.add(egui::Label::new(small(&check.detail)).wrap());
            }
        });
    }
}

fn section(ui: &mut egui::Ui, heading: &str) {
    ui.add_space(20.0);
    ui.label(title(heading, 16.0));
    ui.add_space(6.0);
    divider(ui);
}

/// Button style for one option of a small either/or group.
fn choice(selected: bool) -> Kind {
    if selected { Kind::Primary } else { Kind::Quiet }
}

fn feedback(ui: &mut egui::Ui, ok: bool, message: &str) {
    let color = if ok { pal().ok } else { pal().danger };
    ui.add(egui::Label::new(RichText::new(message).color(color)).wrap());
}
