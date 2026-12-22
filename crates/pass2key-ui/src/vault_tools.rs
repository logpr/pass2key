//! Dedicated `Ayarlar` (Settings) view for `pass2key-ui`.
//!
//! Organizes all vault security controls (idle auto-lock, CTAP2 PIN, master
//! password rotation), encrypted `.p2k` backup/restore, and system automation
//! (`pass2key-daemon` systemd unit, `/dev/uhid` setup, collapsible diagnostics)
//! into a clean, non-blocking settings page.

use std::path::PathBuf;
use std::sync::mpsc;

use eframe::egui;
use egui::{Align, Color32, CornerRadius, Frame, Key, Layout, Margin, RichText, Stroke, Vec2};
use pass2key_vault::SyncReport;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    ActiveVaultSession, HostCheck, OPENSSH_KEYGEN_CMD, PAM_SETUP_CMD, PathProbe, UDEV_SETUP_CMD,
    spawn_change_password, spawn_check_latest_release, spawn_encrypted_backup, spawn_folder_picker,
    spawn_pick_backup_file,
};
use crate::theme::{
    ACCENT_AMBER, ACCENT_RED, BG_BASE, BG_CARD, BG_INPUT, BORDER_STRONG, BORDER_SUBTLE, GH_GREEN,
    GH_GREEN_BRIGHT, GH_GREEN_HOVER, TEXT_MUTED, TEXT_SECONDARY, badge, centered_column,
    ghost_button, hairline_divider, primary_button, secondary_button, section_heading,
    styled_input,
};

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
pub struct SettingsContext<'a> {
    pub session: Option<&'a ActiveVaultSession>,
    pub path_probe: &'a PathProbe,
    pub host_checks: &'a [HostCheck],
    pub daemon_state: DaemonUiState,
    pub keep_in_background: bool,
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
        ctx: &egui::Context,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            centered_column(ui, 740.0, |ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("Ayarlar").size(19.0).strong());
                ui.label(
                    RichText::new("Kasa güvenliği, şifreli yedekleme ve sistem otomasyonu")
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(16.0);

                section_heading(ui, "GÜVENLİK & KASA");
                if let Some(act) = self.render_security_section(ui, ctx, sctx.session) {
                    action = Some(act);
                }

                ui.add_space(16.0);
                section_heading(ui, "YEDEKLEME & KURTARMA");
                if let Some(act) = self.render_backup_section(ui, ctx, sctx) {
                    action = Some(act);
                }

                ui.add_space(16.0);
                section_heading(ui, "SİSTEM & OTOMASYON");
                if let Some(act) = self.render_system_section(ui, sctx) {
                    action = Some(act);
                }

                ui.add_space(16.0);
            });
        });

        action
    }

    fn render_security_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        session: Option<&ActiveVaultSession>,
    ) -> Option<SettingsAction> {
        let mut action = None;

        settings_card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let Some(sess) = session else {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Kasa Kilitli").size(13.0).strong());
                        ui.label(
                            RichText::new(
                                "Otomatik kilit, CTAP2 PIN ve ana parola ayarları için kasayı açın.",
                            )
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ghost_button(ui, "Kasa'ya Git", 110.0).clicked() {
                            action = Some(SettingsAction::GoToVault);
                        }
                    });
                });
                return;
            };

            // Row 1: Auto-lock timeout
            Self::render_auto_lock_row(ui, ctx, sess);
            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 2: CTAP2 PIN
            self.render_pin_row(ui, ctx, sess);
            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 3: Master password rotation
            self.render_password_row(ui, ctx, sess);
            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 4: Optional 24-word emergency recovery kit
            self.render_recovery_row(ui, ctx, sess);

            if let Some((ok, ref msg)) = self.security_feedback {
                ui.add_space(8.0);
                let color = if ok { GH_GREEN_BRIGHT } else { ACCENT_RED };
                ui.label(RichText::new(msg).size(11.5).color(color));
            }
        });

        action
    }

    fn render_pin_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sess: &ActiveVaultSession,
    ) {
        let has_pin = sess.has_pin();
        let pin_open = self.active_panel == Some(ActiveToolPanel::Pin);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("CTAP2 PIN").size(13.0).strong());
                    if has_pin {
                        badge(ui, "AKTİF", GH_GREEN_BRIGHT);
                    } else {
                        badge(ui, "YOK", TEXT_MUTED);
                    }
                });
                ui.label(
                    RichText::new(
                        "GitHub, Google gibi UV zorunlu siteler için doğrulama PIN'i (4–63 karakter)",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let btn_lbl = if pin_open {
                    "Kapat"
                } else if has_pin {
                    "Değiştir"
                } else {
                    "Ayarla"
                };
                if ghost_button(ui, btn_lbl, 96.0).clicked() {
                    self.security_feedback = None;
                    self.clear_secrets();
                    self.active_panel = if pin_open {
                        None
                    } else {
                        Some(ActiveToolPanel::Pin)
                    };
                }
            });
        });
        if self.active_panel == Some(ActiveToolPanel::Pin) {
            self.render_pin_drawer(ui, ctx, sess);
        }
    }

    fn render_password_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sess: &ActiveVaultSession,
    ) {
        let pw_open = self.active_panel == Some(ActiveToolPanel::Password);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Kasa Ana Parolası").size(13.0).strong());
                ui.label(
                    RichText::new(
                        "Yeni 256-bit tuz ve Argon2id anahtarıyla kasayı yeniden şifreler",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let btn_lbl = if pw_open { "Kapat" } else { "Değiştir" };
                if ghost_button(ui, btn_lbl, 96.0).clicked() {
                    self.security_feedback = None;
                    self.clear_secrets();
                    self.active_panel = if pw_open {
                        None
                    } else {
                        Some(ActiveToolPanel::Password)
                    };
                }
            });
        });
        if self.active_panel == Some(ActiveToolPanel::Password) {
            self.render_password_drawer(ui, ctx, sess);
        }
    }

    fn render_recovery_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sess: &ActiveVaultSession,
    ) {
        let has_rec = sess.has_recovery_key();
        let busy = self.recovery_enable_rx.is_some() || self.recovery_disable_rx.is_some();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Acil Durum Kurtarma Anahtarı (24 Kelime)")
                            .size(13.0)
                            .strong(),
                    );
                    if has_rec {
                        badge(ui, "AKTİF", GH_GREEN_BRIGHT);
                    } else {
                        badge(ui, "OPSİYONEL", TEXT_MUTED);
                    }
                });
                ui.label(
                    RichText::new(
                        "Ana parola unutulursa kasayı geri açmak için isteğe bağlı BIP-39 24 kelimelik kurtarma kiti",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let gen_lbl = if busy {
                    "İşleniyor…"
                } else if has_rec {
                    "Yenile"
                } else {
                    "Etkinleştir"
                };
                if ui
                    .add_enabled_ui(!busy, |ui| ghost_button(ui, gen_lbl, 96.0))
                    .inner
                    .clicked()
                {
                    self.security_feedback = None;
                    self.recovery_enable_rx = Some(sess.spawn_enable_recovery_key(ctx.clone()));
                }
                if has_rec
                    && ui
                        .add_enabled_ui(!busy, |ui| ghost_button(ui, "İptal Et", 84.0))
                        .inner
                        .clicked()
                {
                    self.security_feedback = None;
                    self.recovery_disable_rx = Some(sess.spawn_disable_recovery_key(ctx.clone()));
                }
            });
        });

        if let Some(ref phrase) = self.generated_recovery_phrase.clone() {
            ui.add_space(10.0);
            sub_drawer().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "Bu 24 kelime sadece bir kez gösterilir — kağıda yazıp güvenli saklayın:",
                    )
                    .size(11.0)
                    .strong()
                    .color(ACCENT_AMBER),
                );
                ui.add_space(4.0);
                Frame::new()
                    .fill(BG_INPUT)
                    .stroke(Stroke::new(1.0_f32, GH_GREEN_HOVER))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(phrase.as_str())
                                .size(12.0)
                                .color(GH_GREEN_BRIGHT),
                        );
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ghost_button(ui, "24 Kelimeyi Kopyala", 0.0).clicked() {
                        ui.ctx().copy_text(phrase.to_string());
                    }
                    if ghost_button(ui, "Kaydettim, Gizle", 0.0).clicked() {
                        self.generated_recovery_phrase = None;
                    }
                });
            });
        }
    }

    fn render_auto_lock_row(ui: &mut egui::Ui, ctx: &egui::Context, sess: &ActiveVaultSession) {
        let current = sess.auto_lock_secs();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Otomatik Kilit Süresi").size(13.0).strong());
                ui.label(
                    RichText::new(
                        "Boşta kalındığında kasayı otomatik kilitler ve belleği sıfırlar",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                for (secs, label) in [(0, "Kapalı"), (900, "15 dk"), (300, "5 dk"), (60, "1 dk")] {
                    let selected = current == secs;
                    let fill = if selected {
                        Color32::from_rgba_unmultiplied(35, 134, 54, 34)
                    } else {
                        BG_BASE
                    };
                    let stroke = if selected {
                        Stroke::new(1.0_f32, GH_GREEN_HOVER)
                    } else {
                        Stroke::new(1.0_f32, BORDER_SUBTLE)
                    };
                    let color = if selected {
                        GH_GREEN_BRIGHT
                    } else {
                        TEXT_SECONDARY
                    };
                    let btn =
                        egui::Button::new(RichText::new(label).size(11.0).strong().color(color))
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(54.0, 28.0));
                    if ui.add(btn).clicked() {
                        sess.spawn_set_auto_lock_secs(secs, ctx.clone());
                    }
                }
            });
        });
    }

    fn render_pin_drawer(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sess: &ActiveVaultSession,
    ) {
        let busy = self.pin_save_rx.is_some();
        ui.add_space(10.0);
        sub_drawer().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let _ = styled_input(ui, &mut self.pin_input, "Yeni PIN (4–63 karakter)", true);
            let resp = styled_input(ui, &mut self.pin_confirm, "PIN Tekrar", true);
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let txt = if busy {
                "Kaydediliyor…"
            } else {
                "PIN Kaydet"
            };
            if (primary_button(ui, txt, 0.0).clicked() || enter) && !busy {
                if self.pin_input.len() < 4 || self.pin_input.len() > 63 {
                    self.security_feedback = Some((
                        false,
                        "PIN 4 ile 63 karakter arasında olmalıdır.".to_owned(),
                    ));
                } else if self.pin_input != self.pin_confirm {
                    self.security_feedback = Some((false, "PIN alanları eşleşmiyor.".to_owned()));
                } else {
                    let pin = Zeroizing::new(std::mem::take(&mut self.pin_input));
                    self.pin_confirm.zeroize();
                    self.security_feedback = None;
                    self.pin_save_rx = Some(sess.spawn_set_ctap_pin(pin, ctx.clone()));
                }
            }
        });
    }

    fn render_password_drawer(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sess: &ActiveVaultSession,
    ) {
        let busy = self.pw_change_rx.is_some();
        ui.add_space(10.0);
        sub_drawer().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let _ = styled_input(ui, &mut self.cur_pw, "Mevcut Ana Parola", true);
            let _ = styled_input(ui, &mut self.new_pw, "Yeni Parola (en az 8 karakter)", true);
            let resp = styled_input(ui, &mut self.new_pw_confirm, "Yeni Parola Tekrar", true);
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let txt = if busy {
                "Yeniden Şifreleniyor…"
            } else {
                "Parolayı Güncelle"
            };
            if (primary_button(ui, txt, 0.0).clicked() || enter) && !busy {
                if self.new_pw.len() < 8 {
                    self.security_feedback =
                        Some((false, "Yeni parola en az 8 karakter olmalıdır.".to_owned()));
                } else if self.new_pw != self.new_pw_confirm {
                    self.security_feedback = Some((false, "Yeni parolalar eşleşmiyor.".to_owned()));
                } else {
                    let cur = Zeroizing::new(std::mem::take(&mut self.cur_pw));
                    let newp = Zeroizing::new(std::mem::take(&mut self.new_pw));
                    self.new_pw_confirm.zeroize();
                    self.security_feedback = None;
                    self.pw_change_rx = Some(spawn_change_password(
                        sess.vault.clone(),
                        cur,
                        newp,
                        ctx.clone(),
                    ));
                }
            }
        });
    }

    fn render_backup_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        let backup_source = sctx.session.map(|s| s.usb_root.clone()).or_else(|| {
            sctx.path_probe
                .has_vault
                .then(|| PathBuf::from(&sctx.path_probe.path))
        });
        let backing_up = self.backup_rx.is_some();
        let picking = self.pick_backup_rx.is_some();

        settings_card().show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Row 1: Export encrypted backup
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Şifreli Yedek Al (.p2k)").size(13.0).strong());
                    ui.label(
                        RichText::new(
                            "Şifreli kasa dosyasının kopyasını kaydeder — açık anahtar dışa aktarılmaz",
                        )
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let txt = if backing_up {
                        "Yedekleniyor…"
                    } else {
                        "Yedek Al"
                    };
                    let can_backup = backup_source.is_some() && !backing_up;
                    if ui
                        .add_enabled_ui(can_backup, |ui| ghost_button(ui, txt, 110.0))
                        .inner
                        .clicked()
                        && let Some(src) = backup_source
                    {
                        self.backup_feedback = None;
                        self.backup_rx = Some(spawn_encrypted_backup(src, ctx.clone()));
                    }
                });
            });

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 2: Restore encrypted backup
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Şifreli Yedekten Geri Yükle (.p2k)")
                            .size(13.0)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Doğrulanmış bir .p2k yedeğini seçili USB konumuna geri yükler",
                        )
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_pick = sctx.session.is_none() && sctx.path_probe.is_dir && !picking;
                    if ui
                        .add_enabled_ui(can_pick, |ui| ghost_button(ui, "Dosya Seç", 110.0))
                        .inner
                        .clicked()
                    {
                        self.backup_feedback = None;
                        self.pick_backup_rx = Some(spawn_pick_backup_file(ctx.clone()));
                    }
                });
            });

            if let Some(ref file) = self.restore_file.clone()
                && let Some(act) = self.render_restore_drawer(ui, file, sctx)
            {
                action = Some(act);
            }

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 3: Two-way encrypted multi-USB sync
            self.render_usb_sync_row(ui, ctx, sctx.session);

            if let Some(err) = sctx.restore_error {
                ui.add_space(8.0);
                ui.label(RichText::new(err).size(11.5).color(ACCENT_RED));
            } else if let Some((ok, ref msg)) = self.backup_feedback {
                ui.add_space(8.0);
                let color = if ok { GH_GREEN_BRIGHT } else { ACCENT_RED };
                ui.label(RichText::new(msg).size(11.5).color(color));
            }
        });

        action
    }

    fn render_restore_drawer(
        &mut self,
        ui: &mut egui::Ui,
        file: &std::path::Path,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        ui.add_space(10.0);
        sub_drawer().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(format!("Yedek: {}", file.display()))
                    .size(11.5)
                    .color(GH_GREEN_BRIGHT),
            );
            ui.label(
                RichText::new(format!("Hedef: {}", sctx.path_probe.path))
                    .size(11.0)
                    .color(TEXT_MUTED),
            );
            let resp = styled_input(
                ui,
                &mut self.restore_pw,
                "Yedeğin ana parolasını girin",
                true,
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.columns(2, |cols| {
                let txt = if sctx.restore_busy {
                    "Doğrulanıyor…"
                } else {
                    "Doğrula ve Geri Yükle"
                };
                if (primary_button(&mut cols[0], txt, 0.0).clicked() || enter) && !sctx.restore_busy
                {
                    if self.restore_pw.is_empty() {
                        self.backup_feedback = Some((false, "Yedek parolasını girin.".to_owned()));
                    } else {
                        let pw = Zeroizing::new(std::mem::take(&mut self.restore_pw));
                        action = Some(SettingsAction::StartRestore {
                            backup_file: file.to_path_buf(),
                            password: pw,
                        });
                    }
                }
                if secondary_button(&mut cols[1], "İptal", 0.0).clicked() {
                    self.restore_file = None;
                    self.restore_pw.zeroize();
                }
            });
        });
        action
    }

    fn render_usb_sync_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        session: Option<&ActiveVaultSession>,
    ) {
        let picking = self.pick_sync_dir_rx.is_some();
        let syncing = self.sync_rx.is_some();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("İkinci USB ile Şifreli Senkronizasyon")
                        .size(13.0)
                        .strong(),
                );
                ui.label(
                    RichText::new(
                        "Açık kasayı yedek bir USB bellekle iki yönlü birleştirir (eksik passkey ve güncel sayaçları eşler)",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can_pick = session.is_some() && !picking && !syncing;
                if ui
                    .add_enabled_ui(can_pick, |ui| ghost_button(ui, "Hedef USB Seç", 122.0))
                    .inner
                    .clicked()
                {
                    self.backup_feedback = None;
                    self.pick_sync_dir_rx = Some(spawn_folder_picker(ctx.clone()));
                }
            });
        });

        if let (Some(sess), Some(target_dir)) = (session, self.sync_target_dir.clone()) {
            ui.add_space(10.0);
            sub_drawer().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!("Hedef USB: {}", target_dir.display()))
                        .size(11.5)
                        .color(GH_GREEN_BRIGHT),
                );
                let resp = styled_input(
                    ui,
                    &mut self.sync_pw,
                    "Hedef USB kasa parolası (yeni kasa için ana parola)",
                    true,
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                ui.columns(2, |cols| {
                    let txt = if syncing {
                        "Senkronize Ediliyor…"
                    } else {
                        "İki Yönlü Senkronize Et"
                    };
                    if (primary_button(&mut cols[0], txt, 0.0).clicked() || enter) && !syncing {
                        if self.sync_pw.is_empty() {
                            self.backup_feedback =
                                Some((false, "Hedef USB parolasını girin.".to_owned()));
                        } else {
                            let pw = Zeroizing::new(std::mem::take(&mut self.sync_pw));
                            self.backup_feedback = None;
                            self.sync_rx =
                                Some(sess.spawn_sync_with_target(target_dir, pw, ctx.clone()));
                        }
                    }
                    if secondary_button(&mut cols[1], "İptal", 0.0).clicked() {
                        self.sync_target_dir = None;
                        self.sync_pw.zeroize();
                    }
                });
            });
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_system_section(
        &mut self,
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        let uhid_ok = sctx.host_checks.first().is_some_and(|c| c.ok);

        settings_card().show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Row 0: Keep running in background when window is closed
            if let Some(act) = Self::render_background_keepalive_row(ui, sctx) {
                action = Some(act);
            }

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 1: systemd USB hotplug daemon
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Arka Plan USB Servisi").size(13.0).strong());
                        match sctx.daemon_state {
                            DaemonUiState::Active => badge(ui, "AKTİF", GH_GREEN_BRIGHT),
                            DaemonUiState::Inactive => badge(ui, "KAPALI", TEXT_MUTED),
                            DaemonUiState::Busy => badge(ui, "İŞLENİYOR", ACCENT_AMBER),
                        }
                    });
                    ui.label(
                        RichText::new(
                            "systemd kullanıcı servisi — USB kasasını algılar, Waybar status.json üretir",
                        )
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    match sctx.daemon_state {
                        DaemonUiState::Active => {
                            if ghost_button(ui, "Durdur", 96.0).clicked() {
                                action = Some(SettingsAction::ToggleDaemon(false));
                            }
                        }
                        DaemonUiState::Inactive => {
                            if compact_primary_button(ui, "Etkinleştir", 110.0).clicked() {
                                action = Some(SettingsAction::ToggleDaemon(true));
                            }
                        }
                        DaemonUiState::Busy => {
                            let _ = ui
                                .add_enabled_ui(false, |ui| ghost_button(ui, "Bekleyin…", 96.0));
                        }
                    }
                });
            });

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 2: /dev/uhid browser access
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Tarayıcı UHID Erişimi").size(13.0).strong());
                        if uhid_ok {
                            badge(ui, "HAZIR", GH_GREEN_BRIGHT);
                        } else {
                            badge(ui, "GEREKLİ", ACCENT_AMBER);
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Chromium, Chrome ve Firefox için güvenli /dev/uhid uaccess kuralı",
                        )
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let lbl = if sctx.uhid_setting_up {
                        "Kuruluyor…"
                    } else if uhid_ok {
                        "Yeniden Kur"
                    } else {
                        "Etkinleştir"
                    };
                    if ghost_button(ui, lbl, 108.0).clicked() && !sctx.uhid_setting_up {
                        action = Some(SettingsAction::SetupUhid);
                    }
                    if ghost_button(ui, "Komutu Kopyala", 0.0).clicked() {
                        ui.ctx().copy_text(UDEV_SETUP_CMD.to_owned());
                    }
                });
            });

            if let Some(err) = sctx.system_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(11.5).color(ACCENT_RED));
            }

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 2.5: OpenSSH ed25519-sk & Linux PAM helpers + update check
            self.render_openssh_row(ui);

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            self.render_pam_and_update_rows(ui);

            ui.add_space(10.0);
            hairline_divider(ui);
            ui.add_space(10.0);

            // Row 3: Collapsible system diagnostics
            if let Some(act) = self.render_diagnostics_row(ui, sctx.host_checks) {
                action = Some(act);
            }
        });

        action
    }

    fn render_openssh_row(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("OpenSSH (ed25519-sk)").size(13.0).strong());
                    badge(ui, "Ed25519", GH_GREEN_BRIGHT);
                });
                ui.label(
                    RichText::new(OPENSSH_KEYGEN_CMD)
                        .size(10.5)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let lbl = if self.ssh_copied {
                    "Kopyalandı ✓"
                } else {
                    "Komutu Kopyala"
                };
                if ghost_button(ui, lbl, 118.0).clicked() {
                    ui.ctx().copy_text(OPENSSH_KEYGEN_CMD.to_owned());
                    self.ssh_copied = true;
                }
            });
        });
    }

    fn render_pam_and_update_rows(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Linux sudo / PAM Girişi").size(13.0).strong());
                    badge(ui, "pam-u2f", TEXT_SECONDARY);
                });
                ui.label(
                    RichText::new(PAM_SETUP_CMD)
                        .size(10.5)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let lbl = if self.pam_copied {
                    "Kopyalandı ✓"
                } else {
                    "Komutu Kopyala"
                };
                if ghost_button(ui, lbl, 118.0).clicked() {
                    ui.ctx().copy_text(PAM_SETUP_CMD.to_owned());
                    self.pam_copied = true;
                }
            });
        });

        ui.add_space(10.0);
        hairline_divider(ui);
        ui.add_space(10.0);

        let checking = self.update_check_rx.is_some();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(format!("Sürüm Kontrolü (v{})", env!("CARGO_PKG_VERSION")))
                        .size(13.0)
                        .strong(),
                );
                let sub = match &self.update_status {
                    Some((_, msg)) => msg.as_str(),
                    None => "Telemetri yok — sadece tıkladığınızda GitHub Releases kontrol edilir",
                };
                let color = match &self.update_status {
                    Some((true, _)) => GH_GREEN_BRIGHT,
                    Some((false, _)) => ACCENT_RED,
                    None => TEXT_SECONDARY,
                };
                ui.label(RichText::new(sub).size(11.0).color(color));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let lbl = if checking {
                    "Kontrol…"
                } else {
                    "Güncelleme Denetle"
                };
                if ui
                    .add_enabled_ui(!checking, |ui| ghost_button(ui, lbl, 136.0))
                    .inner
                    .clicked()
                {
                    self.update_status = None;
                    self.update_check_rx = Some(spawn_check_latest_release(ui.ctx().clone()));
                }
            });
        });
    }

    fn render_background_keepalive_row(
        ui: &mut egui::Ui,
        sctx: &SettingsContext<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Pencere Kapanınca Arka Planda Çalış")
                            .size(13.0)
                            .strong(),
                    );
                    if sctx.keep_in_background {
                        badge(ui, "AÇIK", GH_GREEN_BRIGHT);
                    } else {
                        badge(ui, "KAPALI", TEXT_MUTED);
                    }
                });
                ui.label(
                    RichText::new(
                        "Pencereyi kapatsanız bile uygulama arka planda çalışır (kasa açıksa FIDO2 UHID aktif kalır)",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if sctx.keep_in_background {
                    if ghost_button(ui, "Kapat", 86.0).clicked() {
                        action = Some(SettingsAction::ToggleKeepInBackground(false));
                    }
                } else if compact_primary_button(ui, "Aç", 86.0).clicked() {
                    action = Some(SettingsAction::ToggleKeepInBackground(true));
                }
                if sctx.keep_in_background && ghost_button(ui, "Uygulamadan Çık", 0.0).clicked() {
                    action = Some(SettingsAction::QuitApp);
                }
            });
        });
        action
    }

    fn render_diagnostics_row(
        &mut self,
        ui: &mut egui::Ui,
        checks: &[HostCheck],
    ) -> Option<SettingsAction> {
        let mut action = None;
        let ready_count = checks.iter().filter(|c| c.ok).count();
        let total_checks = checks.len();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Sistem Tanılama").size(13.0).strong());
                    if total_checks > 0 {
                        let color = if ready_count == total_checks {
                            GH_GREEN_BRIGHT
                        } else {
                            ACCENT_AMBER
                        };
                        badge(ui, &format!("{ready_count}/{total_checks} HAZIR"), color);
                    }
                });
                ui.label(
                    RichText::new("UHID, udev, libfido2, tarayıcılar ve Wayland oturum durumu")
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let toggle_lbl = if self.show_diagnostics {
                    "Gizle"
                } else {
                    "Detaylar"
                };
                if ghost_button(ui, toggle_lbl, 86.0).clicked() {
                    self.show_diagnostics = !self.show_diagnostics;
                }
                if ghost_button(ui, "Yenile", 0.0).clicked() {
                    action = Some(SettingsAction::RefreshDiagnostics);
                }
            });
        });

        if self.show_diagnostics {
            Self::render_diagnostics_drawer(ui, checks);
        }
        action
    }

    fn render_diagnostics_drawer(ui: &mut egui::Ui, checks: &[HostCheck]) {
        ui.add_space(10.0);
        sub_drawer().show(ui, |ui| {
            ui.set_width(ui.available_width());
            for (idx, check) in checks.iter().enumerate() {
                if idx > 0 {
                    ui.add_space(6.0);
                    hairline_divider(ui);
                    ui.add_space(6.0);
                }
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(check.name).size(12.0).strong());
                        ui.label(
                            RichText::new(&check.detail)
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if check.ok {
                            badge(ui, "HAZIR", GH_GREEN_BRIGHT);
                        } else if check.warning {
                            badge(ui, "UYARI", ACCENT_AMBER);
                        } else {
                            badge(ui, "GEREKLİ", ACCENT_RED);
                        }
                    });
                });
            }
            ui.add_space(8.0);
            Frame::new()
                .fill(BG_INPUT)
                .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(UDEV_SETUP_CMD)
                            .size(10.0)
                            .color(GH_GREEN_BRIGHT),
                    );
                });
        });
    }
}

fn settings_card() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
}

fn sub_drawer() -> Frame {
    Frame::new()
        .fill(BG_BASE)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn compact_primary_button(ui: &mut egui::Ui, text: &str, width: f32) -> egui::Response {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 32.0),
        Layout::centered_and_justified(egui::Direction::LeftToRight),
        |ui| {
            let btn = egui::Button::new(
                RichText::new(text)
                    .size(12.0)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(GH_GREEN)
            .stroke(Stroke::new(1.0_f32, GH_GREEN_HOVER))
            .corner_radius(CornerRadius::same(7));
            ui.add(btn)
        },
    )
    .inner
}
