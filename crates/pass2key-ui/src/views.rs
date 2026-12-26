//! Window contents: sidebar, vault, passkeys and the approval dialog.

use std::sync::atomic::Ordering;

use eframe::egui;
use egui::{Align, CornerRadius, Frame, Key, Layout, Margin, RichText, Stroke, Vec2};
use pass2key_ctap::{ConsentDecision, ConsentOperation};
use pass2key_vault::CredentialSummary;

use crate::app::{
    AccountDisplayMode, NavTab, Pass2KeyApp, PasskeyEditDraft, PasskeySort, VaultOpKind,
};
use crate::backend::{PendingConsent, spawn_folder_picker, spawn_pkexec_uhid_setup};
use crate::format::{approve_decision, filter_and_sort_creds, format_unix_date, mask_account};
use crate::theme::{
    self, Kind, body, button, divider, dot, field, input, medium, monogram, pal, panel, small,
    title,
};
use crate::vault_tools::{DaemonUiState, SettingsAction, SettingsContext};
use crate::window::Waker;

const SIDEBAR_WIDTH: f32 = 208.0;
const PAGE_WIDTH: f32 = 620.0;

fn page(ui: &mut egui::Ui, id: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail = ui.available_width();
            let width = (avail - 64.0).clamp(320.0, PAGE_WIDTH);
            ui.horizontal(|ui| {
                ui.add_space(((avail - width) * 0.5).max(0.0));
                ui.vertical(|ui| {
                    ui.set_width(width);
                    ui.add_space(36.0);
                    add(ui);
                    ui.add_space(36.0);
                });
            });
        });
}

pub fn page_title(ui: &mut egui::Ui, heading: &str, detail: &str) {
    ui.label(title(heading, 24.0));
    if !detail.is_empty() {
        ui.add(egui::Label::new(body(detail)).wrap());
    }
    ui.add_space(20.0);
}

fn error_text(ui: &mut egui::Ui, message: &str) {
    ui.add(egui::Label::new(RichText::new(message).color(pal().danger)).wrap());
}

impl Pass2KeyApp {
    pub fn render(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("pass2key-sidebar")
            .exact_width(SIDEBAR_WIDTH)
            .resizable(false)
            .frame(Frame::new().fill(pal().bg).inner_margin(Margin::same(14)))
            .show(ctx, |ui| self.render_sidebar(ui));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(pal().bg))
            .show(ctx, |ui| match self.active_tab {
                NavTab::Vault => page(ui, "vault", |ui| self.render_vault_tab(ui)),
                NavTab::Passkeys => page(ui, "passkeys", |ui| self.render_passkeys_tab(ui)),
                NavTab::Settings => page(ui, "settings", |ui| self.render_settings_tab(ui)),
            });

        self.render_consent_modal(ctx);
    }

    fn open_tab(&mut self, tab: NavTab) {
        if self.active_tab != tab {
            self.clear_password_fields();
            self.form_error = None;
            self.restore_error = None;
            self.active_tab = tab;
        }
        if let Some(ref s) = self.session {
            s.touch_activity();
        }
        if tab == NavTab::Settings {
            self.trigger_host_checks();
        }
    }

    fn toggle_theme(&mut self, ctx: &egui::Context, light: bool) {
        self.prefs.light_theme = light;
        self.prefs.save_async();
        theme::set_light(ctx, light);
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, tab: NavTab, label: &str, count: Option<usize>) {
        let p = pal();
        let selected = self.active_tab == tab;
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 36.0), egui::Sense::click());
        let fill = if selected {
            p.hover
        } else if response.hovered() {
            p.surface
        } else {
            p.bg
        };
        let ring = if response.has_focus() { p.text } else { fill };
        ui.painter().rect(
            rect,
            CornerRadius::same(8),
            fill,
            Stroke::new(1.0_f32, ring),
            egui::StrokeKind::Inside,
        );
        let color = if selected { p.text } else { p.text_2 };
        ui.painter().text(
            rect.left_center() + Vec2::new(12.0, 0.0),
            egui::Align2::LEFT_CENTER,
            label,
            medium(13.5),
            color,
        );
        if let Some(n) = count {
            ui.painter().text(
                rect.right_center() - Vec2::new(12.0, 0.0),
                egui::Align2::RIGHT_CENTER,
                n,
                egui::FontId::proportional(12.0),
                p.text_3,
            );
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, label)
        });
        if response.clicked() {
            self.open_tab(tab);
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add_space(12.0);
            ui.label(title("pass2key", 17.0));
        });
        ui.add_space(18.0);

        let count = self.session.as_ref().map(|s| s.credentials().len());
        ui.spacing_mut().item_spacing.y = 4.0;
        self.nav_item(ui, NavTab::Vault, "Kasa", None);
        self.nav_item(ui, NavTab::Passkeys, "Passkey'ler", count);
        self.nav_item(ui, NavTab::Settings, "Ayarlar", None);

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            if button(ui, "Arka plana al", Kind::Quiet, true)
                .on_hover_text("Pencereyi kapatır, anahtar çalışmaya devam eder (Ctrl+W)")
                .clicked()
            {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
            let light = self.prefs.light_theme;
            let label = if light { "Koyu tema" } else { "Açık tema" };
            if button(ui, label, Kind::Quiet, true).clicked() {
                self.toggle_theme(&ui.ctx().clone(), !light);
            }
            ui.add_space(8.0);
            divider(ui);
            ui.add_space(8.0);
            if self.session.is_some()
                && button(ui, "Kilitle", Kind::Secondary, true)
                    .on_hover_text("Ctrl+L")
                    .clicked()
            {
                self.lock_active_session();
            }
            self.render_status_line(ui);
        });
    }

    fn render_status_line(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let (color, text) = match &self.session {
            Some(s) if s.uhid_running.load(Ordering::SeqCst) => (p.ok, "Tarayıcıya hazır"),
            Some(_) => (p.warn, "Kasa açık"),
            None => (p.text_3, "Kilitli"),
        };
        let remaining = self
            .session
            .as_ref()
            .and_then(crate::backend::ActiveVaultSession::remaining_lock_secs);
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), 24.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.add_space(10.0);
                dot(ui, color);
                ui.label(body(text));
                if let Some(rem) = remaining {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(8.0);
                        ui.label(small(format!("{:02}:{:02}", rem / 60, rem % 60)))
                            .on_hover_text("Otomatik kilide kalan süre");
                    });
                }
            },
        );
    }

    // ---- Vault ----

    fn render_vault_tab(&mut self, ui: &mut egui::Ui) {
        if self.session.is_some() {
            self.render_open_vault(ui);
            return;
        }
        if !self.path_probe.is_dir {
            page_title(
                ui,
                "USB belleğinizi takın",
                "Takılan bellek burada görünür. İsterseniz bir klasör de seçebilirsiniz.",
            );
        } else if self.path_probe.has_vault {
            let name = self
                .path_probe
                .vault_label
                .clone()
                .unwrap_or_else(|| "Şifreli kasa".to_owned());
            page_title(ui, "Kasanın kilidini açın", &name);
        } else {
            page_title(
                ui,
                "Yeni kasa oluşturun",
                "Bellek biçimlendirilmez; dosyalarınız olduğu gibi kalır. \
                 Yalnızca .pass2key klasörü eklenir.",
            );
        }
        self.render_locations(ui);
        ui.add_space(20.0);
        if !self.path_probe.is_dir {
            return;
        }
        if self.path_probe.has_vault {
            self.render_unlock_form(ui);
        } else {
            self.render_create_form(ui);
        }
    }

    fn select_path(&mut self, path: String) {
        self.selected_path.clone_from(&path);
        self.prefs.last_selected_path = Some(path);
        self.prefs.save_async();
        self.form_error = None;
        self.clear_password_fields();
        self.trigger_usb_scan();
    }

    fn render_locations(&mut self, ui: &mut egui::Ui) {
        let mut entries: Vec<(String, String)> = self
            .usb_devices
            .iter()
            .filter_map(|dev| {
                let mount = dev.mount_point.as_ref()?.display().to_string();
                let name = dev
                    .label
                    .clone()
                    .or_else(|| dev.model.clone())
                    .unwrap_or_else(|| dev.device_node.display().to_string());
                Some((name, mount))
            })
            .collect();
        // A folder chosen by hand is listed alongside the drives.
        if self.path_probe.is_dir && !entries.iter().any(|(_, m)| *m == self.selected_path) {
            entries.push(("Klasör".to_owned(), self.selected_path.clone()));
        }

        let p = pal();
        for (name, mount) in entries {
            let selected = self.selected_path == mount;
            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 52.0), egui::Sense::click());
            let stroke = if selected || response.has_focus() {
                p.text
            } else if response.hovered() {
                p.line_strong
            } else {
                p.line
            };
            ui.painter().rect(
                rect,
                CornerRadius::same(10),
                if selected { p.surface } else { p.bg },
                Stroke::new(1.0_f32, stroke),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                rect.left_top() + Vec2::new(14.0, 9.0),
                egui::Align2::LEFT_TOP,
                &name,
                medium(13.5),
                p.text,
            );
            ui.painter()
                .with_clip_rect(rect.shrink(12.0).expand2(Vec2::new(0.0, 8.0)))
                .text(
                    rect.left_bottom() + Vec2::new(14.0, -9.0),
                    egui::Align2::LEFT_BOTTOM,
                    &mount,
                    egui::FontId::proportional(12.0),
                    p.text_3,
                );
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, &name)
            });
            if response.clicked() && !selected {
                self.select_path(mount);
            }
        }

        ui.horizontal(|ui| {
            if button(ui, "Klasör seç", Kind::Quiet, false).clicked()
                && self.folder_picker_rx.is_none()
            {
                self.folder_picker_rx = Some(spawn_folder_picker(Waker));
            }
            if button(ui, "Yenile", Kind::Quiet, false).clicked() {
                self.trigger_usb_scan();
            }
        });
    }

    fn render_unlock_form(&mut self, ui: &mut egui::Ui) {
        let busy = self.vault_op_rx.is_some();
        if self.recovery_mode {
            self.render_recovery_form(ui, busy);
        } else {
            let response = input(ui, "Ana parola", &mut self.password_input, true);
            // Read Enter before autofocusing: grabbing focus again would hide it.
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if !enter && self.form_error.is_none() && ui.memory(|m| m.focused().is_none()) {
                response.request_focus();
            }
            if let Some(ref err) = self.form_error {
                error_text(ui, err);
            }
            ui.add_space(6.0);
            let label = if busy { "Açılıyor…" } else { "Kilidi aç" };
            if (button(ui, label, Kind::Primary, true).clicked() || enter) && !busy {
                self.start_unlock();
            }
        }
        ui.add_space(4.0);
        let toggle = if self.recovery_mode {
            "Ana parola ile aç"
        } else {
            "Parolamı unuttum, 24 kelimeyle aç"
        };
        if button(ui, toggle, Kind::Quiet, false).clicked() {
            self.recovery_mode = !self.recovery_mode;
            self.form_error = None;
            self.clear_password_fields();
        }
    }

    fn render_recovery_form(&mut self, ui: &mut egui::Ui, busy: bool) {
        ui.label(body("24 kelimelik kurtarma ifadesi"));
        ui.add(
            egui::TextEdit::multiline(&mut self.recovery_phrase_input)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .hint_text("Kelimeleri boşlukla ayırın")
                .margin(Margin::symmetric(12, 9)),
        );
        let _ = input(
            ui,
            "Yeni ana parola (en az 8 karakter)",
            &mut self.password_input,
            true,
        );
        let confirm = input(
            ui,
            "Yeni ana parola, tekrar",
            &mut self.password_confirm,
            true,
        );
        if let Some(ref err) = self.form_error {
            error_text(ui, err);
        }
        ui.add_space(6.0);
        let enter = confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        let label = if busy {
            "Kurtarılıyor…"
        } else {
            "Kurtar ve parolayı değiştir"
        };
        if (button(ui, label, Kind::Primary, true).clicked() || enter) && !busy {
            self.start_recovery_unlock();
        }
    }

    fn render_create_form(&mut self, ui: &mut egui::Ui) {
        let busy = matches!(self.vault_op_rx, Some((VaultOpKind::Init, _)));
        let _ = input(ui, "Kasa adı", &mut self.label_input, false);
        let _ = input(
            ui,
            "Ana parola (en az 8 karakter)",
            &mut self.password_input,
            true,
        );
        let confirm = input(ui, "Ana parola, tekrar", &mut self.password_confirm, true);
        if let Some(ref err) = self.form_error {
            error_text(ui, err);
        }
        ui.add_space(6.0);
        let enter = confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        let label = if busy {
            "Oluşturuluyor…"
        } else {
            "Kasayı oluştur"
        };
        if (button(ui, label, Kind::Primary, true).clicked() || enter) && !busy {
            self.start_init();
        }
        ui.add_space(4.0);
        if button(ui, "Elimde .p2k yedeği var", Kind::Quiet, false).clicked() {
            self.open_tab(NavTab::Settings);
        }
    }

    fn render_open_vault(&mut self, ui: &mut egui::Ui) {
        let Some(ref sess) = self.session else {
            return;
        };
        let ready = sess.uhid_running.load(Ordering::SeqCst);
        let denied = sess.uhid_error.try_lock().is_ok_and(|e| e.is_some());
        let facts = [
            ("Kasa", sess.label.clone()),
            ("Konum", sess.usb_root.display().to_string()),
            ("Passkey", sess.credentials().len().to_string()),
            (
                "PIN",
                if sess.has_pin() {
                    "Ayarlı"
                } else {
                    "Ayarlı değil"
                }
                .to_owned(),
            ),
            (
                "Otomatik kilit",
                match sess.auto_lock_secs() {
                    0 => "Kapalı".to_owned(),
                    s if s % 60 == 0 => format!("{} dakika", s / 60),
                    s => format!("{s} saniye"),
                },
            ),
        ];

        if ready {
            page_title(
                ui,
                "Güvenlik anahtarınız hazır",
                "Tarayıcınız bunu bir USB güvenlik anahtarı olarak görür. \
                 Pencereyi kapatabilirsiniz; onay gerektiğinde geri açılır.",
            );
        } else {
            page_title(
                ui,
                "Kasa açık, tarayıcı erişimi yok",
                "Sanal güvenlik anahtarı için /dev/uhid izni gerekiyor.",
            );
        }

        if denied {
            let busy = self.uhid_setup_rx.is_some();
            let label = if busy {
                "Yetki bekleniyor…"
            } else {
                "Tarayıcı erişimini etkinleştir"
            };
            if button(ui, label, Kind::Primary, true).clicked() && !busy {
                self.system_error = None;
                self.uhid_setup_rx = Some(spawn_pkexec_uhid_setup(Waker));
            }
            if let Some(ref err) = self.system_error {
                error_text(ui, err);
            }
            ui.add_space(12.0);
        }

        for (key, value) in facts {
            divider(ui);
            ui.horizontal(|ui| {
                ui.label(body(key));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add(egui::Label::new(title(value, 13.0)).truncate());
                });
            });
        }
        divider(ui);
        ui.add_space(16.0);

        let mut lock = false;
        let mut eject = false;
        ui.horizontal(|ui| {
            if button(ui, "Passkey'leri gör", Kind::Primary, false).clicked() {
                self.active_tab = NavTab::Passkeys;
            }
            lock = button(ui, "Kilitle", Kind::Secondary, false).clicked();
            eject = button(ui, "Güvenli çıkar", Kind::Secondary, false)
                .on_hover_text("Kilitler ve belleği güvenle ayırır")
                .clicked();
        });
        if eject {
            self.lock_and_eject_usb();
        } else if lock {
            self.lock_active_session();
        }
    }

    // ---- Passkeys ----

    fn render_passkeys_tab(&mut self, ui: &mut egui::Ui) {
        let Some(ref sess) = self.session else {
            page_title(
                ui,
                "Kasa kilitli",
                "Passkey'leri görmek için kasanın kilidini açın.",
            );
            if button(ui, "Kasaya git", Kind::Primary, false).clicked() {
                self.open_tab(NavTab::Vault);
            }
            return;
        };
        let all = sess.credentials();
        let total = all.len();
        let op_error = sess.op_error.try_lock().ok().and_then(|e| e.clone());

        page_title(ui, "Passkey'ler", "");
        if let Some(err) = op_error {
            error_text(ui, &err);
            ui.add_space(8.0);
        }
        if total == 0 {
            ui.add(
                egui::Label::new(body(
                    "Henüz kayıt yok. Bir sitenin güvenlik ayarlarından \
                     “passkey ekle” dediğinizde burada görünür.",
                ))
                .wrap(),
            );
            return;
        }

        let search = field(
            ui,
            "passkey-search",
            &mut self.search_query,
            "Site, hesap ya da not ara (Ctrl+F)",
            false,
        );
        if std::mem::take(&mut self.focus_search_next) {
            search.request_focus();
        }
        ui.horizontal(|ui| {
            ui.label(small(format!("{total} kayıt")));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let show = match self.account_display {
                    AccountDisplayMode::Masked => "Hesapları göster",
                    AccountDisplayMode::Visible => "Hesapları gizle",
                };
                if button(ui, show, Kind::Quiet, false).clicked() {
                    self.account_display = match self.account_display {
                        AccountDisplayMode::Masked => AccountDisplayMode::Visible,
                        AccountDisplayMode::Visible => AccountDisplayMode::Masked,
                    };
                }
                let sort = match self.passkey_sort {
                    PasskeySort::Site => "Siteye göre",
                    PasskeySort::Recent => "Son kullanıma göre",
                };
                if button(ui, sort, Kind::Quiet, false).clicked() {
                    self.passkey_sort = match self.passkey_sort {
                        PasskeySort::Site => PasskeySort::Recent,
                        PasskeySort::Recent => PasskeySort::Site,
                    };
                }
            });
        });
        ui.add_space(4.0);

        let filtered = filter_and_sort_creds(all, &self.search_query, self.passkey_sort);
        if filtered.is_empty() {
            ui.label(body("Aramayla eşleşen kayıt yok."));
            return;
        }
        for cred in &filtered {
            divider(ui);
            self.render_credential(ui, cred);
        }
        divider(ui);
    }

    fn render_credential(&mut self, ui: &mut egui::Ui, cred: &CredentialSummary) {
        let confirming = self.pending_delete_id.as_deref() == Some(cred.id_hex.as_str());
        let editing = self
            .editing_cred
            .as_ref()
            .is_some_and(|e| e.id_hex == cred.id_hex);
        let account = match (cred.user_name.as_deref(), self.account_display) {
            (Some(u), AccountDisplayMode::Masked) if !u.is_empty() => mask_account(u),
            (Some(u), AccountDisplayMode::Visible) if !u.is_empty() => u.to_owned(),
            _ => "Hesap adı yok".to_owned(),
        };
        let used = match cred.last_used_at_unix {
            Some(ts) => format!("Son kullanım {}", format_unix_date(ts)),
            None => format!("Eklendi {}", format_unix_date(cred.created_at_unix)),
        };

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            monogram(ui, &cred.rp_id);
            ui.add_space(4.0);
            let text_width = (ui.available_width() - 170.0).max(120.0);
            ui.vertical(|ui| {
                ui.set_width(text_width);
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(egui::Label::new(title(&cred.rp_id, 14.0)).truncate());
                ui.add(egui::Label::new(body(account)).truncate());
                let mut meta = used;
                if let Some(note) = cred.note.as_deref().filter(|n| !n.is_empty()) {
                    meta = format!("{note} · {meta}");
                }
                ui.add(egui::Label::new(small(meta)).truncate())
                    .on_hover_text(format!(
                        "{}{} · {} imza · kimlik {}…",
                        cred.algorithm.label(),
                        if cred.discoverable {
                            " · keşfedilebilir"
                        } else {
                            ""
                        },
                        cred.sign_count,
                        &cred.id_hex[..cred.id_hex.len().min(10)],
                    ));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if confirming {
                    if button(ui, "Sil", Kind::Danger, false).clicked() {
                        self.pending_delete_id = None;
                        if let Some(ref sess) = self.session {
                            sess.spawn_remove_credential(cred.id_hex.clone(), Waker);
                        }
                    }
                    if button(ui, "Vazgeç", Kind::Quiet, false).clicked() {
                        self.pending_delete_id = None;
                    }
                } else {
                    if button(ui, "Sil", Kind::Quiet, false).clicked() {
                        self.pending_delete_id = Some(cred.id_hex.clone());
                        self.editing_cred = None;
                    }
                    let label = if editing { "Kapat" } else { "Düzenle" };
                    if button(ui, label, Kind::Quiet, false).clicked() {
                        self.pending_delete_id = None;
                        self.editing_cred = (!editing).then(|| PasskeyEditDraft {
                            id_hex: cred.id_hex.clone(),
                            user_name: cred.user_name.clone().unwrap_or_default(),
                            note: cred.note.clone().unwrap_or_default(),
                        });
                    }
                }
            });
        });
        if confirming {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Bu siteye bu anahtarla giriş yapamazsınız. Şifreli bir kopyası \
                         bellekte .pass2key/history içinde kalır.",
                    )
                    .size(12.0)
                    .color(pal().danger),
                )
                .wrap(),
            );
        }
        if editing {
            self.render_edit_form(ui);
        }
        ui.add_space(8.0);
    }

    fn render_edit_form(&mut self, ui: &mut egui::Ui) {
        let Some(draft) = self.editing_cred.as_mut() else {
            return;
        };
        let mut save = false;
        let mut cancel = false;
        ui.add_space(6.0);
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let _ = input(ui, "Hesap ya da e-posta", &mut draft.user_name, false);
            let note = input(ui, "Not (şifreli saklanır)", &mut draft.note, false);
            let enter = note.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.horizontal(|ui| {
                save = button(ui, "Kaydet", Kind::Primary, false).clicked() || enter;
                cancel = button(ui, "Vazgeç", Kind::Quiet, false).clicked();
            });
        });
        if save
            && let Some(edit) = self.editing_cred.take()
            && let Some(ref sess) = self.session
        {
            sess.spawn_update_credential_metadata(
                edit.id_hex,
                Some(edit.user_name),
                Some(edit.note),
                Waker,
            );
        } else if cancel {
            self.editing_cred = None;
        }
    }

    // ---- Settings ----

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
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
            light_theme: self.prefs.light_theme,
            uhid_setting_up: self.uhid_setup_rx.is_some(),
            restore_busy: matches!(self.vault_op_rx, Some((VaultOpKind::Restore, _))),
            system_error: self.system_error.as_deref(),
            restore_error: self.restore_error.as_deref(),
        };

        let Some(action) = self.settings.render_settings_page(ui, &sctx) else {
            return;
        };
        match action {
            SettingsAction::GoToVault => self.open_tab(NavTab::Vault),
            SettingsAction::StartRestore {
                backup_file,
                password,
            } => self.start_restore(backup_file, password),
            SettingsAction::SetTheme(light) => self.toggle_theme(&ui.ctx().clone(), light),
            SettingsAction::ToggleKeepInBackground(enabled) => {
                self.prefs.keep_running_in_background = enabled;
                self.prefs.save_async();
            }
            SettingsAction::QuitApp => self.quit_requested = true,
            SettingsAction::ToggleDaemon(enable) if self.daemon_toggle_rx.is_none() => {
                self.daemon_toggle_rx =
                    Some(crate::backend::spawn_toggle_autostart_daemon(enable, Waker));
            }
            SettingsAction::SetupUhid if self.uhid_setup_rx.is_none() => {
                self.system_error = None;
                self.uhid_setup_rx = Some(spawn_pkexec_uhid_setup(Waker));
            }
            SettingsAction::RefreshDiagnostics => self.trigger_host_checks(),
            SettingsAction::ToggleDaemon(_) | SettingsAction::SetupUhid => {}
        }
    }

    // ---- Approval dialog ----

    fn render_consent_modal(&mut self, ctx: &egui::Context) {
        let Some(ref mut pending) = self.active_consent else {
            return;
        };
        let p = pal();
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("consent-scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, CornerRadius::ZERO, p.bg.gamma_multiply(0.9));
            });

        let multi = pending.request.candidates.len() > 1;
        let is_reset = pending.request.operation == ConsentOperation::Reset;
        let (enter, escape) =
            ctx.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
        let mut decision = if enter && !is_reset {
            Some(approve_decision(multi, pending.selected_candidate))
        } else if escape {
            Some(ConsentDecision::Denied)
        } else {
            None
        };

        egui::Window::new("consent")
            .order(egui::Order::Foreground)
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .stroke(Stroke::new(
                        1.0_f32,
                        if is_reset { p.danger } else { p.line_strong },
                    ))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.set_width(360.0);
                if let Some(d) = consent_body(ui, pending) {
                    decision = Some(d);
                }
            });

        if let Some(d) = decision
            && let Some(done) = self.active_consent.take()
        {
            done.resolved.store(true, Ordering::SeqCst);
            let _ = done.reply.send(d);
        }
    }
}

fn consent_body(ui: &mut egui::Ui, pending: &mut PendingConsent) -> Option<ConsentDecision> {
    let (heading, approve, deny) = match pending.request.operation {
        ConsentOperation::MakeCredential => ("Yeni passkey eklensin mi?", "Ekle", "Ekleme"),
        ConsentOperation::GetAssertion => ("Passkey ile giriş yapılsın mı?", "Onayla", "Reddet"),
        ConsentOperation::ExcludeListCheck => ("Passkey kontrolü", "Onayla", "Reddet"),
        ConsentOperation::Selection => ("Bu anahtar kullanılsın mı?", "Onayla", "Reddet"),
        ConsentOperation::Reset => (
            "Tüm passkey'ler ve PIN silinsin mi?",
            "Hepsini sil",
            "Vazgeç",
        ),
    };
    let is_reset = pending.request.operation == ConsentOperation::Reset;
    let multi = pending.request.candidates.len() > 1;
    let remaining = 60u64.saturating_sub(pending.received_at.elapsed().as_secs());

    ui.add(egui::Label::new(title(heading, 18.0)).wrap());
    ui.add(egui::Label::new(title(&pending.request.rp_id, 14.0)).truncate());
    if multi {
        ui.add_space(4.0);
        for cand in &pending.request.candidates {
            let name = cand
                .user_name
                .as_deref()
                .or(cand.user_display_name.as_deref())
                .unwrap_or("Adsız hesap");
            ui.radio_value(&mut pending.selected_candidate, cand.index, name);
        }
    } else if let Some(ref user) = pending.request.user_name {
        ui.add(egui::Label::new(body(user)).truncate());
    }
    ui.add_space(8.0);
    ui.label(small(format!("{remaining} saniye içinde yanıtlayın")));
    ui.add_space(8.0);

    let mut decision = None;
    ui.columns(2, |cols| {
        let kind = if is_reset {
            Kind::Danger
        } else {
            Kind::Primary
        };
        if button(&mut cols[1], approve, kind, true).clicked() {
            decision = Some(approve_decision(multi, pending.selected_candidate));
        }
        if button(&mut cols[0], deny, Kind::Secondary, true).clicked() {
            decision = Some(ConsentDecision::Denied);
        }
    });
    decision
}
