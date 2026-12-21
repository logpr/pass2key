//! Linux desktop session integrations over pure-Rust D-Bus (`zbus`):
//!
//! 1. **System Tray (`org.kde.StatusNotifierItem`)**:
//!    Works across Waybar, KDE Plasma, GNOME (`AppIndicator`), and Swaybar
//!    with an embedded 24x24 ARGB32 icon pixmap fallback (no icon install required).
//!    - Left-click (`Activate`): restores & focuses `pass2key-ui`
//!    - Middle-click (`SecondaryActivate`): immediately locks & zeroizes the vault
//! 2. **Session Lock & Sleep Guard (`systemd-logind` / `ScreenSaver`)**:
//!    Automatically locks and zeroizes the unlocked vault whenever the host
//!    suspends (`PrepareForSleep(true)`) or locks the screen (`Lock`, `ActiveChanged(true)`).

use std::sync::{Arc, Mutex, mpsc};

use eframe::egui;
use tracing::debug;
use zbus::blocking::fdo::DBusProxy;
use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::{MatchRule, interface};

use crate::backend::{UiIpcCommand, restore_hyprland_window_blocking};

/// Handle for updating the live `StatusNotifierItem` tooltip from the UI.
#[derive(Clone, Default)]
pub struct TrayHandle {
    tooltip: Arc<Mutex<String>>,
}

impl TrayHandle {
    /// Update the tray tooltip subtitle text (non-blocking).
    pub fn set_status_text(&self, text: &str) {
        if let Ok(mut guard) = self.tooltip.try_lock()
            && guard.as_str() != text
        {
            text.clone_into(&mut guard);
        }
    }
}

struct Pass2KeyTrayItem {
    cmd_tx: mpsc::Sender<UiIpcCommand>,
    repaint_ctx: egui::Context,
    tooltip: Arc<Mutex<String>>,
    pixmap: Vec<(i32, i32, Vec<u8>)>,
}

type SniPixmap = (i32, i32, Vec<u8>);
type SniToolTip = (String, Vec<SniPixmap>, String, String);

#[interface(name = "org.kde.StatusNotifierItem")]
#[allow(clippy::unused_self, clippy::used_underscore_binding)]
impl Pass2KeyTrayItem {
    #[zbus(property)]
    fn category(&self) -> &'static str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &'static str {
        "pass2key"
    }

    #[zbus(property)]
    fn title(&self) -> &'static str {
        "pass2key"
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "Active"
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_name(&self) -> &'static str {
        "pass2key"
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<SniPixmap> {
        self.pixmap.clone()
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn tool_tip(&self) -> SniToolTip {
        let subtitle = self
            .tooltip
            .lock()
            .map_or_else(|_| "FIDO2 USB Kasa".to_owned(), |g| g.clone());
        (
            "pass2key".to_owned(),
            Vec::new(),
            "pass2key".to_owned(),
            subtitle,
        )
    }

    fn activate(&self, x: i32, y: i32) {
        let _ = (x, y);
        restore_hyprland_window_blocking();
        let _ = self.cmd_tx.send(UiIpcCommand::Show);
        self.repaint_ctx.request_repaint();
    }

    fn secondary_activate(&self, x: i32, y: i32) {
        let _ = (x, y);
        let _ = self.cmd_tx.send(UiIpcCommand::Lock);
        self.repaint_ctx.request_repaint();
    }

    fn context_menu(&self, x: i32, y: i32) {
        let _ = (x, y);
        restore_hyprland_window_blocking();
        let _ = self.cmd_tx.send(UiIpcCommand::Show);
        self.repaint_ctx.request_repaint();
    }

    fn scroll(&self, delta: i32, orientation: &str) {
        let _ = (delta, orientation);
    }
}

/// Spawn a background thread registering an `org.kde.StatusNotifierItem` system
/// tray icon on the session D-Bus. Fails silently if no tray watcher is present.
#[must_use]
pub fn spawn_sni_tray(
    cmd_tx: mpsc::Sender<UiIpcCommand>,
    repaint_ctx: egui::Context,
) -> TrayHandle {
    let tooltip = Arc::new(Mutex::new("Kasa kilitli • Sol tık: Aç".to_owned()));
    let handle = TrayHandle {
        tooltip: Arc::clone(&tooltip),
    };

    let _ = std::thread::Builder::new()
        .name("pass2key-sni-tray".to_owned())
        .spawn(move || {
            let Ok(conn) = Connection::session() else {
                return;
            };
            let item = Pass2KeyTrayItem {
                cmd_tx,
                repaint_ctx,
                tooltip,
                pixmap: vec![build_tray_icon_argb32()],
            };
            if conn
                .object_server()
                .at("/StatusNotifierItem", item)
                .is_err()
            {
                return;
            }
            let bus_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
            if conn.request_name(bus_name.as_str()).is_err() {
                return;
            }
            if let Ok(watcher) = Proxy::new(
                &conn,
                "org.kde.StatusNotifierWatcher",
                "/StatusNotifierWatcher",
                "org.kde.StatusNotifierWatcher",
            ) {
                let _ = watcher.call_noreply("RegisterStatusNotifierItem", &(bus_name.as_str(),));
                debug!(name = %bus_name, "registered pass2key SNI system tray icon");
            }
            // Keep the D-Bus connection alive for the lifetime of the UI process.
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        });

    handle
}

/// Spawn a background D-Bus watcher listening to `systemd-logind`
/// (`PrepareForSleep`, `Session.Lock`) and `org.freedesktop.ScreenSaver`
/// (`ActiveChanged`) so the vault locks and zeroizes immediately on suspend or screen lock.
#[must_use]
pub fn spawn_logind_lock_watcher(repaint_ctx: egui::Context) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();

    // System bus: systemd-logind PrepareForSleep & Session.Lock
    let tx_sys = tx.clone();
    let ctx_sys = repaint_ctx.clone();
    let _ = std::thread::Builder::new()
        .name("pass2key-logind-guard".to_owned())
        .spawn(move || {
            let Ok(conn) = Connection::system() else {
                return;
            };
            let Ok(dbus) = DBusProxy::new(&conn) else {
                return;
            };
            for rule_str in [
                "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
                "type='signal',interface='org.freedesktop.login1.Session',member='Lock'",
            ] {
                if let Ok(rule) = MatchRule::try_from(rule_str) {
                    let _ = dbus.add_match_rule(rule);
                }
            }
            for msg in MessageIterator::from(&conn).flatten() {
                let hdr = msg.header();
                let Some(member) = hdr.member() else {
                    continue;
                };
                match member.as_str() {
                    "PrepareForSleep" => {
                        if msg.body().deserialize::<bool>().unwrap_or(false) {
                            let _ = tx_sys.send(
                                "Sistem uyku moduna geçti, kasa otomatik kilitlendi.".to_owned(),
                            );
                            ctx_sys.request_repaint();
                        }
                    }
                    "Lock" => {
                        let _ =
                            tx_sys.send("Oturum kilitlendi, kasa otomatik kilitlendi.".to_owned());
                        ctx_sys.request_repaint();
                    }
                    _ => {}
                }
            }
        });

    // Session bus: org.freedesktop.ScreenSaver ActiveChanged(true)
    let _ = std::thread::Builder::new()
        .name("pass2key-screensaver-guard".to_owned())
        .spawn(move || {
            let Ok(conn) = Connection::session() else {
                return;
            };
            let Ok(dbus) = DBusProxy::new(&conn) else {
                return;
            };
            if let Ok(rule) = MatchRule::try_from(
                "type='signal',interface='org.freedesktop.ScreenSaver',member='ActiveChanged'",
            ) {
                let _ = dbus.add_match_rule(rule);
            }
            for msg in MessageIterator::from(&conn).flatten() {
                if msg
                    .header()
                    .member()
                    .is_some_and(|m| m.as_str() == "ActiveChanged")
                    && msg.body().deserialize::<bool>().unwrap_or(false)
                {
                    let _ =
                        tx.send("Ekran kilidi etkinleşti, kasa otomatik kilitlendi.".to_owned());
                    repaint_ctx.request_repaint();
                }
            }
        });

    rx
}

/// Generate a crisp 24x24 big-endian ARGB32 tray icon (`#010101` badge + `#3FB950` key glyph)
/// per the `StatusNotifierItem` `IconPixmap` specification.
fn build_tray_icon_argb32() -> (i32, i32, Vec<u8>) {
    const SIZE: usize = 24;
    let mut data = vec![0u8; SIZE * SIZE * 4];

    let set_px = |buf: &mut [u8], x: usize, y: usize, a: u8, r: u8, g: u8, b: u8| {
        if x < SIZE && y < SIZE {
            let off = (y * SIZE + x) * 4;
            buf[off] = a;
            buf[off + 1] = r;
            buf[off + 2] = g;
            buf[off + 3] = b;
        }
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            // Rounded square background (#010101) with GitHub green border (#238636).
            let dx = x.min(SIZE - 1 - x);
            let dy = y.min(SIZE - 1 - y);
            let corner_cut = dx + dy < 3;
            if corner_cut {
                continue;
            }
            let border = x <= 1 || x >= SIZE - 2 || y <= 1 || y >= SIZE - 2 || dx + dy == 3;
            if border {
                set_px(&mut data, x, y, 255, 0x23, 0x86, 0x36);
            } else {
                set_px(&mut data, x, y, 255, 0x05, 0x08, 0x06);
            }
        }
    }

    // Draw bright green (#3FB950) key head ring centered around (12, 9) radius ~3.5
    for y in 5..=13usize {
        for x in 8..=16usize {
            let dx = x.abs_diff(12);
            let dy = y.abs_diff(9);
            let d2 = dx * dx + dy * dy;
            if (6..=13).contains(&d2) {
                set_px(&mut data, x, y, 255, 0x3F, 0xB9, 0x50);
            }
        }
    }
    // Draw key shaft (x=11..=12, y=13..=19) and two teeth (y=16, y=19)
    for y in 13..=19usize {
        set_px(&mut data, 11, y, 255, 0x3F, 0xB9, 0x50);
        set_px(&mut data, 12, y, 255, 0x3F, 0xB9, 0x50);
    }
    for x in 13..=15usize {
        set_px(&mut data, x, 16, 255, 0x3F, 0xB9, 0x50);
        set_px(&mut data, x, 19, 255, 0x3F, 0xB9, 0x50);
    }

    (24, 24, data)
}
