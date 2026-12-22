//! Desktop session integrations:
//!
//! On Linux (via pure-Rust `zbus`, zero `unsafe`):
//! 1. **System Tray (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`)**:
//!    - Embedded 24x24 ARGB32 icon pixmap fallback (works across Waybar, KDE, GNOME `AppIndicator`, Swaybar)
//!    - Left-click (`Activate`): restores & focuses `pass2key-ui`
//!    - Middle-click (`SecondaryActivate`): immediately locks & zeroizes the vault
//!    - Right-click (`com.canonical.dbusmenu` at `/MenuBar`): Pencereyi Aç / Kasayı Kilitle / Uygulamadan Çık
//! 2. **Session Lock & Sleep Guard (`systemd-logind` / `ScreenSaver`)**:
//!    - Automatically locks and zeroizes the vault on suspend (`PrepareForSleep`) or screen lock (`Lock`, `ActiveChanged`).
//!
//! On Windows and macOS, compiles as zero-cost no-op stubs.

#[cfg(not(target_os = "linux"))]
use std::sync::mpsc;

#[cfg(not(target_os = "linux"))]
use eframe::egui;

#[cfg(not(target_os = "linux"))]
use crate::backend::UiIpcCommand;

#[cfg(target_os = "linux")]
mod linux_desktop {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    use eframe::egui;
    use tracing::debug;
    use zbus::blocking::fdo::DBusProxy;
    use zbus::blocking::{Connection, MessageIterator, Proxy};
    use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
    use zbus::{MatchRule, interface};

    use crate::backend::{UiIpcCommand, restore_hyprland_window_blocking};

    /// Handle for updating the live `StatusNotifierItem` tooltip and lock state from the UI.
    #[derive(Clone, Default)]
    pub struct TrayHandle {
        tooltip: Arc<Mutex<String>>,
        unlocked: Arc<AtomicBool>,
    }

    impl TrayHandle {
        /// Update the tray tooltip subtitle and unlocked flag (non-blocking).
        pub fn set_status(&self, unlocked: bool, text: &str) {
            self.unlocked.store(unlocked, Ordering::SeqCst);
            if let Ok(mut guard) = self.tooltip.try_lock()
                && guard.as_str() != text
            {
                text.clone_into(&mut guard);
            }
        }
    }

    type SniPixmap = (i32, i32, Vec<u8>);
    type SniToolTip = (String, Vec<SniPixmap>, String, String);
    type DbusMenuLayout = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

    struct Pass2KeyTrayItem {
        cmd_tx: mpsc::Sender<UiIpcCommand>,
        repaint_ctx: egui::Context,
        tooltip: Arc<Mutex<String>>,
        pixmap: Vec<SniPixmap>,
    }

    #[interface(name = "org.kde.StatusNotifierItem")]
    #[allow(clippy::unused_self)]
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
        fn menu(&self) -> OwnedObjectPath {
            ObjectPath::try_from("/MenuBar")
                .expect("static valid D-Bus path")
                .into()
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

    struct Pass2KeyDbusMenu {
        cmd_tx: mpsc::Sender<UiIpcCommand>,
        repaint_ctx: egui::Context,
        unlocked: Arc<AtomicBool>,
    }

    fn menu_item(id: i32, props: Vec<(&str, OwnedValue)>) -> OwnedValue {
        let map: HashMap<String, OwnedValue> =
            props.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        let children: Vec<OwnedValue> = Vec::new();
        OwnedValue::try_from(Value::from(zbus::zvariant::Structure::from((
            id, map, children,
        ))))
        .expect("dbusmenu structure to OwnedValue")
    }

    fn owned_str(s: &str) -> OwnedValue {
        OwnedValue::try_from(Value::from(s)).expect("string to OwnedValue")
    }

    fn owned_bool(b: bool) -> OwnedValue {
        OwnedValue::from(b)
    }

    #[interface(name = "com.canonical.dbusmenu")]
    #[allow(clippy::unused_self)]
    impl Pass2KeyDbusMenu {
        #[zbus(property)]
        fn version(&self) -> u32 {
            3
        }

        #[zbus(property)]
        fn text_direction(&self) -> &'static str {
            "ltr"
        }

        #[zbus(property)]
        fn status(&self) -> &'static str {
            "normal"
        }

        #[zbus(property)]
        fn icon_theme_path(&self) -> Vec<String> {
            Vec::new()
        }

        fn get_layout(
            &self,
            parent_id: i32,
            recursion_depth: i32,
            property_names: Vec<String>,
        ) -> (u32, DbusMenuLayout) {
            let _ = (recursion_depth, property_names);
            let unlocked = self.unlocked.load(Ordering::SeqCst);
            let mut root_props = HashMap::new();
            root_props.insert("children-display".to_owned(), owned_str("submenu"));

            let children = if parent_id == 0 {
                vec![
                    menu_item(
                        1,
                        vec![
                            ("label", owned_str("Pencereyi Aç")),
                            ("enabled", owned_bool(true)),
                            ("visible", owned_bool(true)),
                        ],
                    ),
                    menu_item(
                        2,
                        vec![
                            ("label", owned_str("Kasayı Kilitle")),
                            ("enabled", owned_bool(unlocked)),
                            ("visible", owned_bool(true)),
                        ],
                    ),
                    menu_item(
                        3,
                        vec![
                            ("type", owned_str("separator")),
                            ("visible", owned_bool(true)),
                        ],
                    ),
                    menu_item(
                        4,
                        vec![
                            ("label", owned_str("Uygulamadan Çık")),
                            ("enabled", owned_bool(true)),
                            ("visible", owned_bool(true)),
                        ],
                    ),
                ]
            } else {
                Vec::new()
            };

            (1, (parent_id, root_props, children))
        }

        #[allow(clippy::needless_pass_by_value)]
        fn get_group_properties(
            &self,
            ids: Vec<i32>,
            property_names: Vec<String>,
        ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
            let _ = property_names;
            let unlocked = self.unlocked.load(Ordering::SeqCst);
            ids.into_iter()
                .map(|id| {
                    let mut props = HashMap::new();
                    match id {
                        1 => {
                            props.insert("label".to_owned(), owned_str("Pencereyi Aç"));
                            props.insert("enabled".to_owned(), owned_bool(true));
                        }
                        2 => {
                            props.insert("label".to_owned(), owned_str("Kasayı Kilitle"));
                            props.insert("enabled".to_owned(), owned_bool(unlocked));
                        }
                        3 => {
                            props.insert("type".to_owned(), owned_str("separator"));
                        }
                        4 => {
                            props.insert("label".to_owned(), owned_str("Uygulamadan Çık"));
                            props.insert("enabled".to_owned(), owned_bool(true));
                        }
                        _ => {}
                    }
                    (id, props)
                })
                .collect()
        }

        fn event(&self, id: i32, event_id: &str, data: Value<'_>, timestamp: u32) {
            let _ = (data, timestamp);
            if event_id != "clicked" {
                return;
            }
            match id {
                1 => {
                    restore_hyprland_window_blocking();
                    let _ = self.cmd_tx.send(UiIpcCommand::Show);
                    self.repaint_ctx.request_repaint();
                }
                2 => {
                    let _ = self.cmd_tx.send(UiIpcCommand::Lock);
                    self.repaint_ctx.request_repaint();
                }
                4 => {
                    let _ = self.cmd_tx.send(UiIpcCommand::Quit);
                    self.repaint_ctx.request_repaint();
                }
                _ => {}
            }
        }

        fn about_to_show(&self, id: i32) -> bool {
            let _ = id;
            true
        }
    }

    #[must_use]
    pub fn spawn_sni_tray(
        cmd_tx: mpsc::Sender<UiIpcCommand>,
        repaint_ctx: egui::Context,
    ) -> TrayHandle {
        let tooltip = Arc::new(Mutex::new("Kasa kilitli • Sol tık: Aç".to_owned()));
        let unlocked = Arc::new(AtomicBool::new(false));
        let handle = TrayHandle {
            tooltip: Arc::clone(&tooltip),
            unlocked: Arc::clone(&unlocked),
        };

        let _ = std::thread::Builder::new()
            .name("pass2key-sni-tray".to_owned())
            .spawn(move || {
                let Ok(conn) = Connection::session() else {
                    return;
                };
                let item = Pass2KeyTrayItem {
                    cmd_tx: cmd_tx.clone(),
                    repaint_ctx: repaint_ctx.clone(),
                    tooltip,
                    pixmap: vec![build_tray_icon_argb32()],
                };
                let menu = Pass2KeyDbusMenu {
                    cmd_tx,
                    repaint_ctx,
                    unlocked,
                };
                if conn
                    .object_server()
                    .at("/StatusNotifierItem", item)
                    .is_err()
                {
                    return;
                }
                let _ = conn.object_server().at("/MenuBar", menu);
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
                    let _ =
                        watcher.call_noreply("RegisterStatusNotifierItem", &(bus_name.as_str(),));
                    debug!(name = %bus_name, "registered pass2key SNI tray + dbusmenu");
                }
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            });

        handle
    }

    #[must_use]
    pub fn spawn_logind_lock_watcher(repaint_ctx: egui::Context) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();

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
                                    "Sistem uyku moduna geçti, kasa otomatik kilitlendi."
                                        .to_owned(),
                                );
                                ctx_sys.request_repaint();
                            }
                        }
                        "Lock" => {
                            let _ = tx_sys
                                .send("Oturum kilitlendi, kasa otomatik kilitlendi.".to_owned());
                            ctx_sys.request_repaint();
                        }
                        _ => {}
                    }
                }
            });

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
                        let _ = tx
                            .send("Ekran kilidi etkinleşti, kasa otomatik kilitlendi.".to_owned());
                        repaint_ctx.request_repaint();
                    }
                }
            });

        rx
    }

    fn build_tray_icon_argb32() -> SniPixmap {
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
                let dx = x.min(SIZE - 1 - x);
                let dy = y.min(SIZE - 1 - y);
                if dx + dy < 3 {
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
        for y in 5..=13usize {
            for x in 8..=16usize {
                let dx = x.abs_diff(12);
                let dy = y.abs_diff(9);
                if (6..=13).contains(&(dx * dx + dy * dy)) {
                    set_px(&mut data, x, y, 255, 0x3F, 0xB9, 0x50);
                }
            }
        }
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
}

#[cfg(target_os = "linux")]
pub use linux_desktop::{TrayHandle, spawn_logind_lock_watcher, spawn_sni_tray};

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Default)]
pub struct TrayHandle;

#[cfg(not(target_os = "linux"))]
impl TrayHandle {
    pub fn set_status(&self, _unlocked: bool, _text: &str) {}
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn spawn_sni_tray(
    _cmd_tx: mpsc::Sender<UiIpcCommand>,
    _repaint_ctx: egui::Context,
) -> TrayHandle {
    TrayHandle
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn spawn_logind_lock_watcher(_repaint_ctx: egui::Context) -> mpsc::Receiver<String> {
    let (_tx, rx) = mpsc::channel();
    rx
}
