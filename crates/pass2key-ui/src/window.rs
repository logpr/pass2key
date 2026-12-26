//! Window lifecycle helpers. The window is disposable: closing it destroys it
//! while the process (vault session, UHID device, tray, IPC) keeps running.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use eframe::egui;

static CURRENT: Mutex<Option<egui::Context>> = Mutex::new(None);

/// Handle worker threads use to redraw whichever window currently exists.
#[derive(Debug, Clone, Copy, Default)]
pub struct Waker;

impl Waker {
    pub fn attach(ctx: &egui::Context) {
        if let Ok(mut slot) = CURRENT.lock() {
            *slot = Some(ctx.clone());
        }
    }

    pub fn detach() {
        if let Ok(mut slot) = CURRENT.lock() {
            *slot = None;
        }
    }

    /// No-op while the window is closed; the background loop polls instead.
    #[allow(clippy::unused_self)]
    pub fn request_repaint(self) {
        if let Ok(slot) = CURRENT.lock()
            && let Some(ctx) = slot.as_ref()
        {
            ctx.request_repaint();
        }
    }
}

fn hyprctl(args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("hyprctl")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

/// Hyprland 0.55+ with a Lua config takes Lua expressions; older setups take the
/// classic dispatcher syntax. Try Lua first and fall back.
fn dispatch(lua: &str, legacy: &[&str]) {
    let accepted = hyprctl(&["dispatch", lua]).is_some_and(|o| o.starts_with(b"ok"));
    if !accepted {
        let mut args = vec!["dispatch"];
        args.extend_from_slice(legacy);
        let _ = hyprctl(&args);
    }
}

fn own_window() -> Option<(String, bool)> {
    let out = hyprctl(&["-j", "clients"])?;
    let clients: serde_json::Value = serde_json::from_slice(&out).ok()?;
    let pid = u64::from(std::process::id());
    let win = clients
        .as_array()?
        .iter()
        .find(|c| c.get("pid").and_then(serde_json::Value::as_u64) == Some(pid))?;
    Some((
        format!("address:{}", win.get("address")?.as_str()?),
        win.get("floating")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    ))
}

fn with_own_window(action: impl FnOnce(&str, bool) + Send + 'static) {
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("pass2key-hypr".to_owned())
        .spawn(move || {
            for _ in 0..30 {
                if let Some((target, floating)) = own_window() {
                    action(&target, floating);
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });
}

/// Float and center a freshly opened window on Hyprland.
pub fn float_new_window() {
    with_own_window(|target, floating| {
        if !floating {
            dispatch(
                &format!("hl.dsp.window.float({{ action = \"on\", window = \"{target}\" }})"),
                &["setfloating", target],
            );
            dispatch(
                &format!("hl.dsp.window.center({{ window = \"{target}\" }})"),
                &["centerwindow"],
            );
        }
    });
}

/// Bring the open window to the user (Wayland clients cannot focus themselves).
pub fn focus_window() {
    with_own_window(|target, _| {
        dispatch(
            &format!("hl.dsp.focus({{ window = \"{target}\" }})"),
            &["focuswindow", target],
        );
    });
}
