//! `pass2key-ui`: a background FIDO2 authenticator with a window on demand.
//!
//! The process owns the unlocked vault, the virtual security key and the tray
//! icon. The window is created when the user asks for it and destroyed when it
//! is closed.

mod app;
mod backend;
mod desktop;
mod format;
mod theme;
mod vault_tools;
mod views;
mod window;

use std::sync::atomic::Ordering;
use std::time::Duration;

use eframe::{UserEvent, egui};
use pass2key_core::harden_process_memory;
use pass2key_ctap::ConsentDecision;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::platform::run_on_demand::EventLoopExtRunOnDemand as _;
use winit::window::WindowId;

use crate::app::Pass2KeyApp;
use crate::backend::{remove_ui_sock, send_desktop_notification, try_focus_existing_ui_instance};
use crate::window::Waker;

/// One window's lifetime, borrowing the long-lived application state.
struct Window<'a> {
    app: &'a mut Pass2KeyApp,
}

impl eframe::App for Window<'_> {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let app = &mut *self.app;
        app.poll_background_events();
        if std::mem::take(&mut app.want_window) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            window::focus_window();
        }
        app.handle_shortcuts(ctx);

        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
        if focused && app.session.is_none() {
            app.rescan_if_stale();
        }
        app.render(ctx);

        // A window opened only to ask for approval goes away once answered.
        let consent_done = app.opened_for_consent && app.active_consent.is_none();
        if app.quit_requested || consent_done {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if app.active_consent.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if focused {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

/// Turns the loop once and exits.
struct Flush;

impl ApplicationHandler<UserEvent> for Flush {
    fn resumed(&mut self, _: &ActiveEventLoop) {}
    fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        event_loop.exit();
    }
}

/// Show the window and block until it is closed.
///
/// The process owns the event loop (rather than `eframe::run_native`) because a
/// dropped window only disappears once the loop turns again.
fn run_window(
    app: &mut Pass2KeyApp,
    event_loop: &mut EventLoop<UserEvent>,
) -> Result<(), winit::error::EventLoopError> {
    // `vsync: false` keeps Mesa from blocking the main thread on withheld frame
    // callbacks while the window is hidden, which trips Hyprland's ANR dialog.
    let options = eframe::NativeOptions {
        vsync: false,
        viewport: egui::ViewportBuilder::default()
            .with_title("pass2key")
            .with_app_id("pass2key")
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    let mut native = eframe::create_native(
        "pass2key",
        options,
        Box::new(|cc| {
            theme::apply(&cc.egui_ctx, app.prefs.light_theme);
            Waker::attach(&cc.egui_ctx);
            window::float_new_window();
            Ok(Box::new(Window { app }))
        }),
        event_loop,
    );
    let result = event_loop.run_app_on_demand(&mut native);
    Waker::detach();
    drop(native);
    // One more turn delivers the window destruction to the compositor.
    let _ = event_loop.run_app_on_demand(&mut Flush);
    result
}

/// Wait without a window until something asks for one, or for quit.
/// Returns `false` when the process should exit.
fn run_in_background(app: &mut Pass2KeyApp) -> bool {
    loop {
        app.poll_background_events();
        if app.quit_requested {
            return false;
        }
        if std::mem::take(&mut app.want_window) {
            app.opened_for_consent = app.active_consent.is_some();
            return true;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

fn main() -> Result<(), winit::error::EventLoopError> {
    harden_process_memory();
    let start_hidden = std::env::args().any(|a| a == "--background");

    // A running instance (window closed or not) takes over.
    if !start_hidden && try_focus_existing_ui_instance() {
        return Ok(());
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let mut event_loop = EventLoop::<UserEvent>::with_user_event().build()?;
    let mut app = Pass2KeyApp::new();
    let mut outcome = Ok(());
    let mut show = !start_hidden;
    loop {
        if show {
            if let Err(err) = run_window(&mut app, &mut event_loop) {
                error!(error = %err, "could not open the pass2key window");
                if !app.prefs.keep_running_in_background || app.session.is_none() {
                    outcome = Err(err);
                    break;
                }
            }
            if app.quit_requested || !app.prefs.keep_running_in_background {
                break;
            }
            // Closing the window while a site is waiting counts as "no".
            if !app.opened_for_consent
                && let Some(pending) = app.active_consent.take()
            {
                pending.resolved.store(true, Ordering::SeqCst);
                let _ = pending.reply.send(ConsentDecision::Denied);
            }
            app.opened_for_consent = false;
            app.on_window_closed();
            info!("window closed; continuing in the background");
            if !std::mem::replace(&mut app.notified_background, true) {
                send_desktop_notification(
                    "pass2key arka planda çalışıyor",
                    "Tepsi simgesinden ya da uygulama menüsünden yeniden açabilirsiniz.",
                );
            }
        }
        if !run_in_background(&mut app) {
            break;
        }
        info!("reopening window");
        show = true;
    }

    app.lock_active_session_blocking();
    remove_ui_sock();
    outcome
}
