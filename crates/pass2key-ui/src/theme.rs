//! Monochrome theme: `#010101` dark, `#ffffff` light. Color is reserved for
//! status and destructive actions.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use egui::{
    Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Layout,
    Margin, Response, RichText, Sense, Stroke, TextEdit, TextStyle, Ui, Vec2, Visuals,
};

#[derive(Debug)]
pub struct Palette {
    pub bg: Color32,
    pub surface: Color32,
    pub hover: Color32,
    pub line: Color32,
    pub line_strong: Color32,
    pub text: Color32,
    pub text_2: Color32,
    pub text_3: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub danger: Color32,
}

const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x01, 0x01, 0x01),
    surface: Color32::from_rgb(0x0C, 0x0C, 0x0C),
    hover: Color32::from_rgb(0x17, 0x17, 0x17),
    line: Color32::from_rgb(0x1E, 0x1E, 0x1E),
    line_strong: Color32::from_rgb(0x33, 0x33, 0x33),
    text: Color32::from_rgb(0xF4, 0xF4, 0xF4),
    text_2: Color32::from_rgb(0xA8, 0xA8, 0xA8),
    text_3: Color32::from_rgb(0x7C, 0x7C, 0x7C),
    ok: Color32::from_rgb(0x4A, 0xDE, 0x80),
    warn: Color32::from_rgb(0xFB, 0xBF, 0x24),
    danger: Color32::from_rgb(0xF8, 0x71, 0x71),
};

const LIGHT: Palette = Palette {
    bg: Color32::WHITE,
    surface: Color32::from_rgb(0xF7, 0xF7, 0xF7),
    hover: Color32::from_rgb(0xEE, 0xEE, 0xEE),
    line: Color32::from_rgb(0xE7, 0xE7, 0xE7),
    line_strong: Color32::from_rgb(0xD2, 0xD2, 0xD2),
    text: Color32::from_rgb(0x0A, 0x0A, 0x0A),
    text_2: Color32::from_rgb(0x4D, 0x4D, 0x4D),
    text_3: Color32::from_rgb(0x6E, 0x6E, 0x6E),
    ok: Color32::from_rgb(0x15, 0x80, 0x3D),
    warn: Color32::from_rgb(0xA1, 0x4A, 0x07),
    danger: Color32::from_rgb(0xB9, 0x1C, 0x1C),
};

static IS_LIGHT: AtomicBool = AtomicBool::new(false);

pub fn pal() -> &'static Palette {
    if IS_LIGHT.load(Ordering::Relaxed) {
        &LIGHT
    } else {
        &DARK
    }
}

const MEDIUM: &str = "medium";

/// Family used for headings and button labels.
pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(MEDIUM.into()))
}

pub fn title(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(medium(size)).color(pal().text)
}

pub fn body(text: impl Into<String>) -> RichText {
    RichText::new(text).size(13.0).color(pal().text_2)
}

pub fn small(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.0).color(pal().text_3)
}

fn load_font(fonts: &mut FontDefinitions, name: &str, paths: &[&str]) -> bool {
    let Some(bytes) = paths.iter().find_map(|p| fs::read(p).ok()) else {
        return false;
    };
    fonts
        .font_data
        .insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
    true
}

fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Proportional].clone();

    let regular = load_font(
        &mut fonts,
        "ui",
        &[
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
        ],
    );
    let heavier = load_font(
        &mut fonts,
        MEDIUM,
        &[
            "/usr/share/fonts/noto/NotoSans-Medium.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Medium.ttf",
            "/usr/share/fonts/google-noto/NotoSans-Medium.ttf",
        ],
    );
    let mono = load_font(
        &mut fonts,
        "mono",
        &[
            "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        ],
    );

    if regular && let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        family.insert(0, "ui".to_owned());
    }
    if mono && let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
        family.insert(0, "mono".to_owned());
    }
    let mut medium_family = fallback;
    if regular {
        medium_family.insert(0, "ui".to_owned());
    }
    if heavier {
        medium_family.insert(0, MEDIUM.to_owned());
    }
    fonts
        .families
        .insert(FontFamily::Name(MEDIUM.into()), medium_family);
    ctx.set_fonts(fonts);
}

/// Install fonts and the chosen palette on a fresh window.
pub fn apply(ctx: &egui::Context, light: bool) {
    configure_fonts(ctx);
    set_light(ctx, light);
}

pub fn set_light(ctx: &egui::Context, light: bool) {
    IS_LIGHT.store(light, Ordering::Relaxed);
    let p = pal();
    let mut v = if light {
        Visuals::light()
    } else {
        Visuals::dark()
    };
    v.window_fill = p.bg;
    v.panel_fill = p.bg;
    v.extreme_bg_color = p.bg;
    v.faint_bg_color = p.surface;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = p.text;
    v.selection.bg_fill = p.line_strong;
    v.selection.stroke = Stroke::new(1.0_f32, p.text);
    v.window_stroke = Stroke::new(1.0_f32, p.line_strong);

    let radius = CornerRadius::same(8);
    for (w, fill, stroke) in [
        (&mut v.widgets.noninteractive, p.bg, p.line),
        (&mut v.widgets.inactive, p.surface, p.line),
        (&mut v.widgets.hovered, p.hover, p.line_strong),
        (&mut v.widgets.active, p.hover, p.text),
        (&mut v.widgets.open, p.hover, p.line_strong),
    ] {
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
        w.bg_stroke = Stroke::new(1.0_f32, stroke);
        w.fg_stroke = Stroke::new(1.0_f32, p.text);
        w.corner_radius = radius;
        w.expansion = 0.0;
    }

    ctx.set_theme(if light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    });
    ctx.all_styles_mut(|style| {
        style.visuals = v.clone();
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(14.0, 7.0);
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(13.0));
        style.text_styles.insert(TextStyle::Button, medium(13.0));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(11.5));
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Inverse fill: the one main action of a view.
    Primary,
    Secondary,
    Danger,
    /// Text only until hovered.
    Quiet,
}

fn mix(a: Color32, b: Color32, t: u16) -> Color32 {
    let ch = |x: u8, y: u8| {
        u8::try_from((u16::from(x) * (100 - t) + u16::from(y) * t) / 100).unwrap_or(x)
    };
    Color32::from_rgb(ch(a.r(), b.r()), ch(a.g(), b.g()), ch(a.b(), b.b()))
}

/// The application's only button. `wide` stretches it to the available width.
pub fn button(ui: &mut Ui, text: &str, kind: Kind, wide: bool) -> Response {
    let p = pal();
    let (fill, hover, ink, stroke, hover_stroke) = match kind {
        Kind::Primary => (p.text, mix(p.text, p.bg, 14), p.bg, p.text, p.text),
        Kind::Secondary => (p.bg, p.hover, p.text, p.line_strong, p.line_strong),
        Kind::Danger => (
            p.bg,
            mix(p.bg, p.danger, 12),
            p.danger,
            p.line_strong,
            p.danger,
        ),
        Kind::Quiet => (
            Color32::TRANSPARENT,
            p.hover,
            p.text_2,
            Color32::TRANSPARENT,
            Color32::TRANSPARENT,
        ),
    };
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.weak_bg_fill = fill;
        w.inactive.bg_stroke = Stroke::new(1.0_f32, stroke);
        w.hovered.weak_bg_fill = hover;
        w.hovered.bg_stroke = Stroke::new(1.0_f32, hover_stroke);
        w.active.weak_bg_fill = hover;
        // Keyboard focus ring.
        w.active.bg_stroke = Stroke::new(
            2.0_f32,
            if kind == Kind::Primary {
                p.text_3
            } else {
                p.text
            },
        );
        ui.visuals_mut().override_text_color = Some(ink);
        if wide {
            // Justified layout centers the label inside the stretched button.
            let size = Vec2::new(ui.available_width(), 38.0);
            let layout = Layout::centered_and_justified(egui::Direction::LeftToRight);
            ui.allocate_ui_with_layout(size, layout, |ui| ui.add(egui::Button::new(text)))
                .inner
        } else {
            ui.add(egui::Button::new(text).min_size(Vec2::new(0.0, 32.0)))
        }
    })
    .inner
}

/// Labelled single-line input.
pub fn input(ui: &mut Ui, label: &str, value: &mut String, password: bool) -> Response {
    ui.label(body(label));
    field(ui, (label, password), value, "", password)
}

/// Bare input box with an optional placeholder.
pub fn field(
    ui: &mut Ui,
    salt: impl std::hash::Hash,
    value: &mut String,
    hint: &str,
    password: bool,
) -> Response {
    let p = pal();
    let id = ui.make_persistent_id(salt);
    let focused = ui.memory(|m| m.has_focus(id));
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(
            1.0_f32,
            if focused { p.text } else { p.line_strong },
        ))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.add(
                TextEdit::singleline(value)
                    .id(id)
                    .frame(false)
                    .password(password)
                    .hint_text(RichText::new(hint).color(p.text_3))
                    .desired_width(f32::INFINITY),
            )
        })
        .inner
}

pub fn divider(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, pal().line);
}

/// A quietly filled area for forms and details revealed under a row.
pub fn panel() -> Frame {
    Frame::new()
        .fill(pal().surface)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
}

/// Title and description on the left, `controls_width` of controls on the right.
pub fn row(
    ui: &mut Ui,
    heading: &str,
    detail: &str,
    controls_width: f32,
    controls: impl FnOnce(&mut Ui),
) {
    ui.add_space(8.0);
    ui.horizontal_top(|ui| {
        let text_width = (ui.available_width() - controls_width - 16.0).max(160.0);
        ui.vertical(|ui| {
            ui.set_width(text_width);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(title(heading, 13.5));
            if !detail.is_empty() {
                ui.add(egui::Label::new(small(detail)).wrap());
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Min), controls);
    });
    ui.add_space(8.0);
}

/// Small filled circle used next to status text.
pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Neutral letter tile for a relying party.
pub fn monogram(ui: &mut Ui, name: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
    let p = pal();
    ui.painter()
        .rect_filled(rect, CornerRadius::same(9), p.hover);
    let initial = name.chars().next().map_or('?', |c| c.to_ascii_uppercase());
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        medium(15.0),
        p.text,
    );
}
