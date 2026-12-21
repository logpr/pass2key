//! Minimalist `#010101` OLED theme with GitHub Green primary accents and
//! `Noto Sans Mono` typography for `pass2key-ui`.

use std::fs;
use std::sync::Arc;

use egui::{
    Align, Color32, CornerRadius, Direction, FontData, FontDefinitions, FontFamily, Frame, Layout,
    Margin, RichText, Stroke, Style, TextEdit, Ui, Vec2, Visuals,
};

/// True OLED black primary canvas (`#010101`).
pub const BG_BASE: Color32 = Color32::from_rgb(1, 1, 1);
/// Subtle top/bottom hairline chrome (`#050506`).
pub const BG_CHROME: Color32 = Color32::from_rgb(5, 5, 6);
/// Surface card (`#090A0C`).
pub const BG_CARD: Color32 = Color32::from_rgb(9, 10, 12);
/// Input field recessed background (`#040506`).
pub const BG_INPUT: Color32 = Color32::from_rgb(4, 5, 6);
/// Subtle interactive surface (`#111317`).
pub const BG_ELEVATED: Color32 = Color32::from_rgb(17, 19, 23);
/// Subtle 1px border (`#1A1D22`).
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(26, 29, 34);
/// Stronger border (`#282D35`).
pub const BORDER_STRONG: Color32 = Color32::from_rgb(40, 45, 53);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(240, 246, 252);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(139, 148, 158);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(86, 94, 104);

/// GitHub primary green (`#238636`).
pub const GH_GREEN: Color32 = Color32::from_rgb(35, 134, 54);
/// GitHub primary green hover (`#2EA043`).
pub const GH_GREEN_HOVER: Color32 = Color32::from_rgb(46, 160, 67);
/// GitHub bright emerald highlight (`#3FB950`).
pub const GH_GREEN_BRIGHT: Color32 = Color32::from_rgb(63, 185, 80);

/// GitHub attention amber (`#D29922`).
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(210, 153, 34);
/// GitHub danger red (`#F85149`).
pub const ACCENT_RED: Color32 = Color32::from_rgb(248, 81, 73);
/// GitHub danger fill (`#DA3633`).
pub const DANGER_FILL: Color32 = Color32::from_rgb(218, 54, 51);

/// Load `Noto Sans Mono` (falling back to `JetBrainsMono` or built-in `Hack`)
/// as the primary font across the entire application.
pub fn configure_mono_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let candidates = [
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Medium.ttf",
        "/usr/share/fonts/TTF/JetBrainsMonoNerdFont-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    ];

    if let Some(bytes) = candidates.iter().find_map(|p| fs::read(p).ok()) {
        fonts.font_data.insert(
            "mono_sans".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
            fam.insert(0, "mono_sans".to_owned());
        }
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
            fam.insert(0, "mono_sans".to_owned());
        }
    } else if let Some(mono_list) = fonts.families.get(&FontFamily::Monospace).cloned() {
        // Fallback: use built-in Hack monospace for proportional text too.
        fonts.families.insert(FontFamily::Proportional, mono_list);
    }

    ctx.set_fonts(fonts);
}

/// Apply the `#010101` OLED + GitHub Green theme globally.
pub fn apply_theme(ctx: &egui::Context) {
    configure_mono_fonts(ctx);

    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_BASE;
    visuals.panel_fill = BG_BASE;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_CHROME;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.hyperlink_color = GH_GREEN_BRIGHT;

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(24, 28, 34);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(24, 28, 34);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, GH_GREEN_HOVER);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(35, 134, 54, 48);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, GH_GREEN_BRIGHT);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(35, 134, 54, 60);
    visuals.selection.stroke = Stroke::new(1.0_f32, GH_GREEN_BRIGHT);

    let mut style = Style {
        visuals,
        ..Style::default()
    };
    style.spacing.item_spacing = Vec2::new(8.0, 10.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    ctx.set_style(style);
}

/// Minimalist OLED card container.
pub fn surface_card() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(22))
}

/// Highlighted card with accent border.
pub fn accent_card(accent: Color32) -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.2_f32, accent))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(22))
}

/// Crisp, compact rectangular badge (never balloons into a circle or stretches full width).
pub fn badge(ui: &mut Ui, label: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 120);
    ui.scope(|ui| {
        ui.set_max_width(ui.available_width());
        Frame::new()
            .fill(bg)
            .stroke(Stroke::new(1.0_f32, border))
            .corner_radius(CornerRadius::same(5))
            .inner_margin(Margin::symmetric(8, 3))
            .show(ui, |ui| {
                ui.add(egui::Label::new(
                    RichText::new(label).size(10.5).strong().color(color),
                ));
            });
    });
}

/// Horizontally centered compact badge for centered hero cards.
pub fn centered_badge(ui: &mut Ui, label: &str, color: Color32) {
    let char_count = u16::try_from(label.chars().count()).unwrap_or(u16::MAX);
    let text_w = f32::from(char_count) * 6.8 + 18.0;
    let pad = ((ui.available_width() - text_w) * 0.5).max(0.0);
    ui.horizontal(|ui| {
        ui.add_space(pad);
        badge(ui, label, color);
    });
}

/// Vertically centered, generously padded single-line input box.
pub fn styled_input(ui: &mut Ui, value: &mut String, hint: &str, password: bool) -> egui::Response {
    let id = ui.make_persistent_id(hint);
    let focused = ui.memory(|m| m.has_focus(id));
    let stroke_color = if focused {
        GH_GREEN_HOVER
    } else {
        BORDER_SUBTLE
    };

    let mut inner_resp: Option<egui::Response> = None;
    Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, stroke_color))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let edit = TextEdit::singleline(value)
                .id(id)
                .frame(false)
                .password(password)
                .hint_text(RichText::new(hint).size(12.5).color(TEXT_MUTED))
                .font(egui::FontId::proportional(13.0))
                .desired_width(f32::INFINITY);
            inner_resp = Some(ui.add(edit));
        });
    inner_resp.expect("input rendered")
}

/// Centered-text GitHub Green primary button (`#238636`).
pub fn primary_button(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let w = if width > 0.0 {
        width
    } else {
        ui.available_width()
    };
    ui.allocate_ui_with_layout(
        Vec2::new(w, 40.0),
        Layout::centered_and_justified(Direction::LeftToRight),
        |ui| {
            let btn = egui::Button::new(
                RichText::new(text)
                    .size(13.0)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(GH_GREEN)
            .stroke(Stroke::new(1.0_f32, GH_GREEN_HOVER))
            .corner_radius(CornerRadius::same(8));
            ui.add(btn)
        },
    )
    .inner
}

/// Centered-text outline secondary button matching primary/danger height (`40px`).
pub fn secondary_button(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let w = if width > 0.0 {
        width
    } else {
        ui.available_width()
    };
    ui.allocate_ui_with_layout(
        Vec2::new(w, 40.0),
        Layout::centered_and_justified(Direction::LeftToRight),
        |ui| {
            let btn =
                egui::Button::new(RichText::new(text).size(13.0).strong().color(TEXT_PRIMARY))
                    .fill(BG_ELEVATED)
                    .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                    .corner_radius(CornerRadius::same(8));
            ui.add(btn)
        },
    )
    .inner
}

/// Compact outline button (`32px`) for toolbars and settings rows.
pub fn ghost_button(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let h = 32.0;
    if width > 0.0 {
        ui.allocate_ui_with_layout(
            Vec2::new(width, h),
            Layout::centered_and_justified(Direction::LeftToRight),
            |ui| {
                let btn =
                    egui::Button::new(RichText::new(text).size(12.0).strong().color(TEXT_PRIMARY))
                        .fill(BG_ELEVATED)
                        .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                        .corner_radius(CornerRadius::same(7));
                ui.add(btn)
            },
        )
        .inner
    } else {
        let btn = egui::Button::new(RichText::new(text).size(12.0).strong().color(TEXT_PRIMARY))
            .fill(BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(0.0, h));
        ui.add(btn)
    }
}

/// Subtle 1px horizontal divider inside cards.
pub fn hairline_divider(ui: &mut Ui) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, Color32::from_rgb(22, 25, 30));
}

/// Crisp uppercase section heading for structured pages.
pub fn section_heading(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(10.5).strong().color(TEXT_MUTED));
    ui.add_space(4.0);
}

/// Centered-text danger button.
pub fn danger_button(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let w = if width > 0.0 {
        width
    } else {
        ui.available_width()
    };
    ui.allocate_ui_with_layout(
        Vec2::new(w, 40.0),
        Layout::centered_and_justified(Direction::LeftToRight),
        |ui| {
            let btn = egui::Button::new(
                RichText::new(text)
                    .size(13.0)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(DANGER_FILL)
            .stroke(Stroke::new(1.0_f32, ACCENT_RED))
            .corner_radius(CornerRadius::same(8));
            ui.add(btn)
        },
    )
    .inner
}

/// Monogram avatar for a Relying Party domain.
pub fn draw_rp_avatar(ui: &mut Ui, rp_id: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(8),
        Color32::from_rgba_unmultiplied(35, 134, 54, 24),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(46, 160, 67, 110)),
        egui::StrokeKind::Inside,
    );
    let initial = rp_id
        .chars()
        .next()
        .map_or('?', |ch| ch.to_ascii_uppercase());
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        egui::FontId::proportional(15.0),
        GH_GREEN_BRIGHT,
    );
}

/// Helper to horizontally center a fixed-max-width content column.
pub fn centered_column(ui: &mut Ui, max_width: f32, add_contents: impl FnOnce(&mut Ui)) {
    let avail = ui.available_width();
    let col_w = avail.min(max_width);
    let side_pad = ((avail - col_w) * 0.5).max(0.0);
    ui.horizontal(|ui| {
        ui.add_space(side_pad);
        ui.allocate_ui_with_layout(
            Vec2::new(col_w, 0.0),
            Layout::top_down(Align::Min),
            add_contents,
        );
    });
}
