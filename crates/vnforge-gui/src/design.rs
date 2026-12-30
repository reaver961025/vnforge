//! Google Stitch design system tokens and theme application for `vnforge-gui`.
//!
//! Three approved themes matching the Stitch projects:
//! - [`AppTheme::Dark`] (`Obsidian`)
//! - [`AppTheme::Light`] (`Porcelain`)
//! - [`AppTheme::Sepia`] (`Parchment`)
//!
//! All controls, panels, cards, inputs, tabs, and badges follow strict 4px
//! border radius and 1px hairline borders.

use egui::{Color32, CornerRadius, Margin, RichText, Stroke};

/// Active visual theme (cycles Oscuro → Claro → Sepia).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AppTheme {
    #[default]
    Dark,
    Light,
    Sepia,
}

impl AppTheme {
    pub const ALL: [AppTheme; 3] = [AppTheme::Dark, AppTheme::Light, AppTheme::Sepia];

    pub fn label(self) -> &'static str {
        match self {
            AppTheme::Dark => "Modo Oscuro (Obsidian)",
            AppTheme::Light => "Modo Claro (Porcelain)",
            AppTheme::Sepia => "Modo Sepia (Parchment)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            AppTheme::Dark => "Oscuro",
            AppTheme::Light => "Claro",
            AppTheme::Sepia => "Sepia",
        }
    }

    pub fn next(self) -> Self {
        match self {
            AppTheme::Dark => AppTheme::Light,
            AppTheme::Light => AppTheme::Sepia,
            AppTheme::Sepia => AppTheme::Dark,
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, AppTheme::Dark)
    }

    pub fn tokens(self) -> ThemeTokens {
        match self {
            AppTheme::Dark => ThemeTokens {
                canvas: Color32::from_rgb(0x0D, 0x0F, 0x12),        // #0D0F12
                panel: Color32::from_rgb(0x14, 0x18, 0x1F),         // #14181F
                recessed: Color32::from_rgb(0x1A, 0x1C, 0x1F),      // #1A1C1F
                hover: Color32::from_rgb(0x1B, 0x20, 0x2A),         // #1B202A
                active_tint: Color32::from_rgba_unmultiplied(0xF5, 0x9E, 0x0B, 34),
                border: Color32::from_rgb(0x25, 0x2B, 0x36),        // #252B36
                text: Color32::from_rgb(0xE6, 0xEA, 0xF0),          // #E6EAF0
                text_muted: Color32::from_rgb(0x8B, 0x94, 0xA5),    // #8B94A5
                text_on_accent: Color32::from_rgb(0x11, 0x13, 0x17),
                accent: Color32::from_rgb(0xF5, 0x9E, 0x0B),        // #F59E0B
                accent_hover: Color32::from_rgb(0xF6, 0xA8, 0x24),  // #F6A824
                secondary: Color32::from_rgb(0x63, 0x66, 0xF1),     // #6366F1
                success: Color32::from_rgb(0x10, 0xB9, 0x81),       // #10B981
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),       // #F59E0B
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),        // #EF4444
            },
            AppTheme::Light => ThemeTokens {
                canvas: Color32::from_rgb(0xF8, 0xF9, 0xFB),        // #F8F9FB
                panel: Color32::from_rgb(0xFF, 0xFF, 0xFF),         // #FFFFFF
                recessed: Color32::from_rgb(0xF1, 0xF3, 0xF6),      // #F1F3F6
                hover: Color32::from_rgb(0xE9, 0xEC, 0xEF),         // #E9ECEF
                active_tint: Color32::from_rgb(0xFE, 0xF3, 0xC7),   // #FEF3C7
                border: Color32::from_rgb(0xE2, 0xE6, 0xEC),        // #E2E6EC
                text: Color32::from_rgb(0x11, 0x18, 0x27),          // #111827
                text_muted: Color32::from_rgb(0x5B, 0x64, 0x72),    // #5B6472
                text_on_accent: Color32::WHITE,
                accent: Color32::from_rgb(0xD9, 0x77, 0x06),        // #D97706
                accent_hover: Color32::from_rgb(0xB4, 0x53, 0x09),  // #B45309
                secondary: Color32::from_rgb(0x4F, 0x46, 0xE5),     // #4F46E5
                success: Color32::from_rgb(0x05, 0x96, 0x69),       // #059669
                warning: Color32::from_rgb(0xD9, 0x77, 0x06),       // #D97706
                danger: Color32::from_rgb(0xDC, 0x26, 0x26),        // #DC2626
            },
            AppTheme::Sepia => ThemeTokens {
                canvas: Color32::from_rgb(0xF4, 0xEF, 0xE6),        // #F4EFE6
                panel: Color32::from_rgb(0xFA, 0xF7, 0xF2),         // #FAF7F2
                recessed: Color32::from_rgb(0xED, 0xE6, 0xDA),      // #EDE6DA
                hover: Color32::from_rgb(0xE4, 0xDA, 0xC9),         // #E4DAC9
                active_tint: Color32::from_rgb(0xFD, 0xEB, 0xD0),   // #FDEBD0
                border: Color32::from_rgb(0xD6, 0xCB, 0xB8),        // #D6CBB8
                text: Color32::from_rgb(0x2C, 0x24, 0x1B),          // #2C241B
                text_muted: Color32::from_rgb(0x6E, 0x61, 0x52),    // #6E6152
                text_on_accent: Color32::from_rgb(0xFA, 0xF7, 0xF2),
                accent: Color32::from_rgb(0xB4, 0x53, 0x09),        // #B45309
                accent_hover: Color32::from_rgb(0x92, 0x40, 0x0E),  // #92400E
                secondary: Color32::from_rgb(0x43, 0x38, 0xCA),     // #4338CA
                success: Color32::from_rgb(0x15, 0x80, 0x3D),       // #15803D
                warning: Color32::from_rgb(0xB4, 0x53, 0x09),       // #B45309
                danger: Color32::from_rgb(0xB9, 0x1C, 0x1C),        // #B91C1C
            },
        }
    }
}

/// Resolved color tokens for the active Stitch theme.
#[derive(Clone, Copy, Debug)]
pub struct ThemeTokens {
    pub canvas: Color32,
    pub panel: Color32,
    pub recessed: Color32,
    pub hover: Color32,
    pub active_tint: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_on_accent: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub secondary: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

/// Strict Stitch corner radius (4px everywhere — no pill shapes).
pub const RADIUS: u8 = 4;

/// Apply the full Stitch theme visuals and spacing to the egui context.
pub fn apply_theme(ctx: &egui::Context, theme: AppTheme) {
    let t = theme.tokens();
    let radius = CornerRadius::same(RADIUS);
    let hairline = Stroke::new(1.0, t.border);

    let mut visuals = if theme.is_dark() {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.override_text_color = Some(t.text);
    visuals.panel_fill = t.canvas;
    visuals.window_fill = t.panel;
    visuals.window_stroke = hairline;
    visuals.window_corner_radius = radius;
    visuals.menu_corner_radius = radius;
    visuals.faint_bg_color = t.recessed;
    visuals.extreme_bg_color = t.recessed;
    visuals.code_bg_color = t.recessed;
    visuals.hyperlink_color = t.secondary;
    visuals.warn_fg_color = t.warning;
    visuals.error_fg_color = t.danger;
    visuals.striped = true;

    visuals.selection.bg_fill = t.active_tint;
    visuals.selection.stroke = Stroke::new(1.0, t.accent);

    // Non-interactive chrome
    visuals.widgets.noninteractive.bg_fill = t.panel;
    visuals.widgets.noninteractive.weak_bg_fill = t.recessed;
    visuals.widgets.noninteractive.bg_stroke = hairline;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, t.text);
    visuals.widgets.noninteractive.corner_radius = radius;

    // Inactive controls
    visuals.widgets.inactive.bg_fill = t.panel;
    visuals.widgets.inactive.weak_bg_fill = t.recessed;
    visuals.widgets.inactive.bg_stroke = hairline;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, t.text);
    visuals.widgets.inactive.corner_radius = radius;

    // Hovered controls
    visuals.widgets.hovered.bg_fill = t.hover;
    visuals.widgets.hovered.weak_bg_fill = t.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, t.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, t.text);
    visuals.widgets.hovered.corner_radius = radius;

    // Active / pressed controls
    visuals.widgets.active.bg_fill = t.active_tint;
    visuals.widgets.active.weak_bg_fill = t.active_tint;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, t.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, t.text);
    visuals.widgets.active.corner_radius = radius;

    // Open combo/menu
    visuals.widgets.open.bg_fill = t.hover;
    visuals.widgets.open.weak_bg_fill = t.hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, t.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, t.text);
    visuals.widgets.open.corner_radius = radius;

    ctx.set_theme(if theme.is_dark() {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
    ctx.set_visuals(visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.window_margin = Margin::same(14);
        style.spacing.menu_margin = Margin::same(6);
        style.spacing.indent = 16.0;
        style.spacing.interact_size.y = 26.0;
    });
}

// ---------------------------------------------------------------------------
// Frame helpers
// ---------------------------------------------------------------------------

pub fn panel_frame(t: ThemeTokens) -> egui::Frame {
    egui::Frame::new()
        .fill(t.panel)
        .stroke(Stroke::new(1.0, t.border))
        .inner_margin(Margin::symmetric(12, 8))
}

pub fn central_frame(t: ThemeTokens) -> egui::Frame {
    egui::Frame::new()
        .fill(t.canvas)
        .inner_margin(Margin::symmetric(14, 10))
}

pub fn card_frame(t: ThemeTokens) -> egui::Frame {
    egui::Frame::new()
        .fill(t.panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(12))
}

pub fn recessed_frame(t: ThemeTokens) -> egui::Frame {
    egui::Frame::new()
        .fill(t.recessed)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(10))
}

// ---------------------------------------------------------------------------
// Button & badge helpers
// ---------------------------------------------------------------------------

pub fn primary_button<'a>(t: ThemeTokens, label: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label.into()).color(t.text_on_accent).strong())
        .fill(t.accent)
        .stroke(Stroke::new(1.0, t.accent_hover))
        .corner_radius(CornerRadius::same(RADIUS))
}

pub fn secondary_button<'a>(t: ThemeTokens, label: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label.into()).color(t.text))
        .fill(t.panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(RADIUS))
}

pub fn ghost_button<'a>(t: ThemeTokens, label: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label.into()).color(t.text_muted))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(RADIUS))
}

pub fn tab_button<'a>(t: ThemeTokens, label: impl Into<String>, active: bool) -> egui::Button<'a> {
    let text = label.into();
    if active {
        egui::Button::new(RichText::new(text).color(t.accent).strong().size(12.5))
            .fill(t.active_tint)
            .stroke(Stroke::new(1.0, t.accent))
            .corner_radius(CornerRadius::same(RADIUS))
    } else {
        egui::Button::new(RichText::new(text).color(t.text_muted).size(12.5))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0, Color32::TRANSPARENT))
            .corner_radius(CornerRadius::same(RADIUS))
    }
}

pub fn danger_button<'a>(t: ThemeTokens, label: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label.into()).color(t.danger).strong())
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, t.danger))
        .corner_radius(CornerRadius::same(RADIUS))
}

/// Compact 4px-radius monospace badge chip.
pub fn badge(ui: &mut egui::Ui, t: ThemeTokens, label: &str, fg: Color32, bg: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).monospace().size(11.0).color(fg));
        })
        .response
}

/// Muted monospace metadata label.
pub fn mono_muted(ui: &mut egui::Ui, t: ThemeTokens, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).monospace().size(11.5).color(t.text_muted));
}
