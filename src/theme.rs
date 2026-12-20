use crate::i18n::{Lang, term_tooltip};
use crate::settings::{AccentPreset, ThemeMode};
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Margin, Shadow,
    Stroke, TextStyle, Visuals,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

static DARK: AtomicBool = AtomicBool::new(true);
static GLASS: AtomicBool = AtomicBool::new(false);
static BACKDROP_OK: AtomicBool = AtomicBool::new(false);
static ICONS_OK: AtomicBool = AtomicBool::new(false);
static ACCENT_ID: AtomicU8 = AtomicU8::new(0);
static ANIMATIONS_ON: AtomicBool = AtomicBool::new(true);

pub fn set_animations_enabled(enabled: bool) {
    ANIMATIONS_ON.store(enabled, Ordering::Relaxed);
}

pub fn animations_enabled() -> bool {
    ANIMATIONS_ON.load(Ordering::Relaxed)
}
static CUSTOM_PALETTE: OnceLock<RwLock<Option<CustomThemeDef>>> = OnceLock::new();

fn custom_palette_store() -> &'static RwLock<Option<CustomThemeDef>> {
    CUSTOM_PALETTE.get_or_init(|| RwLock::new(None))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomThemeDef {
    pub name: String,
    #[serde(default = "default_true")]
    pub is_dark: bool,
    pub bg: String,
    pub sidebar: String,
    pub surface: String,
    pub surface_hi: String,
    pub border: String,
    pub text: String,
    pub text_dim: String,
    pub accent: String,
    #[serde(default = "default_success")]
    pub success: String,
    #[serde(default = "default_warning")]
    pub warning: String,
    #[serde(default = "default_danger")]
    pub danger: String,
}

fn default_true() -> bool { true }
fn default_success() -> String { "#34d399".into() }
fn default_warning() -> String { "#fbbf24".into() }
fn default_danger() -> String { "#f87171".into() }

pub fn parse_hex_color(hex: &str) -> Option<Color32> {
    let s = hex.trim().trim_start_matches('#');
    match s.len() {
        6 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok()?;
            let g = u8::from_str_radix(&s[2..4], 16).ok()?;
            let b = u8::from_str_radix(&s[4..6], 16).ok()?;
            Some(Color32::from_rgb(r, g, b))
        }
        8 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok()?;
            let g = u8::from_str_radix(&s[2..4], 16).ok()?;
            let b = u8::from_str_radix(&s[4..6], 16).ok()?;
            let a = u8::from_str_radix(&s[6..8], 16).ok()?;
            Some(Color32::from_rgba_unmultiplied(r, g, b, a))
        }
        _ => None,
    }
}

fn contrast_on(c: Color32) -> Color32 {
    let lum = 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
    if lum > 155.0 { Color32::from_rgb(15, 23, 42) } else { Color32::WHITE }
}

pub fn builtin_theme_presets() -> Vec<(&'static str, CustomThemeDef)> {
    vec![
        (
            "builtin:catppuccin_mocha",
            CustomThemeDef {
                name: "Catppuccin Mocha".into(),
                is_dark: true,
                bg: "#1e1e2e".into(),
                sidebar: "#181825".into(),
                surface: "#25263a".into(),
                surface_hi: "#313244".into(),
                border: "#45475a".into(),
                text: "#cdd6f4".into(),
                text_dim: "#a6adc8".into(),
                accent: "#cba6f7".into(),
                success: "#a6e3a1".into(),
                warning: "#f9e2af".into(),
                danger: "#f38ba8".into(),
            },
        ),
        (
            "builtin:tokyo_night",
            CustomThemeDef {
                name: "Tokyo Night".into(),
                is_dark: true,
                bg: "#1a1b26".into(),
                sidebar: "#16161e".into(),
                surface: "#202333".into(),
                surface_hi: "#292e42".into(),
                border: "#3b4261".into(),
                text: "#c0caf5".into(),
                text_dim: "#9aa5ce".into(),
                accent: "#7aa2f7".into(),
                success: "#9ece6a".into(),
                warning: "#e0af68".into(),
                danger: "#f7768e".into(),
            },
        ),
        (
            "builtin:nord",
            CustomThemeDef {
                name: "Nord".into(),
                is_dark: true,
                bg: "#242933".into(),
                sidebar: "#1e222a".into(),
                surface: "#2e3440".into(),
                surface_hi: "#3b4252".into(),
                border: "#4c566a".into(),
                text: "#eceff4".into(),
                text_dim: "#aeb7c6".into(),
                accent: "#88c0d0".into(),
                success: "#a3be8c".into(),
                warning: "#ebcb8b".into(),
                danger: "#bf616a".into(),
            },
        ),
        (
            "builtin:oled_black",
            CustomThemeDef {
                name: "OLED Black".into(),
                is_dark: true,
                bg: "#000000".into(),
                sidebar: "#050508".into(),
                surface: "#0d0f14".into(),
                surface_hi: "#171a22".into(),
                border: "#262b38".into(),
                text: "#f1f5f9".into(),
                text_dim: "#94a3b8".into(),
                accent: "#38bdf8".into(),
                success: "#34d399".into(),
                warning: "#fbbf24".into(),
                danger: "#fb7185".into(),
            },
        ),
        (
            "builtin:light_frost",
            CustomThemeDef {
                name: "Light Frost".into(),
                is_dark: false,
                bg: "#eef2f9".into(),
                sidebar: "#f7f9fc".into(),
                surface: "#ffffff".into(),
                surface_hi: "#e3e8f2".into(),
                border: "#cbd5e1".into(),
                text: "#0f172a".into(),
                text_dim: "#475569".into(),
                accent: "#4f46e5".into(),
                success: "#059669".into(),
                warning: "#b45309".into(),
                danger: "#dc2626".into(),
            },
        ),
    ]
}

pub fn set_custom_theme(def: Option<CustomThemeDef>) {
    if let Some(d) = &def {
        DARK.store(d.is_dark, Ordering::Relaxed);
    }
    if let Ok(mut guard) = custom_palette_store().write() {
        *guard = def;
    }
}

pub fn load_custom_themes(dir: &Path) -> Vec<(String, CustomThemeDef)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("json")).unwrap_or(false) {
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(def) = serde_json::from_str::<CustomThemeDef>(&raw) {
                    if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                        out.push((fname.to_string(), def));
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()));
    out
}

pub fn resolve_custom_theme(id: &str, themes_dir: &Path) -> Option<CustomThemeDef> {
    if id.trim().is_empty() {
        return None;
    }
    if let Some((_, def)) = builtin_theme_presets().into_iter().find(|(k, _)| *k == id) {
        return Some(def);
    }
    load_custom_themes(themes_dir)
        .into_iter()
        .find(|(fname, _)| fname == id)
        .map(|(_, def)| def)
}

pub fn write_example_theme(dir: &Path) -> Option<PathBuf> {
    let _ = fs::create_dir_all(dir);
    let path = dir.join("example_dracula.json");
    let def = CustomThemeDef {
        name: "Dracula (пример)".into(),
        is_dark: true,
        bg: "#282a36".into(),
        sidebar: "#21222c".into(),
        surface: "#303241".into(),
        surface_hi: "#44475a".into(),
        border: "#6272a4".into(),
        text: "#f8f8f2".into(),
        text_dim: "#bd93f9".into(),
        accent: "#ff79c6".into(),
        success: "#50fa7b".into(),
        warning: "#f1fa8c".into(),
        danger: "#ff5555".into(),
    };
    let json = serde_json::to_string_pretty(&def).ok()?;
    fs::write(&path, json).ok()?;
    Some(path)
}

pub mod icons {
    pub const CLEAN: char = '\u{E74D}';
    pub const DIAG: char = '\u{E9D9}';
    pub const REPAIR: char = '\u{E90F}';
    pub const LOGS: char = '\u{E8A5}';
    pub const SHIELD: char = '\u{EA18}';
    pub const GLOBE: char = '\u{E774}';
    pub const PROCESS: char = '\u{E9F9}';
    pub const SETTINGS: char = '\u{E713}';
    pub const REFRESH: char = '\u{E72C}';
    pub const COPY: char = '\u{E8C8}';
    pub const ROBOT: char = '\u{E99A}';
    pub const LINK: char = '\u{E8A7}';
    pub const ADMIN: char = '\u{E7EF}';
    pub const INFO: char = '\u{E946}';
    pub const CHECK: char = '\u{E73E}';
    pub const WARN: char = '\u{E7BA}';
    pub const HTML: char = '\u{E774}';
    pub const CHROME_MIN: char = '\u{E921}';
    pub const CHROME_MAX: char = '\u{E922}';
    pub const CHROME_RESTORE: char = '\u{E923}';
    pub const CHROME_CLOSE: char = '\u{E8BB}';
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub surface_hi: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text_dim: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub on_accent: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

pub fn accent_color_for(preset: AccentPreset, dark: bool) -> (Color32, Color32) {
    match (preset, dark) {
        (AccentPreset::Indigo, true) => (Color32::from_rgb(124, 108, 255), Color32::WHITE),
        (AccentPreset::Indigo, false) => (Color32::from_rgb(99, 84, 240), Color32::WHITE),
        (AccentPreset::Emerald, true) => (Color32::from_rgb(16, 185, 129), Color32::WHITE),
        (AccentPreset::Emerald, false) => (Color32::from_rgb(5, 150, 105), Color32::WHITE),
        (AccentPreset::Cyan, true) => (Color32::from_rgb(14, 165, 233), Color32::WHITE),
        (AccentPreset::Cyan, false) => (Color32::from_rgb(2, 132, 199), Color32::WHITE),
        (AccentPreset::Amber, true) => (Color32::from_rgb(245, 158, 11), Color32::from_rgb(15, 23, 42)),
        (AccentPreset::Amber, false) => (Color32::from_rgb(217, 119, 6), Color32::WHITE),
        (AccentPreset::Crimson, true) => (Color32::from_rgb(244, 63, 94), Color32::WHITE),
        (AccentPreset::Crimson, false) => (Color32::from_rgb(225, 29, 72), Color32::WHITE),
    }
}

fn current_accent_preset() -> AccentPreset {
    match ACCENT_ID.load(Ordering::Relaxed) {
        1 => AccentPreset::Emerald,
        2 => AccentPreset::Cyan,
        3 => AccentPreset::Amber,
        4 => AccentPreset::Crimson,
        _ => AccentPreset::Indigo,
    }
}

pub fn set_accent_preset(preset: AccentPreset) {
    let id = match preset {
        AccentPreset::Indigo => 0,
        AccentPreset::Emerald => 1,
        AccentPreset::Cyan => 2,
        AccentPreset::Amber => 3,
        AccentPreset::Crimson => 4,
    };
    ACCENT_ID.store(id, Ordering::Relaxed);
}

static GLASS_STRENGTH: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(65);

pub fn set_glass_strength(strength: f32) {
    let v = (strength.clamp(0.15, 1.0) * 100.0).round() as u8;
    GLASS_STRENGTH.store(v, Ordering::Relaxed);
}

pub fn palette() -> Palette {
    let glass = GLASS.load(Ordering::Relaxed);
    let strength = (GLASS_STRENGTH.load(Ordering::Relaxed) as f32 / 100.0).clamp(0.15, 1.0);

    let a = if BACKDROP_OK.load(Ordering::Relaxed) {
        (238.0 - strength * 145.0).round().clamp(85.0, 240.0) as u8
    } else {
        (246.0 - strength * 56.0).round().clamp(185.0, 246.0) as u8
    };
    let surf_a_dark = (232.0 - strength * 105.0).round().clamp(115.0, 235.0) as u8;
    let surf_a_light = (245.0 - strength * 55.0).round().clamp(180.0, 245.0) as u8;
    let rgba = Color32::from_rgba_unmultiplied;

    if let Ok(guard) = custom_palette_store().read() {
        if let Some(def) = guard.as_ref() {
            let bg = parse_hex_color(&def.bg).unwrap_or(Color32::from_rgb(18, 20, 30));
            let sidebar = parse_hex_color(&def.sidebar).unwrap_or(bg);
            let surface = parse_hex_color(&def.surface).unwrap_or(bg);
            let surface_hi = parse_hex_color(&def.surface_hi).unwrap_or(surface);
            let border = parse_hex_color(&def.border).unwrap_or(Color32::from_rgb(60, 66, 90));
            let text = parse_hex_color(&def.text).unwrap_or(if def.is_dark { Color32::from_rgb(230, 234, 245) } else { Color32::from_rgb(17, 24, 39) });
            let text_dim = parse_hex_color(&def.text_dim).unwrap_or(if def.is_dark { Color32::from_rgb(148, 163, 184) } else { Color32::from_rgb(71, 85, 105) });
            let acc = parse_hex_color(&def.accent).unwrap_or(Color32::from_rgb(124, 108, 255));
            let on_acc = contrast_on(acc);
            let success = parse_hex_color(&def.success).unwrap_or(Color32::from_rgb(52, 211, 153));
            let warning = parse_hex_color(&def.warning).unwrap_or(Color32::from_rgb(251, 191, 36));
            let danger = parse_hex_color(&def.danger).unwrap_or(Color32::from_rgb(248, 113, 113));
            return Palette {
                bg: if glass { rgba(bg.r(), bg.g(), bg.b(), a) } else { bg },
                sidebar: if glass { rgba(sidebar.r(), sidebar.g(), sidebar.b(), a.saturating_add(16)) } else { sidebar },
                surface: if glass { rgba(surface.r(), surface.g(), surface.b(), if def.is_dark { surf_a_dark } else { surf_a_light }) } else { surface },
                surface_hi: if glass { rgba(surface_hi.r(), surface_hi.g(), surface_hi.b(), if def.is_dark { surf_a_dark.saturating_add(20) } else { surf_a_light.saturating_add(10) }) } else { surface_hi },
                border,
                text,
                text_dim,
                accent: acc,
                accent_soft: rgba(acc.r(), acc.g(), acc.b(), if def.is_dark { 48 } else { 36 }),
                on_accent: on_acc,
                success,
                warning,
                danger,
            };
        }
    }

    let dark = DARK.load(Ordering::Relaxed);
    let (acc, on_acc) = accent_color_for(current_accent_preset(), dark);

    if dark {
        Palette {
            bg: if glass { rgba(8, 10, 20, a) } else { Color32::from_rgb(9, 11, 20) },
            sidebar: if glass { rgba(14, 17, 32, a.saturating_add(20)) } else { Color32::from_rgb(13, 16, 29) },
            surface: if glass { rgba(255, 255, 255, 16) } else { Color32::from_rgb(18, 22, 38) },
            surface_hi: if glass { rgba(255, 255, 255, 26) } else { Color32::from_rgb(27, 32, 54) },
            border: if glass { rgba(255, 255, 255, 34) } else { Color32::from_rgb(36, 43, 70) },
            text: Color32::from_rgb(230, 234, 245),
            text_dim: Color32::from_rgb(140, 150, 175),
            accent: acc,
            accent_soft: rgba(acc.r(), acc.g(), acc.b(), 48),
            on_accent: on_acc,
            success: Color32::from_rgb(52, 211, 153),
            warning: Color32::from_rgb(251, 191, 36),
            danger: Color32::from_rgb(248, 113, 113),
        }
    } else {
        Palette {
            bg: if glass { rgba(244, 246, 252, a) } else { Color32::from_rgb(244, 246, 251) },
            sidebar: if glass { rgba(255, 255, 255, a.saturating_add(10)) } else { Color32::from_rgb(252, 252, 254) },
            surface: if glass { rgba(255, 255, 255, 150) } else { Color32::WHITE },
            surface_hi: if glass { rgba(255, 255, 255, 190) } else { Color32::from_rgb(238, 241, 248) },
            border: if glass { rgba(255, 255, 255, 200) } else { Color32::from_rgb(222, 227, 238) },
            text: Color32::from_rgb(17, 24, 39),
            text_dim: Color32::from_rgb(100, 112, 135),
            accent: acc,
            accent_soft: rgba(acc.r(), acc.g(), acc.b(), 36),
            on_accent: on_acc,
            success: Color32::from_rgb(16, 163, 110),
            warning: Color32::from_rgb(202, 138, 4),
            danger: Color32::from_rgb(220, 38, 38),
        }
    }
}

pub fn is_glass() -> bool {
    GLASS.load(Ordering::Relaxed)
}

pub fn set_backdrop_ok(ok: bool) {
    BACKDROP_OK.store(ok, Ordering::Relaxed);
}

pub fn ic(glyph: char) -> String {
    if ICONS_OK.load(Ordering::Relaxed) {
        glyph.to_string()
    } else {
        String::new()
    }
}

pub fn with_icon(glyph: char, text: &str) -> String {
    let i = ic(glyph);
    if i.is_empty() { text.to_string() } else { format!("{}   {}", i, text) }
}

pub fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let mut add_font = |key: &str, path: &str, primary: bool| -> bool {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(key.into(), Arc::new(FontData::from_owned(bytes)));
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                if primary {
                    fam.insert(0, key.into());
                } else {
                    fam.push(key.into());
                }
            }
            return true;
        }
        false
    };

    add_font("segoe_ui", r"C:\Windows\Fonts\segoeui.ttf", true);
    add_font("segoe_sym", r"C:\Windows\Fonts\seguisym.ttf", false);

    let icons = add_font("segoe_icons", r"C:\Windows\Fonts\SegoeIcons.ttf", false)
        || add_font("segoe_mdl2", r"C:\Windows\Fonts\segmdl2.ttf", false);
    ICONS_OK.store(icons, Ordering::Relaxed);

    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode, glass: bool) {
    let effective_dark = if let Ok(guard) = custom_palette_store().read() {
        guard.as_ref().map(|d| d.is_dark).unwrap_or(mode == ThemeMode::Dark)
    } else {
        mode == ThemeMode::Dark
    };
    DARK.store(effective_dark, Ordering::Relaxed);
    GLASS.store(glass, Ordering::Relaxed);
    let p = palette();

    let mut style = (*ctx.style()).clone();

    style.text_styles.insert(TextStyle::Heading, FontId::proportional(20.0));
    style.text_styles.insert(TextStyle::Body, FontId::proportional(15.0));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(14.5));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(12.5));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(13.5));

    style.interaction.tooltip_delay = 0.18;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size = egui::vec2(40.0, 30.0);
    style.spacing.menu_margin = Margin::same(8);
    style.spacing.window_margin = Margin::same(16);

    let mut v = if effective_dark { Visuals::dark() } else { Visuals::light() };
    v.dark_mode = effective_dark;
    v.override_text_color = Some(p.text);
    v.panel_fill = p.bg;
    v.window_fill = if glass {

        Color32::from_rgba_unmultiplied(p.surface_hi.r(), p.surface_hi.g(), p.surface_hi.b(), 248)
    } else {
        p.surface
    };
    v.window_stroke = Stroke::new(1.0_f32, p.border);

    v.extreme_bg_color = if effective_dark {
        mix(p.bg, p.surface, 0.55)
    } else {
        mix(p.surface, Color32::WHITE, 0.65)
    };
    v.faint_bg_color = p.surface_hi;
    v.code_bg_color = p.surface_hi;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 170);
    v.selection.stroke = Stroke::new(1.0_f32, p.on_accent);

    v.window_shadow = Shadow { offset: [0, 10], blur: 32, spread: 0, color: Color32::from_black_alpha(110) };
    v.popup_shadow = Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(80) };

    let hover_fill = if effective_dark {
        if glass { Color32::from_rgba_unmultiplied(255, 255, 255, 40) } else { p.surface_hi }
    } else if glass {
        Color32::from_rgba_unmultiplied(255, 255, 255, 230)
    } else {
        Color32::from_rgb(228, 232, 243)
    };

    v.widgets.noninteractive.bg_fill = p.surface;
    v.widgets.noninteractive.weak_bg_fill = p.surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);

    v.widgets.inactive.bg_fill = p.surface_hi;
    v.widgets.inactive.weak_bg_fill = p.surface_hi;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);

    v.widgets.hovered.bg_fill = hover_fill;
    v.widgets.hovered.weak_bg_fill = hover_fill;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    v.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, p.text);

    v.widgets.active.bg_fill = p.accent;
    v.widgets.active.weak_bg_fill = p.accent;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);

    v.widgets.active.fg_stroke = Stroke::new(1.5_f32, p.text);

    v.widgets.open.bg_fill = p.surface_hi;
    v.widgets.open.weak_bg_fill = p.surface_hi;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.accent);
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text);

    let r_sm = CornerRadius::same(10);
    v.window_corner_radius = CornerRadius::same(16);
    v.menu_corner_radius = CornerRadius::same(12);
    v.widgets.noninteractive.corner_radius = r_sm;
    v.widgets.inactive.corner_radius = r_sm;
    v.widgets.hovered.corner_radius = r_sm;
    v.widgets.active.corner_radius = r_sm;
    v.widgets.open.corner_radius = r_sm;

    style.visuals = v;
    ctx.set_style(style);
}

pub fn card_frame(_mode: ThemeMode) -> Frame {
    let p = palette();
    let shadow = if is_glass() {
        Shadow::NONE
    } else if DARK.load(Ordering::Relaxed) {
        Shadow { offset: [0, 4], blur: 18, spread: 0, color: Color32::from_black_alpha(60) }
    } else {
        Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(18) }
    };
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(18))
        .outer_margin(Margin { left: 0, right: 0, top: 0, bottom: 4 })
        .shadow(shadow)
}

pub fn accent_button(text: impl Into<String>) -> egui::Button<'static> {
    let p = palette();
    egui::Button::new(egui::RichText::new(text.into()).strong().color(p.on_accent))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(10))
}

pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let p = palette();
    let size = egui::vec2(42.0, 24.0);
    let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, *on);
        let off_col = p.surface_hi;
        let bg = mix(off_col, p.accent, t);
        let radius = rect.height() / 2.0;
        ui.painter().rect(
            rect,
            CornerRadius::same(radius as u8),
            bg,
            Stroke::new(1.0_f32, if *on { p.accent } else { p.border }),
            egui::StrokeKind::Inside,
        );
        let cx = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
        ui.painter().circle_filled(egui::pos2(cx, rect.center().y), radius - 4.0, Color32::WHITE);
    }
    response
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()), l(a.a(), b.a()))
}

pub fn help_badge(ui: &mut egui::Ui, lang: Lang, term: &str) {
    let p = palette();
    let glyph = ic(icons::INFO);
    let txt = if glyph.is_empty() { " (?) ".to_string() } else { glyph };
    let resp = ui.add(
        egui::Label::new(egui::RichText::new(txt).size(14.0).color(p.accent)).sense(egui::Sense::hover()),
    );
    resp.on_hover_text(term_tooltip(lang, term));
}

pub fn nav_item(ui: &mut egui::Ui, glyph: char, label: &str, selected: bool) -> egui::Response {
    nav_item_animated(ui, glyph, label, selected, true)
}

pub fn nav_item_animated(
    ui: &mut egui::Ui,
    glyph: char,
    label: &str,
    selected: bool,
    draw_selected_bg: bool,
) -> egui::Response {
    let p = palette();
    let desired = egui::vec2(ui.available_width(), 32.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let fill = if selected && draw_selected_bg {
            p.accent_soft
        } else if resp.hovered() && !selected {
            p.surface_hi
        } else {
            Color32::TRANSPARENT
        };
        if fill != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, CornerRadius::same(10), fill);
        }
        if selected && draw_selected_bg {
            let bar = egui::Rect::from_min_size(
                egui::pos2(rect.left() + 3.0, rect.center().y - 9.0),
                egui::vec2(3.5, 18.0),
            );
            ui.painter().rect_filled(bar, CornerRadius::same(2), p.accent);
        }

        let fg = if selected { p.accent } else if resp.hovered() { p.text } else { p.text_dim };
        let label_col = if selected || resp.hovered() { p.text } else { p.text_dim };
        let icon_str = ic(glyph);
        let mut text_x = rect.left() + 14.0;
        if !icon_str.is_empty() {
            ui.painter().text(
                egui::pos2(text_x + 7.0, rect.center().y),
                egui::Align2::CENTER_CENTER,
                icon_str,
                FontId::proportional(15.5),
                fg,
            );
            text_x += 26.0;
        }
        ui.painter().text(
            egui::pos2(text_x, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(14.5),
            label_col,
        );
    }
    resp
}

pub fn chip_with_icon(
    ui: &mut egui::Ui,
    icon: Option<egui::TextureId>,
    label: &str,
    selected: bool,
) -> egui::Response {
    let p = palette();
    let t = if animations_enabled() {
        let anim_id = ui.id().with(("chip_icon_anim", label));
        ui.ctx().animate_bool_with_time(anim_id, selected, 0.22)
    } else if selected {
        1.0
    } else {
        0.0
    };
    let lerp_c = |a: Color32, b: Color32| -> Color32 {
        let f = |x: u8, y: u8| ((x as f32) + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8;
        Color32::from_rgba_unmultiplied(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()), f(a.a(), b.a()))
    };
    let fill = lerp_c(p.surface_hi, p.accent);
    let fg = lerp_c(p.text, p.on_accent);
    let stroke_col = lerp_c(p.border, p.accent);

    let font = FontId::proportional(13.0);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let icon_space = if icon.is_some() { 20.0 } else { 0.0 };
    let desired = egui::vec2(galley.size().x + icon_space + 20.0, 26.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let bg = if resp.hovered() && !selected {
            mix(fill, p.accent, 0.16)
        } else {
            fill
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(13),
            bg,
            Stroke::new(1.0_f32, if resp.hovered() { p.accent } else { stroke_col }),
            egui::StrokeKind::Inside,
        );
        let mut x = rect.left() + 10.0;
        if let Some(tid) = icon {
            let ir = egui::Rect::from_center_size(egui::pos2(x + 7.5, rect.center().y), egui::vec2(15.0, 15.0));
            ui.painter().image(
                tid,
                ir,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
            x += 20.0;
        }
        ui.painter().galley(
            egui::pos2(x, rect.center().y - galley.size().y * 0.5),
            galley,
            fg,
        );
    }
    resp
}

pub fn chip(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let p = palette();
    let t = if animations_enabled() {
        let anim_id = ui.id().with(("chip_anim", label));
        ui.ctx().animate_bool_with_time(anim_id, selected, 0.22)
    } else if selected {
        1.0
    } else {
        0.0
    };
    let lerp_c = |a: Color32, b: Color32| -> Color32 {
        let f = |x: u8, y: u8| ((x as f32) + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8;
        Color32::from_rgba_unmultiplied(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()), f(a.a(), b.a()))
    };
    let fill = lerp_c(p.surface_hi, p.accent);
    let fg = lerp_c(p.text, p.on_accent);
    let stroke_col = lerp_c(p.border, p.accent);
    ui.add(
        egui::Button::new(egui::RichText::new(label).size(13.5).strong().color(fg))
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, stroke_col))
            .corner_radius(CornerRadius::same(18)),
    )
}

pub fn settings_row(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: Option<&str>,
    add_right: impl FnOnce(&mut egui::Ui),
) {
    let p = palette();
    let total_w = ui.available_width();
    let left_w = (total_w - 175.0).max(190.0);
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(egui::RichText::new(title).size(14.5).strong().color(p.text));
                if let Some(sub) = subtitle {
                    ui.add(egui::Label::new(egui::RichText::new(sub).size(12.0).color(p.text_dim)).wrap());
                }
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add_right);
    });
    ui.add_space(4.0);
}

#[allow(dead_code)]
pub fn draw_ring(
    painter: &egui::Painter,
    center: egui::Pos2,
    radius: f32,
    thickness: f32,
    progress: f32,
    color: Color32,
    track: Color32,
) {
    painter.circle_stroke(center, radius, Stroke::new(thickness, track));
    let clamped = progress.clamp(0.0, 1.0);
    if clamped <= 0.005 {
        return;
    }
    let steps = ((clamped * 48.0).ceil() as usize).max(4);
    let start = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::TAU * clamped;
    let pts: Vec<egui::Pos2> = (0..=steps)
        .map(|i| {
            let a = start + sweep * (i as f32 / steps as f32);
            egui::pos2(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    painter.add(egui::Shape::line(pts, Stroke::new(thickness, color)));
}

pub fn draw_gradient_ring(
    painter: &egui::Painter,
    center: egui::Pos2,
    radius: f32,
    thickness: f32,
    progress: f32,
    col_start: Color32,
    col_end: Color32,
    track: Color32,
) {

    let inner_r = (radius - thickness * 0.95).max(4.0);
    painter.circle_stroke(
        center,
        inner_r,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(col_start.r(), col_start.g(), col_start.b(), 36)),
    );

    painter.circle_stroke(center, radius, Stroke::new(thickness, track));

    let clamped = progress.clamp(0.0, 1.0);
    if clamped <= 0.005 {
        return;
    }

    let steps = ((clamped * 72.0).ceil() as usize).max(16);
    let start = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::TAU * clamped;

    let col_mid = mix(col_start, col_end, 0.5);
    let color_at = |frac: f32| -> Color32 {
        if frac < 0.5 {
            mix(col_start, col_mid, frac * 2.0)
        } else {
            mix(col_mid, col_end, (frac - 0.5) * 2.0)
        }
    };

    for i in 0..steps {
        let t0 = i as f32 / steps as f32;
        let t1 = (i + 1) as f32 / steps as f32;
        let a0 = start + sweep * t0;
        let a1 = start + sweep * t1;
        let p0 = egui::pos2(center.x + radius * a0.cos(), center.y + radius * a0.sin());
        let p1 = egui::pos2(center.x + radius * a1.cos(), center.y + radius * a1.sin());
        let c = color_at((t0 + t1) * 0.5);
        let glow = Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 44);
        painter.line_segment([p0, p1], Stroke::new(thickness + 5.5, glow));
    }

    for i in 0..steps {
        let t0 = i as f32 / steps as f32;
        let t1 = (i + 1) as f32 / steps as f32;
        let a0 = start + sweep * t0;
        let a1 = start + sweep * t1;
        let p0 = egui::pos2(center.x + radius * a0.cos(), center.y + radius * a0.sin());
        let p1 = egui::pos2(center.x + radius * a1.cos(), center.y + radius * a1.sin());
        let c = color_at((t0 + t1) * 0.5);
        painter.line_segment([p0, p1], Stroke::new(thickness, c));
    }

    let p_start = egui::pos2(center.x + radius * start.cos(), center.y + radius * start.sin());
    let end_a = start + sweep;
    let p_end = egui::pos2(center.x + radius * end_a.cos(), center.y + radius * end_a.sin());
    painter.circle_filled(p_start, thickness * 0.5, color_at(0.0));
    painter.circle_filled(p_end, thickness * 0.5, color_at(1.0));
}

pub fn draw_bg_grid(painter: &egui::Painter, rect: egui::Rect) {
    let p = palette();
    let dark = DARK.load(Ordering::Relaxed);
    let step = 40.0_f32;
    let line_col = if dark {
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 14)
    } else {
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 18)
    };
    let dot_col = if dark {
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 30)
    } else {
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 34)
    };
    let stroke = Stroke::new(1.0_f32, line_col);

    let mut x = rect.left() + (step - (rect.left().rem_euclid(step)));
    while x < rect.right() {
        painter.line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())], stroke);
        x += step;
    }

    let mut y = rect.top() + (step - (rect.top().rem_euclid(step)));
    while y < rect.bottom() {
        painter.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)], stroke);
        y += step;
    }

    let major = step * 2.0;
    let mut mx = rect.left() + (major - (rect.left().rem_euclid(major)));
    while mx < rect.right() {
        let mut my = rect.top() + (major - (rect.top().rem_euclid(major)));
        while my < rect.bottom() {
            painter.circle_filled(egui::pos2(mx, my), 1.3, dot_col);
            my += major;
        }
        mx += major;
    }
}

pub fn bento_subcard_frame() -> Frame {
    let p = palette();
    let dark = DARK.load(Ordering::Relaxed);
    let fill = if dark {
        Color32::from_rgba_unmultiplied(p.surface_hi.r(), p.surface_hi.g(), p.surface_hi.b(), 145)
    } else {
        Color32::from_rgba_unmultiplied(p.surface_hi.r(), p.surface_hi.g(), p.surface_hi.b(), 210)
    };
    Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(p.border.r(), p.border.g(), p.border.b(), 190)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 9))
}

pub fn status_pill(ui: &mut egui::Ui, label: &str, color: Color32, show_dot: bool) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 32);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 105);
    Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if show_dot {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(7.0, 7.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.5, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70));
                    ui.painter().circle_filled(r.center(), 2.8, color);
                }
                ui.label(egui::RichText::new(label).size(10.5).strong().color(color));
            });
        });
}

pub fn gradient_accent_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let p = palette();
    let font = FontId::proportional(14.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, Color32::WHITE);
    let pad = egui::vec2(16.0, 7.0);
    let desired = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let col_left = p.accent;
        let col_right = mix(p.accent, Color32::from_rgb(192, 132, 252), 0.55);

        let glow_alpha = if resp.hovered() { 75 } else { 42 };
        painter.rect_filled(
            rect.expand(3.0),
            CornerRadius::same(13),
            Color32::from_rgba_unmultiplied(col_left.r(), col_left.g(), col_left.b(), glow_alpha),
        );

        let segs = 12usize;
        let sw = rect.width() / segs as f32;
        for i in 0..segs {
            let t = (i as f32 + 0.5) / segs as f32;
            let mut c = mix(col_left, col_right, t);
            if resp.hovered() {
                c = mix(c, Color32::WHITE, 0.14);
            }
            let r = egui::Rect::from_min_max(
                egui::pos2(rect.left() + i as f32 * sw, rect.top()),
                egui::pos2(rect.left() + (i as f32 + 1.0) * sw + 0.6, rect.bottom()),
            );
            let cr = if i == 0 {
                CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 }
            } else if i + 1 == segs {
                CornerRadius { nw: 0, sw: 0, ne: 10, se: 10 }
            } else {
                CornerRadius::ZERO
            };
            painter.rect_filled(r, cr, c);
        }

        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0_f32, Color32::from_white_alpha(75)),
            egui::StrokeKind::Inside,
        );

        let text_pos = egui::pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, Color32::WHITE);
    }

    resp
}

pub fn draw_vector_chip_art(painter: &egui::Painter, rect: egui::Rect) {
    let p = palette();
    let c = rect.center();
    let scale = (rect.width().min(rect.height()) / 150.0).clamp(0.45, 1.35);
    let accent = p.accent;
    let cyan = Color32::from_rgb(56, 189, 248);
    let violet = Color32::from_rgb(168, 85, 247);

    let iso = |u: f32, v: f32, z: f32| -> egui::Pos2 {
        let sx = (u - v) * 0.866 * scale;
        let sy = ((u + v) * 0.5 - z) * scale;
        egui::pos2(c.x + sx, c.y + sy)
    };

    for (r, alpha) in [(66.0 * scale, 18_u8), (48.0 * scale, 28_u8), (30.0 * scale, 40_u8)] {
        painter.circle_filled(
            c,
            r,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), alpha),
        );
    }

    let trace_col_a = Color32::from_rgba_unmultiplied(cyan.r(), cyan.g(), cyan.b(), 120);
    let trace_col_b = Color32::from_rgba_unmultiplied(violet.r(), violet.g(), violet.b(), 120);
    for idx in -2_i32..=2 {
        let off = idx as f32 * 9.5;
        let extra = (2 - idx.abs()) as f32 * 6.0;
        let col = if idx % 2 == 0 { trace_col_a } else { trace_col_b };
        let st = Stroke::new(1.3_f32 * scale.max(0.7), col);

        let p0 = iso(30.0, off, 0.0);
        let p1 = iso(52.0 + extra, off, 0.0);
        painter.line_segment([p0, p1], st);
        painter.circle_filled(p1, 2.0 * scale.max(0.75), col);

        let p0 = iso(-30.0, off, 0.0);
        let p1 = iso(-52.0 - extra, off, 0.0);
        painter.line_segment([p0, p1], st);
        painter.circle_filled(p1, 2.0 * scale.max(0.75), col);

        let p0 = iso(off, 30.0, 0.0);
        let p1 = iso(off, 52.0 + extra, 0.0);
        painter.line_segment([p0, p1], st);
        painter.circle_filled(p1, 2.0 * scale.max(0.75), col);

        let p0 = iso(off, -30.0, 0.0);
        let p1 = iso(off, -52.0 - extra, 0.0);
        painter.line_segment([p0, p1], st);
        painter.circle_filled(p1, 2.0 * scale.max(0.75), col);
    }

    let base_poly = vec![
        iso(-30.0, -30.0, -3.0),
        iso(30.0, -30.0, -3.0),
        iso(30.0, 30.0, -3.0),
        iso(-30.0, 30.0, -3.0),
    ];
    painter.add(egui::Shape::convex_polygon(
        base_poly,
        Color32::from_rgba_unmultiplied(15, 20, 42, 235),
        Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(violet.r(), violet.g(), violet.b(), 150)),
    ));

    let top_poly = vec![
        iso(-28.0, -28.0, 5.0),
        iso(28.0, -28.0, 5.0),
        iso(28.0, 28.0, 5.0),
        iso(-28.0, 28.0, 5.0),
    ];
    painter.add(egui::Shape::convex_polygon(
        top_poly,
        Color32::from_rgba_unmultiplied(24, 32, 64, 240),
        Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(cyan.r(), cyan.g(), cyan.b(), 190)),
    ));

    let die_glow = vec![
        iso(-15.5, -15.5, 6.0),
        iso(15.5, -15.5, 6.0),
        iso(15.5, 15.5, 6.0),
        iso(-15.5, 15.5, 6.0),
    ];
    painter.add(egui::Shape::convex_polygon(
        die_glow,
        Color32::from_rgba_unmultiplied(cyan.r(), cyan.g(), cyan.b(), 65),
        Stroke::new(1.5_f32, cyan),
    ));

    let die_core = vec![
        iso(-10.0, -10.0, 7.5),
        iso(10.0, -10.0, 7.5),
        iso(10.0, 10.0, 7.5),
        iso(-10.0, 10.0, 7.5),
    ];
    painter.add(egui::Shape::convex_polygon(
        die_core,
        mix(cyan, Color32::WHITE, 0.35),
        Stroke::new(1.0_f32, Color32::WHITE),
    ));

    for idx in -2_i32..=2 {
        let off = idx as f32 * 9.5;
        for &(u, v) in &[(28.0, off), (-28.0, off), (off, 28.0), (off, -28.0)] {
            painter.circle_filled(iso(u, v, 2.0), 1.8 * scale.max(0.75), cyan);
        }
    }
}

pub fn metric_bar(ui: &mut egui::Ui, title: &str, right_text: &str, fraction: f32, bar_color: Color32) {
    let p = palette();
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(title).size(13.0).strong().color(p.text));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(egui::RichText::new(right_text).size(12.5).color(p.text_dim));
            });
        });
        let desired = egui::vec2(ui.available_width(), 9.0);
        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
        if ui.is_rect_visible(rect) {
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(5), p.surface_hi);
            let f = fraction.clamp(0.0, 1.0);
            if f > 0.01 {
                let fill_w = (rect.width() * f).max(8.0);

                let stops: [Color32; 4] = if bar_color == p.danger {
                    [
                        Color32::from_rgb(251, 191, 36),
                        Color32::from_rgb(251, 146, 60),
                        Color32::from_rgb(244, 63, 94),
                        Color32::from_rgb(220, 38, 38),
                    ]
                } else if bar_color == p.success {
                    [
                        Color32::from_rgb(45, 212, 191),
                        Color32::from_rgb(56, 189, 248),
                        Color32::from_rgb(129, 140, 248),
                        Color32::from_rgb(192, 132, 252),
                    ]
                } else {
                    [
                        Color32::from_rgb(56, 189, 248),
                        Color32::from_rgb(124, 108, 255),
                        Color32::from_rgb(192, 132, 252),
                        Color32::from_rgb(236, 72, 153),
                    ]
                };

                let sample_grad = |u: f32| -> Color32 {
                    let s = u.clamp(0.0, 1.0) * 3.0;
                    let idx = (s.floor() as usize).min(2);
                    let local_t = s - idx as f32;
                    mix(stops[idx], stops[idx + 1], local_t)
                };

                let glow_col = sample_grad(f * 0.6);
                let glow_rect = egui::Rect::from_min_size(rect.min, egui::vec2(fill_w, rect.height())).expand(1.5);
                painter.rect_filled(
                    glow_rect,
                    CornerRadius::same(6),
                    Color32::from_rgba_unmultiplied(glow_col.r(), glow_col.g(), glow_col.b(), 36),
                );

                let segs = 48usize;
                let sw = fill_w / segs as f32;
                for i in 0..segs {
                    let t = (i as f32 + 0.5) / segs as f32;

                    let pos_u = (t * (0.45 + 0.55 * f)).clamp(0.0, 1.0);
                    let c = sample_grad(pos_u);
                    let r = egui::Rect::from_min_max(
                        egui::pos2(rect.left() + i as f32 * sw, rect.top()),
                        egui::pos2((rect.left() + (i as f32 + 1.0) * sw + 0.5).min(rect.left() + fill_w), rect.bottom()),
                    );
                    let cr = if i == 0 {
                        CornerRadius { nw: 5, sw: 5, ne: 0, se: 0 }
                    } else if i + 1 == segs {
                        CornerRadius { nw: 0, sw: 0, ne: 5, se: 5 }
                    } else {
                        CornerRadius::ZERO
                    };
                    painter.rect_filled(r, cr, c);
                }
            }
        }
    });
}

pub fn sparkline_chart(
    ui: &mut egui::Ui,
    title: &str,
    value_text: &str,
    samples: &std::collections::VecDeque<f32>,
    color: Color32,
) {
    let p = palette();
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(title).size(13.0).strong().color(p.text));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(egui::RichText::new(value_text).size(13.0).strong().color(color));
            });
        });

        let desired = egui::vec2(ui.available_width().max(160.0), 78.0);
        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
        if !ui.is_rect_visible(rect) {
            return;
        }

        let painter = ui.painter();
        let dark = DARK.load(Ordering::Relaxed);
        let chart_bg = if dark {
            Color32::from_rgba_unmultiplied(12, 15, 28, 215)
        } else {
            p.surface_hi
        };
        painter.rect(
            rect,
            CornerRadius::same(10),
            chart_bg,
            Stroke::new(1.0_f32, p.border),
            egui::StrokeKind::Inside,
        );

        let grid_col = Color32::from_rgba_unmultiplied(p.border.r(), p.border.g(), p.border.b(), 85);
        for g in 1..=3 {
            let gy = rect.top() + rect.height() * (g as f32 / 4.0);
            painter.line_segment(
                [egui::pos2(rect.left() + 4.0, gy), egui::pos2(rect.right() - 4.0, gy)],
                Stroke::new(1.0_f32, grid_col),
            );
        }
        for g in 1..=5 {
            let gx = rect.left() + rect.width() * (g as f32 / 6.0);
            painter.line_segment(
                [egui::pos2(gx, rect.top() + 4.0), egui::pos2(gx, rect.bottom() - 4.0)],
                Stroke::new(1.0_f32, grid_col),
            );
        }

        if samples.len() >= 2 {
            let pad = 6.0_f32;
            let w = (rect.width() - pad * 2.0).max(1.0);
            let h = (rect.height() - pad * 2.0).max(1.0);
            let n = samples.len();
            let pts: Vec<egui::Pos2> = samples
                .iter()
                .enumerate()
                .map(|(i, &val)| {
                    let t = i as f32 / (n - 1) as f32;
                    let norm = (val / 100.0).clamp(0.0, 1.0);
                    egui::pos2(rect.left() + pad + t * w, rect.bottom() - pad - norm * h)
                })
                .collect();

            let fill_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
            let base_y = rect.bottom() - pad;
            for seg in pts.windows(2) {
                let poly = vec![
                    seg[0],
                    seg[1],
                    egui::pos2(seg[1].x, base_y),
                    egui::pos2(seg[0].x, base_y),
                ];
                painter.add(egui::Shape::convex_polygon(poly, fill_col, Stroke::NONE));
            }

            let glow_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 65);
            painter.add(egui::Shape::line(pts.clone(), Stroke::new(5.0_f32, glow_col)));
            painter.add(egui::Shape::line(pts.clone(), Stroke::new(2.1_f32, color)));
            if let Some(&last) = pts.last() {
                painter.circle_filled(last, 6.0, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70));
                painter.circle_filled(last, 3.3, mix(color, Color32::WHITE, 0.35));
            }
        }
    });
}

pub fn draw_brand_header(ui: &mut egui::Ui, is_portable: bool, subtitle: &str) {
    let p = palette();
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(40.0, 40.0), egui::Sense::hover());
        let painter = ui.painter();

        painter.rect_filled(
            r.expand(3.0),
            CornerRadius::same(14),
            Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 38),
        );

        painter.rect_filled(r, CornerRadius::same(12), p.accent);

        let top_gloss = egui::Rect::from_min_size(r.min, egui::vec2(r.width(), r.height() * 0.48));
        painter.rect_filled(
            top_gloss,
            CornerRadius { nw: 12, ne: 12, sw: 4, se: 4 },
            Color32::from_white_alpha(28),
        );
        painter.rect_stroke(
            r,
            CornerRadius::same(12),
            Stroke::new(1.0_f32, Color32::from_white_alpha(60)),
            egui::StrokeKind::Inside,
        );

        let cy = r.center().y + 1.0;
        let lx = r.left() + 7.0;
        let w = r.width() - 14.0;
        let wave = vec![
            egui::pos2(lx, cy),
            egui::pos2(lx + w * 0.24, cy),
            egui::pos2(lx + w * 0.38, cy - 9.5),
            egui::pos2(lx + w * 0.54, cy + 8.0),
            egui::pos2(lx + w * 0.68, cy - 3.5),
            egui::pos2(lx + w * 0.78, cy),
            egui::pos2(lx + w, cy),
        ];
        painter.add(egui::Shape::line(
            wave.clone(),
            Stroke::new(3.6_f32, Color32::from_white_alpha(55)),
        ));
        painter.add(egui::Shape::line(wave, Stroke::new(2.1_f32, Color32::WHITE)));

        painter.circle_filled(egui::pos2(lx + w * 0.38, cy - 9.5), 2.3, Color32::from_rgb(167, 243, 208));

        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                let mut job = egui::text::LayoutJob::default();
                job.append(
                    "Sys",
                    0.0,
                    egui::TextFormat {
                        font_id: FontId::proportional(20.0),
                        color: p.text,
                        ..Default::default()
                    },
                );
                job.append(
                    "Pulse",
                    0.0,
                    egui::TextFormat {
                        font_id: FontId::proportional(20.0),
                        color: p.accent,
                        ..Default::default()
                    },
                );
                ui.label(job);

                let badge_txt = if is_portable { "PORTABLE" } else { "v1.0" };
                let badge_col = if is_portable { p.warning } else { p.accent };
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(badge_col.r(), badge_col.g(), badge_col.b(), 36))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(badge_col.r(), badge_col.g(), badge_col.b(), 95)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(6, 1))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(badge_txt).size(10.5).strong().color(badge_col));
                    });
            });
            ui.label(egui::RichText::new(subtitle).size(11.5).color(p.text_dim));
        });
    });
}

pub fn accent_swatch(ui: &mut egui::Ui, preset: AccentPreset, label: &str, selected: bool) -> egui::Response {
    let p = palette();
    let (sw_col, _) = accent_color_for(preset, DARK.load(Ordering::Relaxed));
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let r = if resp.hovered() { 11.5 } else { 10.5 };
        ui.painter().circle_filled(rect.center(), r, sw_col);
        if selected {
            ui.painter().circle_stroke(rect.center(), 13.0, Stroke::new(2.0_f32, p.text));
            ui.painter().circle_filled(rect.center(), 3.8, Color32::WHITE);
        }
    }
    resp.on_hover_text(label)
}

pub fn build_app_icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];

    let pts: [(f32, f32); 7] = [
        (12.0, 34.0),
        (23.0, 34.0),
        (29.0, 17.0),
        (36.5, 46.0),
        (42.5, 27.0),
        (47.0, 34.0),
        (52.0, 34.0),
    ];

    let seg_dist = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let (vx, vy) = (bx - ax, by - ay);
        let (wx, wy) = (px - ax, py - ay);
        let l2 = vx * vx + vy * vy;
        let t = if l2 > 0.0 { ((wx * vx + wy * vy) / l2).clamp(0.0, 1.0) } else { 0.0 };
        let (dx, dy) = (px - (ax + t * vx), py - (ay + t * vy));
        (dx * dx + dy * dy).sqrt()
    };

    for y in 0..N {
        for x in 0..N {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);

            let (qx, qy) = ((fx - 32.0).abs() - 14.0, (fy - 32.0).abs() - 14.0);
            let sdf = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.min(0.0).max(qy.min(0.0)) - 15.0;
            let bg_alpha = (0.5 - sdf).clamp(0.0, 1.0);
            if bg_alpha <= 0.0 {
                continue;
            }

            let g = ((fx + fy) / 128.0).clamp(0.0, 1.0);
            let mut r = 138.0 * (1.0 - g) + 86.0 * g;
            let mut gr = 104.0 * (1.0 - g) + 148.0 * g;
            let mut b = 255.0;

            let mut d = f32::MAX;
            for w in pts.windows(2) {
                d = d.min(seg_dist(fx, fy, w[0].0, w[0].1, w[1].0, w[1].1));
            }
            let glow = (1.0 - (d / 5.0)).clamp(0.0, 1.0) * 0.35;
            let core = (2.35 - d).clamp(0.0, 1.0);
            let w_mix = (glow + core).clamp(0.0, 1.0);

            r = r * (1.0 - w_mix) + 255.0 * w_mix;
            gr = gr * (1.0 - w_mix) + 255.0 * w_mix;
            b = b * (1.0 - w_mix) + 255.0 * w_mix;

            let idx = (y * N + x) * 4;
            rgba[idx] = r.round() as u8;
            rgba[idx + 1] = gr.round() as u8;
            rgba[idx + 2] = b.round() as u8;
            rgba[idx + 3] = (bg_alpha * 255.0).round() as u8;
        }
    }

    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_colors_and_validates_presets() {
        assert_eq!(parse_hex_color("#1e1e2e"), Some(Color32::from_rgb(0x1e, 0x1e, 0x2e)));
        assert_eq!(parse_hex_color("cba6f7"), Some(Color32::from_rgb(0xcb, 0xa6, 0xf7)));
        assert_eq!(parse_hex_color("#ffffff80"), Some(Color32::from_rgba_unmultiplied(255, 255, 255, 128)));
        assert_eq!(parse_hex_color("invalid"), None);

        let presets = builtin_theme_presets();
        assert_eq!(presets.len(), 5);
        for (_, def) in presets {
            assert!(parse_hex_color(&def.bg).is_some());
            assert!(parse_hex_color(&def.accent).is_some());
            assert!(parse_hex_color(&def.text).is_some());
        }
    }
}

