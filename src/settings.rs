// Модуль настроек приложения с поддержкой портативного режима (Portable Mode).
// Если рядом с SysPulse.exe лежит файл `portable.flag`, все настройки и снимки
// сохраняются прямо в папке программы (удобно для запуска с флешки).

use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl Default for ThemeMode {
    fn default() -> Self {
        ThemeMode::Dark
    }
}

/// Набор фирменных акцентных цветов интерфейса
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccentPreset {
    Indigo,
    Emerald,
    Cyan,
    Amber,
    Crimson,
}

impl Default for AccentPreset {
    fn default() -> Self {
        AccentPreset::Indigo
    }
}

/// Режим расположения навигации: классическое боковое меню (Макет 2) или верхняя панель + 3-колоночный дашборд (Макет 3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NavLayout {
    Sidebar,
    TopBar,
}

impl Default for NavLayout {
    fn default() -> Self {
        NavLayout::Sidebar
    }
}

fn default_ui_scale() -> f32 {
    1.0
}

fn default_true() -> bool {
    true
}

fn default_glass_strength() -> f32 {
    0.65
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub lang: Lang,
    pub theme: ThemeMode,
    pub selected_preset_ids: Vec<String>,
    pub min_age_hours: u64,
    pub anonymize_ai_export: bool,
    pub github_repo_url: String,
    #[serde(default)]
    pub vt_api_key: String,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    #[serde(default)]
    pub liquid_glass: bool,
    /// Сила прозрачности Liquid Glass (0.15 = почти непрозрачное стекло, 1.0 = максимальная прозрачность)
    #[serde(default = "default_glass_strength")]
    pub glass_strength: f32,
    #[serde(default)]
    pub accent: AccentPreset,
    #[serde(default)]
    pub custom_titlebar: bool,
    /// ID встроенного пресета (например, `builtin:catppuccin_mocha`) или имя `.json`-файла из папки `themes/`.
    /// Пустая строка — стандартная тема (Тёмная / Светлая).
    #[serde(default)]
    pub custom_theme: String,
    #[serde(default = "default_true")]
    pub animations_enabled: bool,
    #[serde(default)]
    pub animations_prompted: bool,
    #[serde(default)]
    pub nav_layout: NavLayout,
    #[serde(default = "default_true")]
    pub bg_grid: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            lang: Lang::Ru,
            theme: ThemeMode::Dark,
            selected_preset_ids: vec![
                "user_temp".into(),
                "win_temp".into(),
                "wer".into(),
                "thumbnails".into(),
                "dx_cache".into(),
                "nvidia_cache".into(),
                "amd_cache".into(),
            ],
            min_age_hours: 0,
            anonymize_ai_export: true,
            github_repo_url: "https://github.com/NVReXD/SysPulse".into(),
            vt_api_key: String::new(),
            ui_scale: 1.0,
            liquid_glass: false,
            glass_strength: 0.65,
            accent: AccentPreset::Indigo,
            custom_titlebar: false,
            custom_theme: String::new(),
            animations_enabled: true,
            animations_prompted: false,
            nav_layout: NavLayout::Sidebar,
            bg_grid: true,
        }
    }
}

pub struct SettingsService {
    pub base_dir: PathBuf,
    pub is_portable: bool,
}

impl SettingsService {
    /// Определяет рабочую директорию настроек:
    /// при наличии `portable.flag` рядом с .exe включается портативный режим.
    pub fn new() -> Self {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));

        if exe_dir.join("portable.flag").exists() {
            let data_dir = exe_dir.join("SysPulseData");
            let _ = fs::create_dir_all(&data_dir);
            return Self {
                base_dir: data_dir,
                is_portable: true,
            };
        }

        let local_app = env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| exe_dir.clone());
        let data_dir = local_app.join("SysPulse");
        let _ = fs::create_dir_all(&data_dir);
        Self {
            base_dir: data_dir,
            is_portable: false,
        }
    }

    pub fn settings_path(&self) -> PathBuf {
        self.base_dir.join("settings.json")
    }

    pub fn debug_log_path(&self) -> PathBuf {
        self.base_dir.join("syspulse_debug.log")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        let d = self.base_dir.join("snapshots");
        let _ = fs::create_dir_all(&d);
        d
    }

    pub fn themes_dir(&self) -> PathBuf {
        let d = self.base_dir.join("themes");
        let _ = fs::create_dir_all(&d);
        d
    }

    pub fn load(&self) -> AppSettings {
        fs::read_to_string(self.settings_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, settings: &AppSettings) {
        if let Ok(json) = serde_json::to_string_pretty(settings) {
            let _ = fs::write(self.settings_path(), json);
        }
    }
}
