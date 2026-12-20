// Модуль 1: Очистка и аудит кэша (адаптация CacheCleaner с нейтральными пресетами)
// + Многопоточный поиск Топ-20 самых тяжёлых файлов и папок на диске (строго по нажатию кнопки).

use crate::win32::is_reparse_point;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanMode {
    DryRun,
    Clean,
}

#[derive(Debug, Clone)]
pub struct CleanPreset {
    pub id: &'static str,
    pub name_ru: &'static str,
    pub name_en: &'static str,
    pub category_ru: &'static str,
    pub paths: Vec<PathBuf>,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanStats {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeavyItem {
    pub path: PathBuf,
    pub bytes: u64,
    pub is_dir: bool,
}

/// Форматирует размер в байтах в читаемый вид (КБ / МБ / ГБ)
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.1} МБ", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ", b / KB)
    } else {
        format!("{} Б", bytes)
    }
}

/// Формирует безопасный набор пресетов очистки Windows (без упоминания заблокированных сервисов)
pub fn build_presets() -> Vec<CleanPreset> {
    let local = env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let roaming = env::var("APPDATA").map(PathBuf::from).unwrap_or_default();
    let temp = env::temp_dir();
    let win_dir = env::var("SystemRoot").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(r"C:\Windows"));

    vec![
        CleanPreset {
            id: "user_temp",
            name_ru: "Временные файлы пользователя (Temp)",
            name_en: "User Temp Files",
            category_ru: "Система",
            paths: vec![temp],
            requires_admin: false,
        },
        CleanPreset {
            id: "win_temp",
            name_ru: "Системные временные файлы (Windows\\Temp)",
            name_en: "Windows System Temp",
            category_ru: "Система",
            paths: vec![win_dir.join("Temp")],
            requires_admin: true,
        },
        CleanPreset {
            id: "wer",
            name_ru: "Отчёты об ошибках Windows (WER)",
            name_en: "Windows Error Reports (WER)",
            category_ru: "Система",
            paths: vec![
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"),
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"),
                local.join(r"Microsoft\Windows\WER\ReportArchive"),
            ],
            requires_admin: true,
        },
        CleanPreset {
            id: "win_update",
            name_ru: "Кэш загрузок обновлений Windows",
            name_en: "Windows Update Download Cache",
            category_ru: "Система",
            paths: vec![win_dir.join(r"SoftwareDistribution\Download")],
            requires_admin: true,
        },
        CleanPreset {
            id: "thumbnails",
            name_ru: "Кэш миниатюр Проводника",
            name_en: "Explorer Thumbnail Cache",
            category_ru: "Система",
            paths: vec![local.join(r"Microsoft\Windows\Explorer")],
            requires_admin: false,
        },
        CleanPreset {
            id: "edge_cache",
            name_ru: "Кэш браузера Microsoft Edge",
            name_en: "Microsoft Edge Cache",
            category_ru: "Браузеры",
            paths: vec![local.join(r"Microsoft\Edge\User Data\Default\Cache\Cache_Data")],
            requires_admin: false,
        },
        CleanPreset {
            id: "chrome_cache",
            name_ru: "Кэш браузера Google Chrome",
            name_en: "Google Chrome Cache",
            category_ru: "Браузеры",
            paths: vec![local.join(r"Google\Chrome\User Data\Default\Cache\Cache_Data")],
            requires_admin: false,
        },
        CleanPreset {
            id: "dx_cache",
            name_ru: "Кэш шейдеров DirectX (D3DSCache)",
            name_en: "DirectX Shader Cache",
            category_ru: "GPU и Шейдеры",
            paths: vec![local.join("D3DSCache")],
            requires_admin: false,
        },
        CleanPreset {
            id: "nvidia_cache",
            name_ru: "Кэш шейдеров NVIDIA (DXCache / GLCache)",
            name_en: "NVIDIA Shader Cache",
            category_ru: "GPU и Шейдеры",
            paths: vec![local.join(r"NVIDIA\DXCache"), local.join(r"NVIDIA\GLCache")],
            requires_admin: false,
        },
        CleanPreset {
            id: "amd_cache",
            name_ru: "Кэш шейдеров AMD (DxCache / VkCache)",
            name_en: "AMD Shader Cache",
            category_ru: "GPU и Шейдеры",
            paths: vec![local.join(r"AMD\DxCache"), local.join(r"AMD\VkCache")],
            requires_admin: false,
        },
        CleanPreset {
            id: "dev_caches",
            name_ru: "Кэши инструментов разработки (npm / pip / Cargo)",
            name_en: "Developer Caches (npm / pip / Cargo)",
            category_ru: "Разработка",
            paths: vec![
                local.join(r"pip\Cache"),
                roaming.join("npm-cache"),
            ],
            requires_admin: false,
        },
    ]
}

/// Выполняет анализ (DryRun) или безопасную очистку (Clean) одного пресета с защитой от симлинков
pub fn process_preset(
    preset: &CleanPreset,
    mode: CleanMode,
    min_age_hours: u64,
    cancel: &Arc<AtomicBool>,
) -> CleanStats {
    let mut stats = CleanStats::default();
    let mut visited = HashSet::new();
    let now = SystemTime::now();
    let min_age = Duration::from_secs(min_age_hours.saturating_mul(3600));

    for root in &preset.paths {
        if cancel.load(Ordering::Relaxed) || !root.exists() {
            continue;
        }
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if !visited.insert(canon) {
            continue;
        }

        // follow_links(false) гарантирует, что программа не выйдет по симлинку в системные папки
        for entry in WalkDir::new(root).follow_links(false).into_iter().filter_map(|e| e.ok()) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let path = entry.path();
            if path == root {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(path) else {
                stats.skipped += 1;
                continue;
            };
            if is_reparse_point(&meta) {
                stats.skipped += 1;
                continue;
            }
            if !meta.is_file() {
                continue;
            }

            // Проверка фильтра возраста файла (если задан)
            if min_age_hours > 0 {
                if let Ok(modified) = meta.modified() {
                    if let Ok(age) = now.duration_since(modified) {
                        if age < min_age {
                            stats.skipped += 1;
                            continue;
                        }
                    }
                }
            }

            let size = meta.len();
            match mode {
                CleanMode::DryRun => {
                    stats.files += 1;
                    stats.bytes += size;
                }
                CleanMode::Clean => match fs::remove_file(path) {
                    Ok(_) => {
                        stats.files += 1;
                        stats.bytes += size;
                    }
                    Err(_) => {
                        // Занятые системой файлы безопасно пропускаются
                        stats.skipped += 1;
                    }
                },
            }
        }
    }
    stats
}

/// Многопоточный поиск Топ-20 самых тяжёлых файлов в указанной директории (например, профиль пользователя)
/// Запускается СТРОГО по ручному нажатию кнопки пользователем.
pub fn scan_top_heavy_files(root: &Path, limit: usize) -> Vec<HeavyItem> {
    let entries: Vec<PathBuf> = fs::read_dir(root)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();

    let mut all_files: Vec<HeavyItem> = entries
        .par_iter()
        .flat_map_iter(|sub| {
            WalkDir::new(sub)
                .follow_links(false)
                .max_depth(6)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let meta = fs::symlink_metadata(e.path()).ok()?;
                    if is_reparse_point(&meta) || !meta.is_file() {
                        return None;
                    }
                    let len = meta.len();
                    // Игнорируем мелкие файлы до 10 МБ для экономии памяти
                    if len >= 10 * 1024 * 1024 {
                        Some(HeavyItem {
                            path: e.path().to_path_buf(),
                            bytes: len,
                            is_dir: false,
                        })
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    all_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    all_files.truncate(limit);
    all_files
}
