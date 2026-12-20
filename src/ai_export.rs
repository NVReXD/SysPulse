// Модуль «Светофор здоровья ПК», AI Export (3 формата + обезличивание),
// локальная история снимков «До / После» и Diff-сравнение двух JSON-отчётов.

use crate::diagnostics::{BenchmarkResults, SystemDiagnostics};
use crate::logs_crash::{CrashReport, LogSummary, WinEventEntry};
use crate::security::SecurityAudit;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiExportFormat {
    MarkdownPrompt,
    CleanMarkdown,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub created_at: String,
    #[serde(default)]
    pub pc_host: String,
    #[serde(default)]
    pub pc_user: String,
    pub health_score: u8,
    pub health_reasons: Vec<String>,
    pub diagnostics: SystemDiagnostics,
    pub benchmarks: BenchmarkResults,
    pub security: SecurityAudit,
    pub crash_count: usize,
    pub recent_crashes: Vec<CrashReport>,
    #[serde(default)]
    pub recent_win_events: Vec<WinEventEntry>,
    #[serde(default)]
    pub inspected_crashes: Vec<LogSummary>,
}

/// Вычисляет общий «Светофор здоровья ПК» (0-100%) и список конкретных причин, почему статус не зелёный
pub fn compute_health_score(
    diag: &SystemDiagnostics,
    sec: &SecurityAudit,
    crashes: &[CrashReport],
) -> (u8, Vec<String>) {
    let mut score: i32 = 100;
    let mut reasons = Vec::new();

    if diag.microcode.is_outdated {
        score -= 20;
        reasons.push(format!(
            "Устаревший микрокод Intel ({}) — рекомендуется обновить BIOS (Vmin Shift)",
            diag.microcode.revision_hex
        ));
    }
    if diag.c_total_gb > 0.0 && diag.c_free_gb < 15.0 {
        score -= 15;
        reasons.push(format!("Мало свободного места на диске C: ({:.1} ГБ)", diag.c_free_gb));
    }
    if !diag.smart_healthy {
        score -= 25;
        reasons.push("Предупреждение S.M.A.R.T. по состоянию накопителя".into());
    }
    if !diag.energy.ssd_trim_enabled {
        score -= 10;
        reasons.push("Отключена команда TRIM для SSD (ускоренный износ ячеек NAND)".into());
    }
    if let Some(w) = diag.energy.wear_pct {
        if w >= 35.0 {
            score -= 10;
            reasons.push(format!("Высокий физический износ аккумулятора ({:.1}%)", w));
        }
    }
    if !diag.problem_devices.is_empty() {
        score -= 10;
        reasons.push(format!("Проблемных устройств с ошибкой драйвера: {}", diag.problem_devices.len()));
    }
    for item in &sec.shield_items {
        if !item.is_ok {
            score -= 10;
            reasons.push(format!("{}: {}", item.title, item.status));
        }
    }
    if !sec.miner_warnings.is_empty() {
        score -= 25;
        reasons.push(format!("Найдены признаки подозрительной активности / майнеров ({})", sec.miner_warnings.len()));
    }
    if !sec.masquerade_alerts.is_empty() {
        score -= 25;
        reasons.push(format!("Обнаружена маскировка процессов под системные службы ({})", sec.masquerade_alerts.len()));
    }
    let bsod_count = crashes.iter().filter(|c| c.source.contains("BSOD")).count();
    if bsod_count > 0 {
        score -= 15;
        reasons.push(format!("Обнаружены дампы синих экранов (BSOD Minidump): {}", bsod_count));
    }

    (score.clamp(0, 100) as u8, reasons)
}

/// Регистронезависимая замена ASCII-подстроки (для имён ПК и пользователей в любом регистре, например в `hosts`)
fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay_low = haystack.to_lowercase();
    let ndl_low = needle.to_lowercase();
    if hay_low.len() != haystack.len() {
        return haystack.replace(needle, replacement);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut start = 0;
    while let Some(pos) = hay_low[start..].find(&ndl_low) {
        let abs = start + pos;
        out.push_str(&haystack[start..abs]);
        out.push_str(replacement);
        start = abs + needle.len();
    }
    out.push_str(&haystack[start..]);
    out
}

/// Автоматически обезличивает текст отчёта перед отправкой в нейросеть
/// (скрывает имя пользователя Windows, имя компьютера и IPv4-адреса — с учётом регистра).
pub fn anonymize_text(input: &str, username: &str, hostname: &str) -> String {
    let mut out = input.to_string();
    if !username.is_empty() {
        out = replace_case_insensitive(&out, &format!("\\Users\\{}", username), "\\Users\\<USER>");
        out = replace_case_insensitive(&out, &format!("/Users/{}", username), "/Users/<USER>");
        out = replace_case_insensitive(&out, username, "<USER>");
    }
    if !hostname.is_empty() {
        out = replace_case_insensitive(&out, hostname, "<PC_NAME>");
    }
    // Простая замена IPv4-адресов на <IP> (кроме версий драйверов вида 10.0.22621)
    let mut result = String::with_capacity(out.len());
    for token in out.split_inclusive(|c: char| c.is_whitespace() || c == ',' || c == '"' || c == ')') {
        let clean = token.trim_end_matches(|c: char| c.is_whitespace() || c == ',' || c == '"' || c == ')');
        if is_ipv4_like(clean) && !clean.starts_with("10.0.") && !clean.starts_with("127.0.") {
            let suffix = &token[clean.len()..];
            result.push_str("<IP>");
            result.push_str(suffix);
        } else {
            result.push_str(token);
        }
    }
    result
}

fn is_ipv4_like(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// Формирует текст отчёта для нейросети в одном из 3 выбранных форматов
pub fn build_ai_report(snapshot: &SystemSnapshot, format: AiExportFormat, anonymize: bool) -> String {
    let raw = match format {
        AiExportFormat::Json => serde_json::to_string_pretty(snapshot).unwrap_or_default(),
        AiExportFormat::CleanMarkdown => format_markdown_body(snapshot),
        AiExportFormat::MarkdownPrompt => format!(
            "Ты — опытный системный инженер Windows. Проанализируй следующий диагностический отчёт из утилиты SysPulse, \
             выяви вероятные причины сбоев, тормозов или рисков безопасности и предложи пошаговый план исправления.\n\n{}",
            format_markdown_body(snapshot)
        ),
    };

    if anonymize {
        let user = env::var("USERNAME").unwrap_or_default();
        let host = env::var("COMPUTERNAME").unwrap_or_default();
        anonymize_text(&raw, &user, &host)
    } else {
        raw
    }
}

fn format_markdown_body(s: &SystemSnapshot) -> String {
    let host_disp = if s.pc_host.is_empty() { "н/д" } else { &s.pc_host };
    let user_disp = if s.pc_user.is_empty() { "н/д" } else { &s.pc_user };
    let mut md = format!(
        "# Системный отчёт SysPulse ({})\n\
         - **ПК / Пользователь:** {} / {}\n\
         - **Индекс здоровья:** {} / 100\n\
         - **ОС:** {}\n\
         - **CPU:** {} (микрокод: {}, устарел: {})\n\
         - **Материнская плата:** {} (BIOS: {})\n\
         - **GPU:** {} (драйвер: {})\n\
         - **RAM:** {:.1} / {:.1} ГБ | **Диск C::** свободно {:.1} / {:.1} ГБ\n\
         - **S.M.A.R.T.:** {} | **SSD TRIM:** {}\n\
         - **Энергоэффективность / АКБ:** износ={:?}%, рекомендация: {}\n\
         - **Таймер ядра NT (ntdll):** {:.3} мс ({})\n\
         - **Время загрузки (Event ID 100):** {:?} сек\n\
         - **Игровая готовность:** {}, HAGS={}, GameMode={}, Питание={}\n",
        s.created_at,
        host_disp,
        user_disp,
        s.health_score,
        s.diagnostics.os_version,
        s.diagnostics.microcode.cpu_name,
        s.diagnostics.microcode.revision_hex,
        s.diagnostics.microcode.is_outdated,
        s.diagnostics.motherboard,
        s.diagnostics.bios_version,
        s.diagnostics.gpu_name,
        s.diagnostics.gpu_driver,
        s.diagnostics.ram_used_gb,
        s.diagnostics.ram_total_gb,
        s.diagnostics.c_free_gb,
        s.diagnostics.c_total_gb,
        s.diagnostics.smart_summary,
        s.diagnostics.energy.ssd_trim_enabled,
        s.diagnostics.energy.wear_pct,
        s.diagnostics.energy.recommendation,
        s.diagnostics.kernel_timer.current_ms,
        s.diagnostics.kernel_timer.status_note,
        s.diagnostics.boot_time_sec,
        s.diagnostics.gaming.refresh_rate_hz,
        s.diagnostics.gaming.hags_enabled,
        s.diagnostics.gaming.game_mode_enabled,
        s.diagnostics.gaming.power_plan,
    );

    if !s.health_reasons.is_empty() {
        md.push_str("\n## Предупреждения здоровья ПК\n");
        for r in &s.health_reasons {
            md.push_str(&format!("- {}\n", r));
        }
    }

    md.push_str("\n## Сводка по безопасности\n");
    for item in &s.security.shield_items {
        md.push_str(&format!("- {}: {}\n", item.title, item.status));
    }
    md.push_str(&format!(
        "- Автозагрузка (Run): {} записей | Нестандартных строк в hosts: {} | Подозрений на майнеры: {} | Маскировка процессов: {}\n",
        s.security.startup_entries.len(),
        s.security.hosts_custom_lines.len(),
        s.security.miner_warnings.len(),
        s.security.masquerade_alerts.len()
    ));

    if !s.security.startup_entries.is_empty() {
        md.push_str("\n### Фрагмент автозагрузки (до 5 записей)\n");
        for st in s.security.startup_entries.iter().take(5) {
            let p_disp = if st.exe_path.is_empty() { &st.command } else { &st.exe_path };
            md.push_str(&format!("- [{}] {}: {}\n", st.scope, st.name, p_disp));
        }
    }

    if !s.security.hosts_custom_lines.is_empty() {
        md.push_str("\n### Нестандартные строки в hosts (до 5)\n");
        for h in s.security.hosts_custom_lines.iter().take(5) {
            md.push_str(&format!("- {}\n", h));
        }
    }

    md.push_str("\n## Последние краш-репорты (Minidump / WER)\n");
    if s.recent_crashes.is_empty() {
        md.push_str("- Краш-дампы (BSOD Minidump / WER) не обнаружены.\n");
    } else {
        for c in s.recent_crashes.iter().take(10) {
            md.push_str(&format!(
                "- [{}] {} ({}, {}) — {}\n",
                c.source,
                c.app_or_module,
                c.event_type,
                c.timestamp,
                c.path
            ));
        }
    }

    if !s.recent_win_events.is_empty() {
        md.push_str(&format!(
            "\n## Критические события Windows и LiveKernelEvent ({} шт., показаны первые 10)\n",
            s.recent_win_events.len()
        ));
        for ev in s.recent_win_events.iter().take(10) {
            md.push_str(&format!(
                "- [{}] {} | {} (ID {}) — {}\n",
                ev.level, ev.time_created, ev.provider, ev.event_id, ev.message
            ));
        }
    }

    if !s.inspected_crashes.is_empty() {
        md.push_str(&format!(
            "\n## Подробный разбор прикреплённых краш-репортов / логов ({} шт.)\n",
            s.inspected_crashes.len()
        ));
        for (idx, insp) in s.inspected_crashes.iter().enumerate() {
            md.push_str(&format!("\n### {}. {} ({})\n", idx + 1, insp.file_name, insp.file_path));
            for line in &insp.sample_errors {
                md.push_str(&format!("- {}\n", line));
            }
        }
    }
    md
}

/// Сохраняет текущий снимок системы в JSON-файл в папке снимков
pub fn save_snapshot(dir: &Path, snap: &SystemSnapshot) -> Option<String> {
    let fname = format!("snapshot_{}.json", Local::now().format("%Y%m%d_%H%M%S"));
    let path = dir.join(&fname);
    if let Ok(json) = serde_json::to_string_pretty(snap) {
        if fs::write(&path, json).is_ok() {
            return Some(path.display().to_string());
        }
    }
    None
}

/// Сравнивает два снимка системы (До / После) и возвращает список отличий
pub fn diff_snapshots(old: &SystemSnapshot, new: &SystemSnapshot) -> Vec<String> {
    let mut diffs = Vec::new();
    let dh = new.health_score as i32 - old.health_score as i32;
    if dh != 0 {
        diffs.push(format!("Индекс здоровья: {} -> {} ({:+})", old.health_score, new.health_score, dh));
    }
    let dc = ((new.diagnostics.c_free_gb - old.diagnostics.c_free_gb) * 10.0).round() / 10.0;
    if dc.abs() >= 0.1 {
        diffs.push(format!("Свободно на C:: {:.1} ГБ -> {:.1} ГБ ({:+.1} ГБ)", old.diagnostics.c_free_gb, new.diagnostics.c_free_gb, dc));
    }
    if old.security.startup_entries.len() != new.security.startup_entries.len() {
        diffs.push(format!("Автозагрузка: {} -> {} записей", old.security.startup_entries.len(), new.security.startup_entries.len()));
    }
    if old.security.hosts_custom_lines.len() != new.security.hosts_custom_lines.len() {
        diffs.push(format!("Строки в hosts: {} -> {}", old.security.hosts_custom_lines.len(), new.security.hosts_custom_lines.len()));
    }
    if old.crash_count != new.crash_count {
        diffs.push(format!("Краш-репорты: {} -> {}", old.crash_count, new.crash_count));
    }
    if diffs.is_empty() {
        diffs.push("Существенных изменений между снимками не обнаружено.".into());
    }
    diffs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymizes_username_hostname_and_ip() {
        let raw = r"Path: C:\Users\Arsentiy\Desktop\file.txt on DESKTOP-999 from 192.168.1.55";
        let clean = anonymize_text(raw, "Arsentiy", "DESKTOP-999");
        assert!(!clean.contains("Arsentiy"));
        assert!(!clean.contains("DESKTOP-999"));
        assert!(!clean.contains("192.168.1.55"));
        assert!(clean.contains("<USER>"));
        assert!(clean.contains("<PC_NAME>"));
        assert!(clean.contains("<IP>"));
    }
}
