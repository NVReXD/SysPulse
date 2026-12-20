// Модуль 4: Быстрый парсер больших логов (.log / .txt) и анализ краш-репортов Windows (Minidump / Report.wer).

use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogSummary {
    pub file_name: String,
    pub file_path: String,
    pub total_lines: usize,
    pub errors: usize,
    pub warnings: usize,
    pub crashes: usize,
    pub sample_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReport {
    pub source: String, // Minidump / WER
    pub app_or_module: String,
    pub event_type: String,
    pub timestamp: String,
    pub path: String,
}

/// Потоково разбирает текстовый лог-файл любого размера без загрузки целиком в ОЗУ
pub fn analyze_log_file(path: &Path) -> LogSummary {
    let mut sum = LogSummary {
        file_name: path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
        file_path: path.display().to_string(),
        ..Default::default()
    };
    let Ok(file) = File::open(path) else {
        return sum;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().flatten() {
        sum.total_lines += 1;
        let upper = line.to_uppercase();
        if upper.contains("CRASH") || upper.contains("FATAL") || upper.contains("BUGCHECK") {
            sum.crashes += 1;
            if sum.sample_errors.len() < 40 {
                sum.sample_errors.push(format!("[Строка {}] {}", sum.total_lines, line));
            }
        } else if upper.contains("ERROR") || upper.contains("EXCEPTION") {
            sum.errors += 1;
            if sum.sample_errors.len() < 40 {
                sum.sample_errors.push(format!("[Строка {}] {}", sum.total_lines, line));
            }
        } else if upper.contains("WARN") {
            sum.warnings += 1;
        }
    }
    sum
}

/// Парсит содержимое файла Report.wer (формат ключ=значение Windows Error Reporting)
pub fn parse_wer_content(content: &str, path_str: &str) -> CrashReport {
    let mut app = "Неизвестно".to_string();
    let mut event_type = "AppCrash".to_string();
    let mut fault_mod = String::new();
    let mut timestamp = "н/д".to_string();

    for line in content.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("AppName=") { app = v.to_string(); }
        else if let Some(v) = l.strip_prefix("EventType=") { event_type = v.to_string(); }
        else if let Some(v) = l.strip_prefix("Sig[3].Value=") { fault_mod = v.to_string(); }
        else if let Some(v) = l.strip_prefix("EventTime=") { timestamp = v.to_string(); }
    }

    let app_or_module = if !fault_mod.is_empty() {
        format!("{} (модуль: {})", app, fault_mod)
    } else {
        app
    };

    CrashReport {
        source: "WER".into(),
        app_or_module,
        event_type,
        timestamp,
        path: path_str.to_string(),
    }
}

/// Сканирует Minidump (BSOD) и архив отчётов WER Windows
pub fn scan_crash_reports() -> Vec<CrashReport> {
    let mut reports = Vec::new();

    // 1. Поиск BSOD-дампов (C:\Windows\Minidump)
    let minidump_dir = PathBuf::from(r"C:\Windows\Minidump");
    if let Ok(entries) = fs::read_dir(&minidump_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("dmp")).unwrap_or(false) {
                reports.push(CrashReport {
                    source: "BSOD Minidump".into(),
                    app_or_module: p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                    event_type: "BlueScreen / Kernel Crash".into(),
                    timestamp: "См. дату файла".into(),
                    path: p.display().to_string(),
                });
            }
        }
    }

    // 2. Поиск отчётов WER (Report.wer)
    let local = env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let wer_dirs = [
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"),
        local.join(r"Microsoft\Windows\WER\ReportArchive"),
    ];

    for dir in wer_dirs {
        if !dir.exists() {
            continue;
        }
        for entry in WalkDir::new(dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
            if reports.len() >= 40 {
                break;
            }
            if entry.file_name().to_string_lossy().eq_ignore_ascii_case("Report.wer") {
                if let Ok(bytes) = fs::read(entry.path()) {
                    // WER-файлы часто бывают в UTF-16LE или UTF-8
                    let text = decode_wer_bytes(&bytes);
                    reports.push(parse_wer_content(&text, &entry.path().display().to_string()));
                }
            }
        }
    }

    reports
}

fn decode_wer_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// Разбирает выбранный краш-репорт (Report.wer в UTF-16LE/UTF-8 или BSOD .dmp) в подробную читаемую сводку
pub fn inspect_crash_report(path: &Path) -> LogSummary {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let fpath = path.display().to_string();
    let lower = fname.to_lowercase();

    if lower.ends_with(".dmp") {
        let mut sum = LogSummary {
            file_name: fname,
            file_path: fpath,
            crashes: 1,
            ..Default::default()
        };
        if let Ok(bytes) = fs::read(path) {
            sum.total_lines = bytes.len() / 1024;
            let header = if bytes.starts_with(b"PAGEDU64") {
                "Kernel/Minidump 64-bit (PAGEDU64)"
            } else if bytes.starts_with(b"MDMP") {
                "User-mode Minidump (MDMP)"
            } else {
                "Бинарный дамп памяти Windows"
            };
            sum.sample_errors.push(format!("Тип дампа: {} | Размер: {} КБ", header, bytes.len() / 1024));

            // Извлекаем уникальные упоминания драйверов (.sys) из ASCII-строк дампа (до 20 штук)
            let mut drivers = Vec::new();
            let mut cur = String::new();
            for &b in bytes.iter().take(512 * 1024) {
                if b.is_ascii_graphic() {
                    cur.push(b as char);
                } else {
                    if cur.len() >= 5 && cur.len() <= 48 && cur.to_lowercase().ends_with(".sys") {
                        if !drivers.contains(&cur) && drivers.len() < 20 {
                            drivers.push(cur.clone());
                        }
                    }
                    cur.clear();
                }
            }
            if !drivers.is_empty() {
                sum.sample_errors.push(format!("Упомянутые модули/драйверы в дампе: {}", drivers.join(", ")));
            } else {
                sum.sample_errors.push("Для глубокого разбора стека BSOD рекомендуется WinDbg.".into());
            }
        } else {
            sum.sample_errors.push("Нет прав на чтение .dmp файла — попробуйте перезапустить SysPulse от имени администратора.".into());
        }
        return sum;
    }

    // Разбор текстового файла Report.wer (поддержка UTF-16 LE и UTF-8)
    let mut sum = LogSummary {
        file_name: fname,
        file_path: fpath,
        crashes: 1,
        ..Default::default()
    };
    if let Ok(bytes) = fs::read(path) {
        let text = decode_wer_bytes(&bytes);
        let mut sig_names: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
        let mut sig_vals: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
        let mut fallback_lines = Vec::new();

        for line in text.lines() {
            sum.total_lines += 1;
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if fallback_lines.len() < 25 {
                fallback_lines.push(l.to_string());
            }

            if let Some(v) = l.strip_prefix("FriendlyEventName=") {
                sum.sample_errors.push(format!("Событие: {}", v));
            } else if let Some(v) = l.strip_prefix("EventType=") {
                sum.sample_errors.push(format!("Тип события: {}", v));
            } else if let Some(v) = l.strip_prefix("AppName=") {
                sum.sample_errors.push(format!("Приложение: {}", v));
            } else if let Some(v) = l.strip_prefix("AppPath=") {
                sum.sample_errors.push(format!("Путь к программе: {}", v));
            } else if let Some(v) = l.strip_prefix("TargetAppId=") {
                sum.sample_errors.push(format!("ID приложения: {}", v));
            } else if let Some(v) = l.strip_prefix("OSVersion=") {
                sum.sample_errors.push(format!("Версия ОС: {}", v));
            } else if let Some(rest) = l.strip_prefix("Sig[") {
                if let Some((idx_s, tail)) = rest.split_once(']') {
                    if let Ok(idx) = idx_s.parse::<usize>() {
                        if let Some(v) = tail.strip_prefix(".Name=") {
                            sig_names.insert(idx, v.to_string());
                        } else if let Some(v) = tail.strip_prefix(".Value=") {
                            sig_vals.insert(idx, v.to_string());
                        }
                    }
                }
            }
        }

        // Добавляем расшифрованные сигнатуры проблемы (сбойный модуль, код исключения, смещение и т.д.)
        for (idx, val) in sig_vals {
            let label = sig_names
                .get(&idx)
                .cloned()
                .unwrap_or_else(|| format!("Параметр Sig[{}]", idx));
            sum.sample_errors.push(format!("{}: {}", label, val));
        }

        if sum.sample_errors.is_empty() {
            sum.sample_errors = fallback_lines;
        }
    } else {
        sum.sample_errors.push("Не удалось прочитать файл Report.wer (возможно, требуются права администратора).".into());
    }
    sum
}

/// Запись системного журнала событий Windows (Event Viewer) или отчёт LiveKernelEvent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinEventEntry {
    pub log_name: String,     // System / Application / LiveKernel
    pub level: String,        // Critical / Error / Warning
    pub event_id: u32,
    pub provider: String,
    pub time_created: String,
    pub message: String,
    pub hint: String,         // Понятная расшифровка известных критических событий
}

/// Даёт краткую человекопонятную подсказку по известным критическим событиям Windows.
pub fn classify_win_event_hint(provider: &str, event_id: u32, message: &str) -> String {
    let prov = provider.to_lowercase();
    let msg = message.to_lowercase();
    if prov.contains("livekernel") || msg.contains("livekernelevent") || msg.contains("watchdog") {
        return "LiveKernelEvent: аппаратный сбой или зависание драйвера (GPU/чипсет) без синего экрана.".into();
    }
    if prov.contains("whea-logger") {
        return "WHEA-Logger: аппаратная ошибка CPU/ОЗУ/PCIe (проверьте разгон, XMP/EXPO и температуры).".into();
    }
    if prov.contains("kernel-power") && event_id == 41 {
        return "Kernel-Power 41: аварийное выключение или перезагрузка ПК (питание, БП, перегрев или зависание).".into();
    }
    if prov.contains("bugcheck") || event_id == 1001 && msg.contains("bugcheck") {
        return "BugCheck (BSOD): система перезагрузилась после критической ошибки ядра (проверьте Minidump).".into();
    }
    if prov.contains("nvlddmkm") || prov.contains("amdkmdag") || (prov.contains("display") && event_id == 4101) {
        return "TDR видеодрайвера: драйвер GPU перестал отвечать и был сброшен (обновите драйвер / проверьте частоты).".into();
    }
    if prov.contains("disk") && matches!(event_id, 7 | 11 | 51) {
        return "Ошибка диска/контроллера: проверьте S.M.A.R.T., кабель SATA/слот M.2 и запустите chkdsk.".into();
    }
    if prov.contains("ntfs") && event_id == 55 {
        return "Повреждение структуры файловой системы NTFS: рекомендуется chkdsk C: /f.".into();
    }
    if prov.contains("volmgr") && matches!(event_id, 161 | 162) {
        return "Ошибка создания дампа памяти (volmgr): недостаточно места или сбой диска при записи BSOD-дампа.".into();
    }
    if prov.contains("application error") && event_id == 1000 {
        return "Сбой приложения (Event ID 1000): смотрите имя сбойного модуля (.dll/.exe) в сообщении.".into();
    }
    String::new()
}

/// Парсит JSON-массив (или одиночный объект), возвращаемый PowerShell `ConvertTo-Json`.
pub fn parse_win_events_json(raw: &str) -> Vec<WinEventEntry> {
    #[derive(Deserialize)]
    struct RawEv {
        #[serde(default)]
        log: String,
        #[serde(default)]
        level: String,
        #[serde(default)]
        id: u32,
        #[serde(default)]
        provider: String,
        #[serde(default)]
        time: String,
        #[serde(default)]
        message: String,
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parsed: Vec<RawEv> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<RawEv>(trimmed).into_iter().collect()
    } else {
        Vec::new()
    };

    parsed
        .into_iter()
        .map(|e| {
            let short_msg: String = e.message.replace('\r', " ").replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" ");
            let hint = classify_win_event_hint(&e.provider, e.id, &short_msg);
            WinEventEntry {
                log_name: if e.log.is_empty() { "System".into() } else { e.log },
                level: if e.level.is_empty() { "Error".into() } else { e.level },
                event_id: e.id,
                provider: e.provider,
                time_created: e.time,
                message: short_msg.chars().take(360).collect(),
                hint,
            }
        })
        .collect()
}

/// Собирает критические события и ошибки из журналов Windows (System / Application за 7 дней)
/// и отчёты LiveKernelEvent (`C:\Windows\LiveKernelReports\*.dmp`).
pub fn scan_windows_events(max_count: usize) -> Vec<WinEventEntry> {
    let mut entries: Vec<WinEventEntry> = Vec::new();

    // 1. Живые отчёты ядра LiveKernelReports (часто содержат WATCHDOG / WHEA дампы)
    let lkr_dir = PathBuf::from(r"C:\Windows\LiveKernelReports");
    if lkr_dir.exists() {
        for e in WalkDir::new(&lkr_dir).max_depth(2).into_iter().filter_map(|x| x.ok()) {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("dmp")).unwrap_or(false) {
                let fname = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                let size_kb = e.metadata().map(|m| m.len() / 1024).unwrap_or(0);
                let msg = format!("Дамп LiveKernelReport: {} ({} КБ) | Путь: {}", fname, size_kb, p.display());
                entries.push(WinEventEntry {
                    log_name: "LiveKernel".into(),
                    level: "Critical".into(),
                    event_id: 0,
                    provider: "LiveKernelReports".into(),
                    time_created: "См. дату файла".into(),
                    hint: classify_win_event_hint("LiveKernelReports", 0, &msg),
                    message: msg,
                });
            }
        }
    }

    // 2. Критические события, ошибки и важные предупреждения из System / Application за последние 7 дней
    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddDays(-7)
$events = Get-WinEvent -FilterHashtable @{{
    LogName = @('System', 'Application')
    Level = @(1, 2, 3)
    StartTime = $since
}} -MaxEvents {} | ForEach-Object {{
    $lvl = switch ($_.Level) {{ 1 {{ 'Critical' }} 2 {{ 'Error' }} 3 {{ 'Warning' }} default {{ 'Info' }} }}
    [PSCustomObject]@{{
        log = "$($_.LogName)"
        level = $lvl
        id = [uint32]$_.Id
        provider = "$($_.ProviderName)"
        time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        message = "$($_.Message)"
    }}
}}
if ($events) {{ $events | ConvertTo-Json -Depth 3 -Compress }}
"#,
        max_count.max(10)
    );

    if let Ok(raw) = crate::win32::run_powershell(&script) {
        entries.extend(parse_win_events_json(&raw));
    }

    entries
}

/// Форматирует список событий Windows в сводку `LogSummary` для прикрепления к «Отчёту для ИИ».
pub fn win_events_to_log_summary(events: &[WinEventEntry]) -> LogSummary {
    let mut sum = LogSummary {
        file_name: "Windows Event Viewer (7 дней)".into(),
        file_path: "eventvwr://System+Application+LiveKernel".into(),
        total_lines: events.len(),
        ..Default::default()
    };
    for ev in events.iter().take(40) {
        match ev.level.as_str() {
            "Critical" => sum.crashes += 1,
            "Error" => sum.errors += 1,
            _ => sum.warnings += 1,
        }
        let mut line = format!(
            "[{}] [{}] {} (ID {}): {}",
            ev.time_created, ev.level, ev.provider, ev.event_id, ev.message
        );
        if !ev.hint.is_empty() {
            line.push_str(&format!(" | Пояснение: {}", ev.hint));
        }
        sum.sample_errors.push(line);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wer_report_correctly() {
        let sample = "EventType=APPCRASH\nAppName=game.exe\nSig[3].Value=nvgpucomp64.dll\nEventTime=13370000";
        let r = parse_wer_content(sample, "C:\\test\\Report.wer");
        assert_eq!(r.event_type, "APPCRASH");
        assert!(r.app_or_module.contains("game.exe"));
        assert!(r.app_or_module.contains("nvgpucomp64.dll"));
    }

    #[test]
    fn classifies_and_parses_win_events_json() {
        let raw = r#"[
            {"log":"System","level":"Critical","id":41,"provider":"Microsoft-Windows-Kernel-Power","time":"2026-12-18 10:00:00","message":"The system has rebooted without cleanly shutting down."},
            {"log":"System","level":"Warning","id":4101,"provider":"Display","time":"2026-12-18 11:00:00","message":"Display driver nvlddmkm stopped responding."}
        ]"#;
        let list = parse_win_events_json(raw);
        assert_eq!(list.len(), 2);
        assert!(list[0].hint.contains("Kernel-Power 41"));
        assert!(list[1].hint.contains("TDR"));

        let sum = win_events_to_log_summary(&list);
        assert_eq!(sum.crashes, 1);
        assert_eq!(sum.warnings, 1);
    }
}
