// Модуль 5: Сводка по безопасности (4 подвкладки: Щит ОС, Автозагрузка, Сеть/hosts/RDP,
// Угрозы и майнеры + чекер файлов SHA-256/BLAKE3 + загрузка KVRT/MinerSearch по подтверждению).

use crate::win32::{CREATE_NO_WINDOW, open_shell_target, run_powershell};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{ProcessesToUpdate, System};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheckItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub is_ok: bool,
    pub settings_uri: Option<String>,
    pub manual_guide: String,
    pub auto_fix_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub scope: String,
    pub name: String,
    pub command: String,
    pub exe_name: String,
    pub exe_path: String,
    pub args: String,
    pub suspicious: bool,
}

/// Разбирает строку команды автозагрузки на имя `.exe`, чистый путь к файлу и аргументы
pub fn parse_startup_command(raw: &str) -> (String, String, String) {
    let trimmed = raw.trim();
    let (path_part, args_part) = if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            (&rest[..end_q], rest[end_q + 1..].trim())
        } else {
            (trimmed, "")
        }
    } else if let Some(idx) = trimmed.to_lowercase().find(".exe") {
        let end = idx + 4;
        (&trimmed[..end], trimmed[end..].trim())
    } else {
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        (parts.next().unwrap_or(trimmed), parts.next().unwrap_or("").trim())
    };

    let exe_name = Path::new(path_part)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path_part.to_string());

    (exe_name, path_part.to_string(), args_part.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerWarning {
    pub message: String,
    pub exe_path: Option<String>,
}

/// Подозрение на маскировку под системный процесс Windows (MITRE ATT&CK T1036)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasqueradeAlert {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub reason: String,
}

/// Энтропия отдельной секции PE-файла (.text, .rdata, UPX1 и т.д.)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeSectionEntropy {
    pub name: String,
    pub raw_size: u32,
    pub entropy: f64,
}

/// Результат математического анализа энтропии Шеннона и бинарного заголовка Portable Executable
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeEntropyReport {
    pub is_pe: bool,
    pub arch: String,
    pub file_entropy: f64,
    pub max_section_entropy: f64,
    pub packed_suspect: bool,
    pub verdict: String,
    pub sections: Vec<PeSectionEntropy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityAudit {
    pub shield_items: Vec<SecurityCheckItem>,
    pub startup_entries: Vec<StartupEntry>,
    pub rdp_enabled: bool,
    pub hosts_custom_lines: Vec<String>,
    pub miner_warnings: Vec<MinerWarning>,
    #[serde(default)]
    pub masquerade_alerts: Vec<MasqueradeAlert>,
    pub last_windows_update: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileCheckResult {
    pub file_name: String,
    pub sha256: String,
    pub blake3_hash: String,
    pub signature_status: String,
    pub vt_url: String,
    pub vt_api_summary: Option<String>,
    #[serde(default)]
    pub pe_entropy: Option<PeEntropyReport>,
}

/// Проводит полный безопасный read-only аудит безопасности Windows
pub fn collect_security_audit() -> SecurityAudit {
    let mut audit = SecurityAudit::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    // 1. Проверка UAC
    let uac_enabled = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System")
        .and_then(|k| k.get_value::<u32, _>("EnableLUA"))
        .map(|v| v != 0)
        .unwrap_or(true);
    audit.shield_items.push(SecurityCheckItem {
        id: "uac".into(),
        title: "Контроль учётных записей (UAC)".into(),
        status: if uac_enabled { "Включён".into() } else { "Отключён (риск)".into() },
        is_ok: uac_enabled,
        settings_uri: Some("ms-settings:windowsdefender".into()),
        manual_guide: "Откройте «Изменение параметров контроля учётных записей» в поиске Windows и поднимите ползунок на рекомендуемый уровень.".into(),
        auto_fix_warning: Some("Включение UAC потребует перезагрузки ПК для полного применения.".into()),
    });

    // 2. Проверка RDP
    let rdp_denied = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Terminal Server")
        .and_then(|k| k.get_value::<u32, _>("fDenyTSConnections"))
        .map(|v| v != 0)
        .unwrap_or(true);
    audit.rdp_enabled = !rdp_denied;
    audit.shield_items.push(SecurityCheckItem {
        id: "rdp".into(),
        title: "Удалённый рабочий стол (RDP)".into(),
        status: if audit.rdp_enabled { "Включён (проверьте, нужен ли он)".into() } else { "Отключён (безопасно)".into() },
        is_ok: !audit.rdp_enabled,
        settings_uri: Some("ms-settings:remotedesktop".into()),
        manual_guide: "Откройте Параметры -> Система -> Удалённый рабочий стол и выключите тумблер, если не подключаетесь к ПК удалённо.".into(),
        auto_fix_warning: Some("Отключение RDP закроет удалённый доступ к этому компьютеру по порту 3389.".into()),
    });

    // 3. Проверка Defender, Firewall, Secure Boot, TPM и последнего обновления через PowerShell
    let ps = run_powershell(
        "$def = Get-MpComputerStatus -ErrorAction SilentlyContinue; \
         $rt = if ($def) { $def.RealTimeProtectionEnabled } else { 'Unknown' }; \
         $fw = (Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled }).Count; \
         $sb = try { Confirm-SecureBootUEFI } catch { 'Unknown' }; \
         $tpm = (Get-Tpm -ErrorAction SilentlyContinue).TpmReady; \
         $upd = (Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn; \
         Write-Output \"RT=$rt\"; Write-Output \"FWOFF=$fw\"; Write-Output \"SB=$sb\"; Write-Output \"TPM=$tpm\"; Write-Output \"UPD=$upd\""
    )
    .unwrap_or_default();

    let (mut rt_ok, mut fw_ok, mut sb_str, mut tpm_str) = (true, true, String::new(), String::new());
    for line in ps.lines() {
        if let Some(v) = line.strip_prefix("RT=") { rt_ok = !v.eq_ignore_ascii_case("False"); }
        else if let Some(v) = line.strip_prefix("FWOFF=") { fw_ok = v.trim() == "0"; }
        else if let Some(v) = line.strip_prefix("SB=") { sb_str = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("TPM=") { tpm_str = v.trim().into(); }
        else if let Some(v) = line.strip_prefix("UPD=") { audit.last_windows_update = v.trim().into(); }
    }

    // Фолбек для Secure Boot через реестр (читается даже без прав администратора!)
    if sb_str.is_empty() || sb_str.eq_ignore_ascii_case("Unknown") {
        if let Ok(sb_key) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State") {
            if let Ok(val) = sb_key.get_value::<u32, _>("UEFISecureBootEnabled") {
                sb_str = if val != 0 { "True".into() } else { "False".into() };
            }
        }
    }
    if sb_str.is_empty() {
        sb_str = "н/д".into();
    }

    // Фолбек для TPM через реестр (если Get-Tpm не вернул статус без прав администратора)
    if tpm_str.is_empty() || tpm_str.eq_ignore_ascii_case("Unknown") {
        let has_tpm_reg = hklm
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\TPM\WMI")
            .is_ok()
            || hklm
                .open_subkey(r"SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement")
                .is_ok();
        tpm_str = if has_tpm_reg {
            "True (реестр)".into()
        } else {
            "н/д (нужен UAC)".into()
        };
    }

    audit.shield_items.push(SecurityCheckItem {
        id: "defender".into(),
        title: "Защита в реальном времени (Defender)".into(),
        status: if rt_ok { "Активна".into() } else { "Отключена".into() },
        is_ok: rt_ok,
        settings_uri: Some("ms-settings:windowsdefender".into()),
        manual_guide: "Откройте «Безопасность Windows» -> «Защита от вирусов и угроз» -> включите защиту в реальном времени.".into(),
        auto_fix_warning: None,
    });
    audit.shield_items.push(SecurityCheckItem {
        id: "firewall".into(),
        title: "Брандмауэр Windows (Firewall)".into(),
        status: if fw_ok { "Включён во всех профилях".into() } else { "Один или более профилей выключены".into() },
        is_ok: fw_ok,
        settings_uri: Some("ms-settings:windowsdefender".into()),
        manual_guide: "Откройте «Безопасность Windows» -> «Брандмауэр и безопасность сети» и включите защиту для частной и общедоступной сети.".into(),
        auto_fix_warning: Some("Включение Брандмауэра может запросить повторное разрешение для локальных игр и программ.".into()),
    });
    let sb_explicitly_off = sb_str.eq_ignore_ascii_case("False");
    audit.shield_items.push(SecurityCheckItem {
        id: "hw_shield".into(),
        title: "Аппаратная защита (Secure Boot / TPM)".into(),
        status: format!("Secure Boot: {} | TPM: {}", sb_str, tpm_str),
        is_ok: !sb_explicitly_off,
        settings_uri: Some("ms-settings:deviceencryption".into()),
        manual_guide: "Secure Boot и TPM 2.0 включаются в настройках BIOS/UEFI материнской платы.".into(),
        auto_fix_warning: None,
    });

    // 4. Аудит автозагрузки (HKCU/HKLM Run) + офлайн-эвристический анализ командной строки
    for (scope, root_key) in [("HKCU", &hkcu), ("HKLM", &hklm)] {
        if let Ok(run) = root_key.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") {
            for item in run.enum_values().flatten() {
                let cmd = item.1.to_string();
                let lower = cmd.to_lowercase();
                let heur = analyze_script_or_command_heuristics(&cmd, &item.0);
                let suspicious = heur.risk_score >= 25
                    || lower.contains("\\temp\\")
                    || lower.contains("powershell")
                    || lower.contains("wscript")
                    || lower.contains("mshta");
                let (exe_name, exe_path, args) = parse_startup_command(&cmd);
                audit.startup_entries.push(StartupEntry {
                    scope: scope.into(),
                    name: item.0,
                    command: cmd,
                    exe_name,
                    exe_path,
                    args,
                    suspicious,
                });
            }
        }
    }

    // 5. Проверка файла hosts
    let hosts_path = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    if let Ok(content) = fs::read_to_string(&hosts_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            audit.hosts_custom_lines.push(trimmed.to_string());
            let low = trimmed.to_lowercase();
            if low.contains("kaspersky") || low.contains("drweb") || low.contains("virustotal") || low.contains("microsoft") {
                audit.miner_warnings.push(MinerWarning {
                    message: format!("Подозрительная блокировка в hosts: {}", trimmed),
                    exe_path: None,
                });
            }
        }
    }

    // 6. Собственный эвристический детектор признаков майнеров на Rust (исключаем сам текущий процесс $PID сканера!)
    let proc_check = run_powershell(
        "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match 'stratum\\+tcp|xmrig|--donate-level|cryptonight' } | ForEach-Object { \"$($_.Name) (PID $($_.ProcessId))|$($_.ExecutablePath)\" }"
    )
    .unwrap_or_default();
    for line in proc_check.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.splitn(2, '|');
        let label = parts.next().unwrap_or("").trim();
        let exe = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        audit.miner_warnings.push(MinerWarning {
            message: format!("Обнаружен процесс с признаками майнера: {}", label),
            exe_path: exe,
        });
    }

    // 7. Офлайн-детектор маскировки системных процессов Windows (Masquerading / Typosquatting)
    audit.masquerade_alerts = scan_process_masquerading();

    audit
}

/// Применяет выбранный безопасный авто-фикс (вызывается строго после диалога подтверждения!)
pub fn apply_auto_fix(check_id: &str) -> String {
    match check_id {
        "firewall" => run_powershell("Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; Write-Output 'Брандмауэр включён.'")
            .unwrap_or_else(|e| format!("Ошибка: {}", e)),
        "rdp" => run_powershell("Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1; Write-Output 'RDP отключён.'")
            .unwrap_or_else(|e| format!("Ошибка: {}", e)),
        "uac" => run_powershell("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1; Write-Output 'UAC включён (требуется перезагрузка).'")
            .unwrap_or_else(|e| format!("Ошибка: {}", e)),
        _ => "Автоматическое исправление для данного пункта не поддерживается.".into(),
    }
}

/// Вычисляет SHA-256, BLAKE3, информационную энтропию Шеннона по PE-секциям и проверяет подпись Authenticode
pub fn inspect_file_hashes_and_signature(path: &Path) -> Result<FileCheckResult> {
    let mut f = File::open(path).context("не удалось открыть файл")?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut sample_bytes: Vec<u8> = Vec::new();
    const MAX_ENTROPY_SAMPLE: usize = 32 * 1024 * 1024; // До 32 МБ для разбора PE-секций и энтропии
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        if sample_bytes.len() < MAX_ENTROPY_SAMPLE {
            let take = (MAX_ENTROPY_SAMPLE - sample_bytes.len()).min(n);
            sample_bytes.extend_from_slice(&buf[..take]);
        }
    }

    let pe_report = analyze_pe_bytes(&sample_bytes);
    let sha_hex = format!("{:x}", sha.finalize());
    let b3_hex = b3.finalize().to_hex().to_string();
    let vt_url = format!("https://www.virustotal.com/gui/file/{}", sha_hex);

    let sig_script = format!(
        "$s = Get-AuthenticodeSignature -FilePath '{}' -ErrorAction SilentlyContinue; if ($s) {{ \"$($s.Status) | $($s.SignerCertificate.Subject)\" }} else {{ 'Нет данных' }}",
        path.display().to_string().replace('\'', "''")
    );
    let sig_status = run_powershell(&sig_script).unwrap_or_else(|_| "н/д".into());

    Ok(FileCheckResult {
        file_name: path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
        sha256: sha_hex,
        blake3_hash: b3_hex,
        signature_status: sig_status,
        vt_url,
        vt_api_summary: None,
        pe_entropy: Some(pe_report),
    })
}

/// Запрашивает вердикт по SHA-256 файла через официальный VirusTotal API v3 (если указан бесплатный API-ключ).
/// Если файл не найден в базе (404) и передан `file_path` размером до 32 МБ, автоматически отправляет файл на анализ.
pub fn query_or_upload_virustotal(sha256: &str, file_path: Option<&Path>, api_key: &str) -> String {
    let key = api_key.trim();
    if key.is_empty() {
        return "API-ключ VirusTotal не задан — вставьте бесплатный ключ в поле выше.".into();
    }
    let url = format!("https://www.virustotal.com/api/v3/files/{}", sha256);
    match ureq::get(&url).set("x-apikey", key).call() {
        Ok(resp) => {
            if let Ok(json) = resp.into_json::<serde_json::Value>() {
                let stats = &json["data"]["attributes"]["last_analysis_stats"];
                let mal = stats["malicious"].as_u64().unwrap_or(0);
                let susp = stats["suspicious"].as_u64().unwrap_or(0);
                let harm = stats["harmless"].as_u64().unwrap_or(0);
                let undet = stats["undetected"].as_u64().unwrap_or(0);
                let total = mal + susp + harm + undet;
                if mal > 0 || susp > 0 {
                    format!("УГРОЗЫ: {} вредоносных, {} подозрительных из {} движков", mal, susp, total)
                } else {
                    format!("Чисто: 0 угроз из {} антивирусных движков", total)
                }
            } else {
                "Не удалось разобрать ответ VirusTotal API.".into()
            }
        }
        Err(ureq::Error::Status(404, _)) => {
            if let Some(p) = file_path {
                return upload_file_to_virustotal(p, key);
            }
            "Хэш не найден в базе VirusTotal (файл ещё не загружался).".into()
        }
        Err(ureq::Error::Status(401, _)) => "Неверный API-ключ VirusTotal (ошибка 401).".into(),
        Err(ureq::Error::Status(429, _)) => "Превышен лимит запросов бесплатного VirusTotal API (429).".into(),
        Err(e) => format!("Ошибка запроса к VirusTotal API: {}", e),
    }
}

/// Загружает файл (до 32 МБ) напрямую на VirusTotal API v3 через multipart/form-data без открытия браузера
fn upload_file_to_virustotal(path: &Path, api_key: &str) -> String {
    let Ok(bytes) = fs::read(path) else {
        return "Не удалось прочитать файл для отправки на VirusTotal.".into();
    };
    if bytes.len() > 32 * 1024 * 1024 {
        return "Файл больше 32 МБ — бесплатный VirusTotal API принимает прямую загрузку до 32 МБ.".into();
    }
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "sample.bin".into());

    let boundary = "----SysPulseVTBoundary7MA4YWxkTrZu0gW";
    let mut body = Vec::with_capacity(bytes.len() + 512);
    body.extend_from_slice(
        format!(
            "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            boundary, fname
        )
        .as_bytes(),
    );
    body.extend_from_slice(&bytes);
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

    let ct = format!("multipart/form-data; boundary={}", boundary);
    match ureq::post("https://www.virustotal.com/api/v3/files")
        .set("x-apikey", api_key)
        .set("Content-Type", &ct)
        .send_bytes(&body)
    {
        Ok(_) => "Файл успешно отправлен на анализ в VirusTotal! Повторите проверку через 20-30 сек, чтобы увидеть вердикт.".into(),
        Err(ureq::Error::Status(401, _)) => "Неверный API-ключ VirusTotal (401).".into(),
        Err(ureq::Error::Status(429, _)) => "Превышен лимит бесплатного VirusTotal API (429).".into(),
        Err(e) => format!("Ошибка загрузки файла на VirusTotal: {}", e),
    }
}

/// Запускает быструю проверку встроенного Microsoft Defender
pub fn run_defender_quick_scan() -> String {
    let mp = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    if !mp.exists() {
        return "MpCmdRun.exe не найден (возможно, используется сторонний антивирус).".into();
    }
    match Command::new(&mp)
        .args(["-Scan", "-ScanType", "1"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => "Быстрая проверка Microsoft Defender завершена: угроз не обнаружено.".into(),
        Ok(o) => format!("Microsoft Defender завершил проверку с кодом {:?}.", o.status.code()),
        Err(e) => format!("Ошибка запуска Defender: {}", e),
    }
}

/// Лицензионно чистая загрузка KVRT с официального сервера Касперского + проверка подписи Authenticode
pub fn download_and_launch_kvrt() -> Result<String> {
    let url = "https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe";
    let dest = env::temp_dir().join("KVRT_official.exe");

    let resp = match ureq::get(url).set("User-Agent", "SysPulse/1.0").call() {
        Ok(r) => r,
        Err(e) => {
            open_shell_target("https://www.kaspersky.ru/downloads/free-virus-removal-tool");
            return Ok(format!(
                "Прямая загрузка недоступна ({}) — открыта официальная страница загрузки KVRT в браузере.",
                e
            ));
        }
    };

    let mut out = File::create(&dest).context("не удалось создать временный файл KVRT")?;
    std::io::copy(&mut resp.into_reader(), &mut out)?;
    drop(out);

    // Обязательная проверка цифровой подписи AO Kaspersky Lab перед запуском
    let sig = run_powershell(&format!(
        "(Get-AuthenticodeSignature '{}').SignerCertificate.Subject",
        dest.display().to_string().replace('\'', "''")
    ))
    .unwrap_or_default();

    if !sig.to_lowercase().contains("kaspersky") {
        let _ = fs::remove_file(&dest);
        bail!("Проверка подписи Authenticode не пройдена — запуск отменён в целях безопасности.");
    }

    open_shell_target(&dest.display().to_string());
    Ok("KVRT загружен с официального сервера, подпись AO Kaspersky Lab подтверждена, сканер запущен.".into())
}

/// Находит первый `.exe` внутри распакованной папки (с приоритетом имён с `minersearch`).
fn find_extracted_exe(dir: &Path) -> Option<PathBuf> {
    let mut fallback = None;
    for entry in walkdir::WalkDir::new(dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
        {
            let name = p.file_name().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
            if name.contains("minersearch") {
                return Some(p.to_path_buf());
            }
            if fallback.is_none() {
                fallback = Some(p.to_path_buf());
            }
        }
    }
    fallback
}

/// Загружает последний релиз MinerSearch напрямую с GitHub Releases (поддерживает и `.exe`, и `.zip`-архивы),
/// распаковывает архив при необходимости и автоматически запускает утилиту.
pub fn download_and_launch_minersearch() -> Result<String> {
    let api_url = "https://api.github.com/repos/BlendLog/MinerSearch/releases/latest";
    let resp = ureq::get(api_url)
        .set("User-Agent", "SysPulse/1.0")
        .call();

    let Ok(r) = resp else {
        open_shell_target("https://github.com/BlendLog/MinerSearch/releases");
        return Ok("Открыта официальная страница релизов MinerSearch на GitHub.".into());
    };

    let json: serde_json::Value = r.into_json()?;
    if let Some(assets) = json["assets"].as_array() {
        // 1. Сначала ищем прямой .exe
        for a in assets {
            if let Some(dl) = a["browser_download_url"].as_str() {
                if dl.to_lowercase().ends_with(".exe") {
                    let dest = env::temp_dir().join("MinerSearch_latest.exe");
                    let bin = ureq::get(dl).set("User-Agent", "SysPulse/1.0").call()?;
                    let mut out = File::create(&dest)?;
                    std::io::copy(&mut bin.into_reader(), &mut out)?;
                    drop(out);
                    open_shell_target(&dest.display().to_string());
                    return Ok("MinerSearch загружен с официального GitHub Releases и запущен.".into());
                }
            }
        }

        // 2. Если релиз упакован в .zip (актуальный формат BlendLog/MinerSearch) — скачиваем, распаковываем в постоянную папку (не в %TEMP%, чтобы MinerSearch не ругался «запущен из архива»!) и запускаем .exe
        for a in assets {
            if let Some(dl) = a["browser_download_url"].as_str() {
                if dl.to_lowercase().ends_with(".zip") {
                    let zip_path = env::temp_dir().join("MinerSearch_latest.zip");
                    let tools_base = env::var("LOCALAPPDATA")
                        .map(|d| PathBuf::from(d).join("SysPulse").join("tools"))
                        .unwrap_or_else(|_| PathBuf::from("SysPulseTools"));
                    let extract_dir = tools_base.join("MinerSearch");
                    let bin = ureq::get(dl).set("User-Agent", "SysPulse/1.0").call()?;
                    let mut out = File::create(&zip_path)?;
                    std::io::copy(&mut bin.into_reader(), &mut out)?;
                    drop(out);

                    let _ = fs::remove_dir_all(&extract_dir);
                    let _ = fs::create_dir_all(&extract_dir);
                    let ps = format!(
                        "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                        zip_path.display().to_string().replace('\'', "''"),
                        extract_dir.display().to_string().replace('\'', "''")
                    );
                    run_powershell(&ps).context("не удалось распаковать архив MinerSearch")?;
                    let _ = fs::remove_file(&zip_path);

                    if let Some(exe) = find_extracted_exe(&extract_dir) {
                        open_shell_target(&exe.display().to_string());
                        return Ok(format!(
                            "MinerSearch распакован в {} и запущен ({}).",
                            extract_dir.display(),
                            exe.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
                        ));
                    }
                    open_shell_target(&extract_dir.display().to_string());
                    return Ok("Архив MinerSearch загружен и распакован — открыта папка.".into());
                }
            }
        }
    }

    open_shell_target("https://github.com/BlendLog/MinerSearch/releases");
    Ok("Открыта официальная страница релизов MinerSearch на GitHub.".into())
}

// ============================================================================
// Математический анализатор информационной энтропии Шеннона и заголовков PE
// ============================================================================

/// Вычисляет информационную энтропию Шеннона H = -Σ p(x)·log₂ p(x) в диапазоне [0.0; 8.0] бит/байт
pub fn compute_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

/// Бинарный парсер структуры Portable Executable (DOS + COFF + таблица секций) с расчётом энтропии секций
pub fn analyze_pe_bytes(data: &[u8]) -> PeEntropyReport {
    let file_entropy = compute_shannon_entropy(data);
    let mut rep = PeEntropyReport {
        is_pe: false,
        arch: "Обычный файл (не PE)".into(),
        file_entropy,
        max_section_entropy: file_entropy,
        packed_suspect: false,
        verdict: String::new(),
        sections: Vec::new(),
    };

    if data.len() >= 64 && &data[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
        if pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
            rep.is_pe = true;
            let machine = u16::from_le_bytes([data[pe_off + 4], data[pe_off + 5]]);
            rep.arch = match machine {
                0x8664 => "PE32+ (x86_64)".into(),
                0x014C => "PE32 (x86)".into(),
                0xAA64 => "PE32+ (ARM64)".into(),
                other => format!("PE (0x{:04X})", other),
            };

            let num_sections = (u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize).min(64);
            let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
            let sec_base = pe_off + 24 + opt_size;

            let mut max_code_ent = 0.0_f64;
            let mut has_packer_name = false;

            for i in 0..num_sections {
                let off = sec_base + i * 40;
                if off + 40 > data.len() {
                    break;
                }
                let raw_name = &data[off..off + 8];
                let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
                let name = String::from_utf8_lossy(&raw_name[..name_end]).trim().to_string();
                let raw_size = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
                let raw_ptr = u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]) as usize;

                let sec_ent = if raw_size > 0 && raw_ptr < data.len() {
                    let end = (raw_ptr + raw_size as usize).min(data.len());
                    compute_shannon_entropy(&data[raw_ptr..end])
                } else {
                    0.0
                };

                let low_name = name.to_lowercase();
                if low_name.starts_with("upx")
                    || low_name.starts_with(".vmp")
                    || low_name.starts_with(".themida")
                    || low_name.starts_with(".enigma")
                    || low_name.starts_with(".aspack")
                    || low_name.starts_with(".mpress")
                {
                    has_packer_name = true;
                }
                if low_name != ".rsrc" && sec_ent > max_code_ent {
                    max_code_ent = sec_ent;
                }

                rep.sections.push(PeSectionEntropy {
                    name: if name.is_empty() { format!("sec_{}", i) } else { name },
                    raw_size,
                    entropy: sec_ent,
                });
            }

            rep.max_section_entropy = if max_code_ent > 0.0 { max_code_ent } else { file_entropy };
            rep.packed_suspect = has_packer_name || rep.max_section_entropy >= 7.20;
            rep.verdict = if has_packer_name {
                "Обнаружены сигнатурные секции упаковщика/протектора (UPX / VMProtect / Themida)".into()
            } else if rep.max_section_entropy >= 7.20 {
                format!(
                    "Высокая энтропия секции ({:.2} бит/байт >= 7.20) — признак криптования или сжатого пейлоада",
                    rep.max_section_entropy
                )
            } else if rep.max_section_entropy >= 6.65 {
                format!(
                    "Умеренно повышенная энтропия ({:.2} бит/байт) — возможно наличие сжатых данных/инсталлятора",
                    rep.max_section_entropy
                )
            } else {
                format!(
                    "Нормальная энтропия машинного кода ({:.2} бит/байт) — признаков криптования нет",
                    rep.max_section_entropy
                )
            };
            return rep;
        }
    }

    rep.packed_suspect = file_entropy >= 7.45;
    rep.verdict = if rep.packed_suspect {
        format!("Высокая общая энтропия ({:.2} бит/байт) — сжатый архив или зашифрованные данные", file_entropy)
    } else {
        format!("Обычное распределение байтов ({:.2} бит/байт)", file_entropy)
    };
    rep
}

// ============================================================================
// Офлайн-детектор маскировки системных процессов Windows (MITRE ATT&CK T1036)
// ============================================================================

/// Расстояние Дамерау — Левенштейна (учитывает вставку, удаление, замену и транспозицию соседних символов,
/// например `scvhost.exe` <-> `svchost.exe` или `svch0st.exe` <-> `svchost.exe`, расстояние == 1)
fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let (m, n) = (ac.len(), bc.len());
    if m.abs_diff(n) > 2 {
        return m.abs_diff(n);
    }
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in 0..=m {
        dp[i][0] = i;
    }
    for j in 0..=n {
        dp[0][j] = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                dp[i][j] = dp[i][j].min(dp[i - 2][j - 2] + 1);
            }
        }
    }
    dp[m][n]
}

/// Проверяет один процесс на подмену системного пути или мимикрию имени (Typosquatting / гомоглифы)
pub fn evaluate_process_masquerade(pid: u32, proc_name: &str, exe_path: &str) -> Option<MasqueradeAlert> {
    let name_trim = proc_name.trim();
    if name_trim.is_empty() {
        return None;
    }

    // 1. Проверка смешения латиницы и кириллицы (гомоглиф-атака, например кириллическая 'о' в svchоst.exe)
    let has_latin = name_trim.chars().any(|c| c.is_ascii_alphabetic());
    let has_cyrillic = name_trim.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
    if has_latin && has_cyrillic {
        return Some(MasqueradeAlert {
            pid,
            process_name: name_trim.to_string(),
            exe_path: exe_path.to_string(),
            reason: "Гомоглиф-маскировка: смешение символов латиницы и кириллицы в имени процесса".into(),
        });
    }

    let name_low = name_trim.to_lowercase();
    let path_norm = exe_path.trim().replace('/', "\\").to_lowercase();

    // 2. Проверка канонического расположения критических процессов Windows
    const SYSTEM32_PROCS: &[&str] = &[
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "dwm.exe",
        "spoolsv.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "sihost.exe",
    ];

    if SYSTEM32_PROCS.contains(&name_low.as_str()) {
        if !path_norm.is_empty()
            && !path_norm.contains("\\windows\\system32\\")
            && !path_norm.contains("\\windows\\syswow64\\")
            && !path_norm.contains("\\windows\\winsxs\\")
        {
            return Some(MasqueradeAlert {
                pid,
                process_name: name_trim.to_string(),
                exe_path: exe_path.to_string(),
                reason: format!(
                    "Подмена пути системной службы: {} запущен вне System32/SysWOW64",
                    name_trim
                ),
            });
        }
        return None;
    }

    if name_low == "explorer.exe" {
        if !path_norm.is_empty()
            && !path_norm.ends_with("\\windows\\explorer.exe")
            && !path_norm.contains("\\windows\\syswow64\\")
            && !path_norm.contains("\\windows\\winsxs\\")
        {
            return Some(MasqueradeAlert {
                pid,
                process_name: name_trim.to_string(),
                exe_path: exe_path.to_string(),
                reason: "Подмена проводника: explorer.exe запущен вне каталога Windows".into(),
            });
        }
        return None;
    }

    // 3. Поиск мимикрии с расстоянием Левенштейна == 1 (scvhost.exe, svch0st.exe, 1sass.exe, expl0rer.exe)
    // Игнорируем легитимные системные файлы внутри самой папки System32
    if path_norm.contains("\\windows\\system32\\") || path_norm.contains("\\windows\\syswow64\\") {
        return None;
    }

    const TYPO_TARGETS: &[&str] = &[
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "winlogon.exe",
        "wininit.exe",
        "explorer.exe",
        "services.exe",
        "spoolsv.exe",
    ];
    for &target in TYPO_TARGETS {
        if name_low != target && damerau_levenshtein(&name_low, target) == 1 {
            return Some(MasqueradeAlert {
                pid,
                process_name: name_trim.to_string(),
                exe_path: exe_path.to_string(),
                reason: format!("Мимикрия имени процесса (похоже на системный «{}»)", target),
            });
        }
    }

    None
}

/// Сканирует все активные процессы ОС на признаки маскировки под системные службы (100% офлайн)
pub fn scan_process_masquerading() -> Vec<MasqueradeAlert> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut alerts = Vec::new();

    for (pid, proc_info) in sys.processes() {
        let pname = proc_info.name().to_string_lossy();
        let pexe = proc_info
            .exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        if let Some(alert) = evaluate_process_masquerade(pid.as_u32(), &pname, &pexe) {
            alerts.push(alert);
        }
    }
    alerts
}

/// Сработавшее правило офлайн-эвристики ИБ
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicRuleHit {
    pub rule: String,
    pub weight: u8,
    pub detail: String,
}

/// Результат офлайн-анализа скрипта или командной строки (.ps1 / .bat / .cmd / .vbs / .js / .hta / cmdline)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptHeuristicReport {
    pub source_name: String,
    pub risk_score: u8,
    pub verdict: String,
    pub entropy: f64,
    pub hits: Vec<HeuristicRuleHit>,
}

/// Офлайн-эвристический анализатор подозрительных скриптов и командных строк (100% локально, без интернета)
pub fn analyze_script_or_command_heuristics(text: &str, source_name: &str) -> ScriptHeuristicReport {
    let low = text.to_lowercase();
    let mut hits: Vec<HeuristicRuleHit> = Vec::new();
    let mut score: u32 = 0;

    let mut add = |rule: &str, weight: u8, detail: &str| {
        score += weight as u32;
        hits.push(HeuristicRuleHit {
            rule: rule.to_string(),
            weight,
            detail: detail.to_string(),
        });
    };

    // 1. Обфусцированный PowerShell / Base64
    if low.contains("-encodedcommand")
        || low.contains(" -enc ")
        || low.contains(" -ec ")
        || low.contains("frombase64string")
    {
        add(
            "Обфускация PowerShell / Base64",
            35,
            "Обнаружен закодированный пейлоад (-EncodedCommand / FromBase64String).",
        );
    }

    // 2. Динамическое исполнение кода
    if low.contains("invoke-expression")
        || low.contains("iex(")
        || low.contains("iex ")
        || low.contains("| iex")
        || low.contains("|iex")
    {
        add(
            "Динамическое исполнение (IEX / Invoke-Expression)",
            25,
            "Выполнение произвольной строки кода на лету — частый приём бесфайловых загрузчиков.",
        );
    }

    // 3. Скрытый запуск и обход политики выполнения
    if low.contains("-windowstyle hidden")
        || low.contains("-w hidden")
        || low.contains("-ep bypass")
        || low.contains("executionpolicy bypass")
    {
        add(
            "Скрытый запуск / обход ExecutionPolicy",
            20,
            "Запуск без видимого окна (-w hidden) или принудительный обход политики скриптов.",
        );
    }

    // 4. Сетевая загрузка пейлоада
    if low.contains("downloadstring")
        || low.contains("downloadfile")
        || low.contains("invoke-webrequest")
        || low.contains("start-bitstransfer")
        || low.contains("net.webclient")
    {
        add(
            "Скрытая загрузка файлов из сети",
            25,
            "Команда скачивает удалённый скрипт или исполняемый файл из интернета.",
        );
    }

    // 5. Злоупотребление системными LOLBins
    if (low.contains("certutil") && low.contains("urlcache"))
        || (low.contains("bitsadmin") && low.contains("/transfer"))
        || (low.contains("mshta") && (low.contains("http") || low.contains("javascript:") || low.contains("vbscript:")))
        || (low.contains("regsvr32") && low.contains("/i:http"))
    {
        add(
            "Злоупотребление системной утилитой (LOLBins)",
            35,
            "Использование certutil/bitsadmin/mshta/regsvr32 для скрытой загрузки или запуска кода.",
        );
    }

    // 6. Попытка отключить Windows Defender или добавить исключения
    if low.contains("disablerealtimemonitoring")
        || low.contains("add-mppreference")
        || low.contains("exclusionpath")
        || low.contains("set-mppreference")
    {
        add(
            "Вмешательство в Windows Defender",
            40,
            "Попытка отключить антивирусную защиту или добавить папку в исключения.",
        );
    }

    // 7. Признаки программ-вымогателей (удаление теневых копий / восстановления)
    if (low.contains("vssadmin") && low.contains("delete") && low.contains("shadows"))
        || (low.contains("wbadmin") && low.contains("delete"))
        || (low.contains("bcdedit") && low.contains("recoveryenabled") && low.contains("no"))
    {
        add(
            "Удаление теневых копий / отключение восстановления",
            45,
            "Критическое поведение, характерное для шифровальщиков (Ransomware).",
        );
    }

    // 8. Признаки криптомайнера
    if low.contains("stratum+tcp")
        || low.contains("xmrig")
        || low.contains("--donate-level")
        || low.contains("cryptonight")
    {
        add(
            "Признаки скрытого криптомайнера",
            45,
            "Обнаружены параметры пула майнинга (stratum+tcp / xmrig / cryptonight).",
        );
    }

    // 9. Закрепление в системе (реестр / планировщик задач)
    if low.contains(r"currentversion\run") || (low.contains("schtasks") && low.contains("/create")) {
        add(
            "Закрепление в автозагрузке (Persistence)",
            15,
            "Скрипт добавляет запись в ветку Run реестра или создаёт задачу в Планировщике.",
        );
    }

    // 10. Запуск из временных / публичных каталогов
    if low.contains(r"\appdata\local\temp\")
        || low.contains(r"\users\public\")
        || (low.contains(r"\programdata\") && (low.contains(".vbs") || low.contains(".ps1") || low.contains(".bat")))
    {
        add(
            "Исполнение из временного каталога",
            15,
            "Обращение к каталогам Temp / Public / ProgramData, часто используемым дропперами.",
        );
    }

    // 11. Прямое обращение к голому IPv4-адресу по HTTP
    let has_raw_ip_url = low.split_whitespace().any(|tok| {
        if let Some(rest) = tok.strip_prefix("http://").or_else(|| tok.strip_prefix("https://")) {
            let host = rest.split(['/', ':', '"', '\'']).next().unwrap_or("");
            let parts: Vec<&str> = host.split('.').collect();
            parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        } else {
            false
        }
    });
    if has_raw_ip_url {
        add(
            "Прямая ссылка на IP-адрес (без домена)",
            15,
            "Подключение напрямую к сырому IPv4-адресу — типично для C2-серверов.",
        );
    }

    // 12. Энтропия Шеннона текста (признак обфускации / закодированного блока)
    let entropy = compute_shannon_entropy(text.as_bytes());
    if text.len() >= 120 && entropy >= 5.45 {
        add(
            "Высокая энтропия текста (обфускация)",
            20,
            &format!("Энтропия Шеннона {:.2} бит/байт (выше порога 5.45 для обычного кода).", entropy),
        );
    }

    let risk_score = score.min(100) as u8;
    let verdict = if risk_score >= 60 {
        "Высокий риск — вероятна вредоносная или обфусцированная команда!".to_string()
    } else if risk_score >= 25 {
        "Требует внимания — обнаружены потенциально опасные конструкции.".to_string()
    } else {
        "Подозрительных конструкций не обнаружено (низкий риск).".to_string()
    };

    ScriptHeuristicReport {
        source_name: source_name.to_string(),
        risk_score,
        verdict,
        entropy,
        hits,
    }
}

/// Читает текстовый скрипт с диска (до 1 МБ) и запускает офлайн-эвристический анализатор
pub fn analyze_script_file_heuristics(path: &Path) -> Result<ScriptHeuristicReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("Не удалось прочитать файл: {}", e))?;
    let slice = if bytes.len() > 1024 * 1024 { &bytes[..1024 * 1024] } else { &bytes[..] };
    let text = String::from_utf8_lossy(slice);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    Ok(analyze_script_or_command_heuristics(&text, &name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_obfuscated_powershell_and_lolbins_heuristics() {
        let cmd = "powershell.exe -w hidden -ep bypass -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA; vssadmin delete shadows /all";
        let rep = analyze_script_or_command_heuristics(cmd, "dropper.ps1");
        assert!(rep.risk_score >= 70);
        assert!(rep.hits.len() >= 3);
    }

    #[test]
    fn keeps_clean_script_low_risk() {
        let cmd = "@echo off\necho Backing up project files...\nxcopy C:\\Work D:\\Backup /E /Y\n";
        let rep = analyze_script_or_command_heuristics(cmd, "backup.bat");
        assert_eq!(rep.risk_score, 0);
        assert!(rep.hits.is_empty());
    }

    #[test]
    fn shannon_entropy_bounds_are_exact() {
        let zeros = vec![0u8; 2048];
        assert_eq!(compute_shannon_entropy(&zeros), 0.0);

        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((compute_shannon_entropy(&uniform) - 8.0).abs() < 0.001);
    }

    #[test]
    fn detects_process_path_masquerading_and_typosquatting() {
        // Легитимный svchost.exe в System32 — чисто
        assert!(
            evaluate_process_masquerade(800, "svchost.exe", r"C:\Windows\System32\svchost.exe")
                .is_none()
        );
        // Поддельный svchost.exe в AppData — тревога!
        let fake_path = evaluate_process_masquerade(
            4412,
            "svchost.exe",
            r"C:\Users\Student\AppData\Roaming\svchost.exe",
        );
        assert!(fake_path.is_some());

        // Опечатка-мимикрия scvhost.exe — тревога!
        let typo = evaluate_process_masquerade(
            5120,
            "scvhost.exe",
            r"C:\ProgramData\Updater\scvhost.exe",
        );
        assert!(typo.is_some());
    }
}
