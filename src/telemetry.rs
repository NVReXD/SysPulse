// Модуль расширенной аппаратной телеметрии SysPulse v2.0:
// 1) Детектор ядерных античитов (Vanguard / FACEIT / EAC / BattlEye) — при обнаружении
//    работает в безопасном Read-Only режиме, не конфликтуя с античитами.
// 2) Проверка установки официального WHQL open-source драйвера PawnIO (`namazso/PawnIO.Setup`),
//    а также чтение датчиков через мост LibreHardwareMonitor / OpenHardwareMonitor (WMI) + NVML.
// 3) Поядерная телеметрия CPU (load % + MHz) и фоновый CSV-логгер для дебага в играх.

use crate::win32::run_powershell;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use sysinfo::System;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorEntry {
    pub category: String, // Temperature / Power / Clock / Fan / Voltage / Load
    pub name: String,
    pub value: String,
    pub source: String,   // PawnIO / LHM / NVML / User-Mode
}

#[derive(Debug, Clone, Default)]
pub struct CoreTelemetry {
    pub core_id: usize,
    pub load_pct: f32,
    pub freq_mhz: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetryStatus {
    pub pawnio_installed: bool,
    pub pawnio_status: String,
    pub lhm_bridge_active: bool,
    pub anticheat_active: bool,
    pub active_anticheats: Vec<String>,
    pub sensors: Vec<SensorEntry>,
}

/// Проверяет наличие запущенных ядерных античитов (Riot Vanguard, FACEIT, EAC, BattlEye)
pub fn detect_active_anticheats(sys: &System) -> Vec<String> {
    let mut found = Vec::new();
    let mut has = |label: &str| {
        if !found.iter().any(|x: &String| x == label) {
            found.push(label.to_string());
        }
    };

    for proc_ in sys.processes().values() {
        let name = proc_.name().to_string_lossy().to_lowercase();
        if name == "vgc.exe" || name == "vgtray.exe" {
            has("Riot Vanguard (vgk)");
        } else if name == "faceit.exe" || name == "faceitservice.exe" || name == "faceitclient.exe" {
            has("FACEIT Anti-Cheat");
        } else if name.contains("easyanticheat") {
            has("EasyAntiCheat (EAC)");
        } else if name == "beservice.exe" || name.contains("battleye") {
            has("BattlEye (BEService)");
        }
    }
    found
}

/// Проверяет, установлен ли WHQL open-source драйвер PawnIO (реестр службы или файл `PawnIO.sys`)
pub fn check_pawnio_installed() -> (bool, String) {
    let paths = [
        r"C:\Program Files\PawnIO\PawnIO.sys",
        r"C:\Windows\System32\drivers\PawnIO.sys",
    ];
    for p in paths {
        if Path::new(p).exists() {
            return (true, format!("Установлен ({})", p));
        }
    }
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    if hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services\PawnIO").is_ok() {
        return (true, "Служба драйвера PawnIO зарегистрирована в Windows".into());
    }
    (false, "Не установлен (доступен User-Mode + NVML; установите PawnIO для прямых MSR/датчиков)".into())
}

/// Скачивает официальный установщик PawnIO (автор: namazso, github.com/namazso/PawnIO.Setup)
/// в `%LOCALAPPDATA%\SysPulse\tools\PawnIO_setup.exe` и запускает его (с запросом UAC Windows).
pub fn download_and_launch_pawnio(base_dir: &Path) -> Result<String, String> {
    let tools_dir = base_dir.join("tools");
    fs::create_dir_all(&tools_dir).map_err(|e| format!("Не удалось создать папку tools: {}", e))?;
    let out_path = tools_dir.join("PawnIO_setup.exe");

    // 1. Получаем прямую ссылку на последний официальный релиз через GitHub Releases API
    let mut download_url =
        "https://github.com/namazso/PawnIO.Setup/releases/latest/download/PawnIO_setup.exe".to_string();
    if let Ok(resp) = ureq::get("https://api.github.com/repos/namazso/PawnIO.Setup/releases/latest")
        .set("User-Agent", "SysPulse/2.0")
        .call()
    {
        if let Ok(val) = resp.into_json::<serde_json::Value>() {
            if let Some(assets) = val.get("assets").and_then(|a| a.as_array()) {
                for a in assets {
                    let name = a.get("name").and_then(|n| n.as_str()).unwrap_or_default().to_lowercase();
                    if name.ends_with(".exe") {
                        if let Some(url) = a.get("browser_download_url").and_then(|u| u.as_str()) {
                            download_url = url.to_string();
                            break;
                        }
                    }
                }
            }
        }
    }

    // 2. Скачиваем установщик потоково в tools/PawnIO_setup.exe
    let resp = ureq::get(&download_url)
        .set("User-Agent", "SysPulse/2.0")
        .call()
        .map_err(|e| format!("Ошибка загрузки PawnIO с GitHub (namazso/PawnIO.Setup): {}", e))?;
    let mut reader = resp.into_reader();
    let mut file = File::create(&out_path).map_err(|e| format!("Не удалось создать файл установщика: {}", e))?;
    std::io::copy(&mut reader, &mut file).map_err(|e| format!("Ошибка записи PawnIO_setup.exe: {}", e))?;
    drop(file);

    // 3. Запускаем официальный установщик (Windows запросит подтверждение UAC)
    crate::win32::open_shell_target(&out_path.display().to_string());
    Ok(format!(
        "PawnIO_setup.exe загружен с GitHub (автор: namazso) и запущен: {}",
        out_path.display()
    ))
}

/// Ищет `LibreHardwareMonitor.exe` в папке (включая 1 уровень вложенности после распаковки ZIP)
fn find_lhm_exe(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("LibreHardwareMonitor.exe");
    if direct.exists() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                let sub = p.join("LibreHardwareMonitor.exe");
                if sub.exists() {
                    return Some(sub);
                }
            }
        }
    }
    None
}

/// Скачивает официальный релиз LibreHardwareMonitor (MPL-2.0, github.com/LibreHardwareMonitor/LibreHardwareMonitor),
/// распаковывает в `%LOCALAPPDATA%\SysPulse\tools\LibreHardwareMonitor\` и автоматически запускает свёрнутым.
/// Если уже распакован — просто запускает без повторного скачивания.
pub fn download_and_launch_lhm(base_dir: &Path) -> Result<String, String> {
    let tools_dir = base_dir.join("tools");
    let lhm_dir = tools_dir.join("LibreHardwareMonitor");
    fs::create_dir_all(&lhm_dir).map_err(|e| format!("Не удалось создать папку LibreHardwareMonitor: {}", e))?;

    let mut downloaded_now = false;
    let exe_path = if let Some(existing) = find_lhm_exe(&lhm_dir) {
        existing
    } else {
        // 1. Запрашиваем последний релиз через GitHub Releases API
        let resp = ureq::get("https://api.github.com/repos/LibreHardwareMonitor/LibreHardwareMonitor/releases/latest")
            .set("User-Agent", "SysPulse/2.0")
            .call()
            .map_err(|e| format!("Ошибка запроса GitHub API (LibreHardwareMonitor): {}", e))?;
        let val = resp
            .into_json::<serde_json::Value>()
            .map_err(|e| format!("Ошибка разбора ответа GitHub API: {}", e))?;

        let mut zip_url: Option<String> = None;
        if let Some(assets) = val.get("assets").and_then(|a| a.as_array()) {
            // Предпочитаем net472.zip (универсальный для Windows 10/11 без доп. .NET 8/9 runtime), иначе любой .zip
            for a in assets {
                let name = a.get("name").and_then(|n| n.as_str()).unwrap_or_default().to_lowercase();
                if name.ends_with(".zip") && name.contains("net472") {
                    zip_url = a.get("browser_download_url").and_then(|u| u.as_str()).map(|s| s.to_string());
                    break;
                }
            }
            if zip_url.is_none() {
                for a in assets {
                    let name = a.get("name").and_then(|n| n.as_str()).unwrap_or_default().to_lowercase();
                    if name.ends_with(".zip") {
                        zip_url = a.get("browser_download_url").and_then(|u| u.as_str()).map(|s| s.to_string());
                        break;
                    }
                }
            }
        }
        let download_url = zip_url.ok_or_else(|| "Не найден ZIP-архив в последнем релизе LibreHardwareMonitor".to_string())?;

        // 2. Скачиваем архив
        let zip_path = tools_dir.join("LibreHardwareMonitor.zip");
        let resp = ureq::get(&download_url)
            .set("User-Agent", "SysPulse/2.0")
            .call()
            .map_err(|e| format!("Ошибка скачивания LibreHardwareMonitor с GitHub: {}", e))?;
        let mut reader = resp.into_reader();
        let mut file = File::create(&zip_path).map_err(|e| format!("Не удалось создать ZIP-файл: {}", e))?;
        std::io::copy(&mut reader, &mut file).map_err(|e| format!("Ошибка записи ZIP-архива: {}", e))?;
        drop(file);

        // 3. Распаковываем встроенным PowerShell Expand-Archive
        let zp = zip_path.display().to_string().replace('\'', "''");
        let dp = lhm_dir.display().to_string().replace('\'', "''");
        let ps_unzip = format!("Expand-Archive -Path '{}' -DestinationPath '{}' -Force", zp, dp);
        run_powershell(&ps_unzip).map_err(|e| format!("Ошибка распаковки LibreHardwareMonitor: {}", e))?;
        let _ = fs::remove_file(&zip_path);
        downloaded_now = true;

        find_lhm_exe(&lhm_dir).ok_or_else(|| "После распаковки не найден LibreHardwareMonitor.exe".to_string())?
    };

    // 4. Запускаем LibreHardwareMonitor.exe (свёрнутым; манифест LHM сам запросит UAC при необходимости)
    let ep = exe_path.display().to_string().replace('\'', "''");
    let wd = exe_path
        .parent()
        .unwrap_or(&lhm_dir)
        .display()
        .to_string()
        .replace('\'', "''");
    let _ = run_powershell(&format!(
        "Start-Process -FilePath '{}' -WorkingDirectory '{}' -WindowStyle Minimized",
        ep, wd
    ));

    if downloaded_now {
        Ok(format!(
            "LibreHardwareMonitor скачан (GitHub, MPL-2.0), распакован и запущен! Обновляю датчики CPU..."
        ))
    } else {
        Ok("LibreHardwareMonitor запущен из кэша tools/LibreHardwareMonitor. Обновляю датчики CPU...".into())
    }
}

/// Считывает датчики из LibreHardwareMonitor / OpenHardwareMonitor WMI (использует PawnIO на Win11)
/// и ACPI Thermal Zones, если мост не запущен.
pub fn query_hardware_sensors(anticheat_active: bool) -> (bool, Vec<SensorEntry>) {
    if anticheat_active {
        return (false, Vec::new());
    }
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ns = $null
if (Get-CimInstance -Namespace root\LibreHardwareMonitor -ClassName Sensor -ErrorAction SilentlyContinue | Select-Object -First 1) {
    $ns = 'root\LibreHardwareMonitor'
} elseif (Get-CimInstance -Namespace root\OpenHardwareMonitor -ClassName Sensor -ErrorAction SilentlyContinue | Select-Object -First 1) {
    $ns = 'root\OpenHardwareMonitor'
}
if ($ns) {
    Write-Output "BRIDGE:$ns"
    Get-CimInstance -Namespace $ns -ClassName Sensor | Where-Object {
        $_.SensorType -in @('Temperature','Power','Fan','Voltage','Clock') -and $_.Value -ne $null
    } | Select-Object -First 40 | ForEach-Object {
        $v = [math]::Round([double]$_.Value, 1)
        Write-Output ("S|" + $_.SensorType + "|" + $_.Name + "|" + $v)
    }
} else {
    Write-Output "BRIDGE:NONE"
    Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.CurrentTemperature -gt 2732) {
            $c = [math]::Round(($_.CurrentTemperature / 10.0) - 273.15, 1)
            Write-Output ("A|Temperature|" + $_.InstanceName + "|" + $c)
        }
    }
}
"#;
    let Ok(out) = run_powershell(ps) else {
        return (false, Vec::new());
    };
    let mut bridge_active = false;
    let mut sensors = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("BRIDGE:") {
            bridge_active = rest != "NONE";
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() >= 4 {
            let src = if parts[0] == "S" { "PawnIO / LHM" } else { "ACPI WMI" };
            let unit = match parts[1] {
                "Temperature" => " °C",
                "Power" => " Вт",
                "Fan" => " RPM",
                "Voltage" => " В",
                "Clock" => " МГц",
                _ => "",
            };
            sensors.push(SensorEntry {
                category: parts[1].to_string(),
                name: parts[2].to_string(),
                value: format!("{}{}", parts[3], unit),
                source: src.to_string(),
            });
        }
    }
    (bridge_active, sensors)
}

/// Извлекает реальную температуру CPU (°C) и потребление CPU Package Power (Вт)
/// из датчиков PawnIO/LHM (игнорирует фейковые/заглушечные ACPI-зоны вроде 16°C).
pub fn extract_cpu_temp_and_power(sensors: &[SensorEntry]) -> (Option<f32>, Option<f32>) {
    let mut cpu_temp: Option<f32> = None;
    let mut cpu_power: Option<f32> = None;
    for s in sensors {
        let low = s.name.to_lowercase();
        let num = s.value.split_whitespace().next().and_then(|v| v.parse::<f32>().ok());
        if s.category == "Temperature" && s.source != "ACPI WMI" && cpu_temp.is_none() {
            if low.contains("tctl") || low.contains("tdie") || low.contains("package") || low.contains("ccd") || low.contains("core") {
                if let Some(v) = num {
                    if v >= 22.0 && v <= 115.0 {
                        cpu_temp = Some(v);
                    }
                }
            }
        }
        if s.category == "Power" && cpu_power.is_none() {
            if low.contains("package") || low.contains("cpu") || low.contains("ppt") {
                cpu_power = num;
            }
        }
    }
    (cpu_temp, cpu_power)
}

/// Собирает полную сводку состояния телеметрии (PawnIO, античиты, датчики)
pub fn collect_telemetry_status(sys: &System) -> TelemetryStatus {
    let active_anticheats = detect_active_anticheats(sys);
    let anticheat_active = !active_anticheats.is_empty();
    let (pawnio_installed, pawnio_status) = check_pawnio_installed();
    let (lhm_bridge_active, sensors) = query_hardware_sensors(anticheat_active);
    TelemetryStatus {
        pawnio_installed,
        pawnio_status,
        lhm_bridge_active,
        anticheat_active,
        active_anticheats,
        sensors,
    }
}

/// Собирает поядерную загрузку и частоту CPU (нулевые накладные расходы)
pub fn collect_per_core_telemetry(sys: &System) -> Vec<CoreTelemetry> {
    sys.cpus()
        .iter()
        .enumerate()
        .map(|(i, c)| CoreTelemetry {
            core_id: i,
            load_pct: c.cpu_usage().clamp(0.0, 100.0),
            freq_mhz: c.frequency(),
        })
        .collect()
}

/// Фоновый CSV-логгер телеметрии (для дебага температур, частот и VRAM во время игр)
pub struct TelemetryCsvLogger {
    pub active_path: Option<PathBuf>,
    pub rows_written: u64,
}

impl TelemetryCsvLogger {
    pub fn new() -> Self {
        Self {
            active_path: None,
            rows_written: 0,
        }
    }

    pub fn is_recording(&self) -> bool {
        self.active_path.is_some()
    }

    pub fn start(&mut self, base_dir: &Path) -> Result<PathBuf, String> {
        let dir = base_dir.join("telemetry");
        fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку telemetry: {}", e))?;
        let fname = format!("telemetry_{}.csv", Local::now().format("%Y%m%d_%H%M%S"));
        let path = dir.join(fname);
        let mut f = File::create(&path).map_err(|e| format!("Не удалось создать CSV: {}", e))?;
        writeln!(
            f,
            "timestamp,cpu_pct,cpu_mhz,ram_pct,ram_used_gb,gpu_load_pct,gpu_temp_c,vram_used_mb,net_kbps"
        )
        .map_err(|e| format!("Ошибка записи заголовка CSV: {}", e))?;
        self.active_path = Some(path.clone());
        self.rows_written = 0;
        Ok(path)
    }

    pub fn stop(&mut self) -> Option<(PathBuf, u64)> {
        let p = self.active_path.take()?;
        let n = self.rows_written;
        self.rows_written = 0;
        Some((p, n))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_sample(
        &mut self,
        cpu_pct: f32,
        cpu_mhz: u64,
        ram_pct: f64,
        ram_used_gb: f64,
        gpu_load: Option<f32>,
        gpu_temp: Option<f32>,
        vram_mb: Option<f64>,
        net_kbps: f64,
    ) {
        let Some(path) = &self.active_path else { return };
        if let Ok(mut f) = OpenOptions::new().append(true).open(path) {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let gl = gpu_load.map(|v| format!("{:.1}", v)).unwrap_or_default();
            let gt = gpu_temp.map(|v| format!("{:.1}", v)).unwrap_or_default();
            let vr = vram_mb.map(|v| format!("{:.0}", v)).unwrap_or_default();
            let _ = writeln!(
                f,
                "{},{:.1},{},{:.1},{:.2},{},{},{},{:.1}",
                ts, cpu_pct, cpu_mhz, ram_pct, ram_used_gb, gl, gt, vr, net_kbps
            );
            self.rows_written += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_logger_creates_header_and_appends_rows() {
        let tmp = std::env::temp_dir().join("syspulse_tel_test");
        let _ = fs::remove_dir_all(&tmp);
        let mut logger = TelemetryCsvLogger::new();
        let path = logger.start(&tmp).expect("start csv");
        logger.append_sample(42.5, 4700, 38.2, 12.1, Some(65.0), Some(58.5), Some(4096.0), 512.0);
        let (stopped_path, count) = logger.stop().expect("stop csv");
        assert_eq!(path, stopped_path);
        assert_eq!(count, 1);
        let content = fs::read_to_string(&path).expect("read csv");
        assert!(content.contains("cpu_pct,cpu_mhz"));
        assert!(content.contains("42.5,4700"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
