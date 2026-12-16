use crate::win32::{CREATE_NO_WINDOW, query_nt_timer_resolution, run_powershell};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Disks, System};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MicrocodeStatus {
    pub cpu_name: String,
    pub revision_hex: String,
    pub revision_num: u32,
    pub is_intel_13_14_affected: bool,
    pub is_outdated: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SchedulerJitterResult {
    pub samples: usize,
    pub avg_overshoot_us: f64,
    pub p95_overshoot_us: f64,
    pub max_overshoot_us: f64,
    pub verdict: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BenchmarkResults {
    pub cpu_single_ms: Option<u128>,
    pub cpu_multi_ms: Option<u128>,
    pub cpu_speedup: Option<f64>,
    pub ram_mb_s: Option<f64>,
    pub ram_integrity_ok: Option<bool>,
    pub ssd_write_mb_s: Option<f64>,
    pub ssd_read_mb_s: Option<f64>,
    #[serde(default)]
    pub scheduler_jitter: Option<SchedulerJitterResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnergyLifespanInfo {
    pub has_battery: bool,
    pub design_capacity_mwh: Option<u32>,
    pub full_charge_capacity_mwh: Option<u32>,
    pub wear_pct: Option<f64>,
    pub charge_pct: Option<u32>,
    pub ssd_trim_enabled: bool,
    pub recommendation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelTimerInfo {
    pub current_ms: f64,
    pub finest_ms: f64,
    pub coarsest_ms: f64,
    pub status_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GamingReadiness {
    pub refresh_rate_hz: String,
    pub game_mode_enabled: bool,
    pub hags_enabled: bool,
    pub power_plan: String,
    pub battery_wear_pct: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemDiagnostics {
    pub os_version: String,
    pub ram_total_gb: f64,
    pub ram_used_gb: f64,
    pub c_free_gb: f64,
    pub c_total_gb: f64,
    pub gpu_name: String,
    pub gpu_driver: String,
    pub motherboard: String,
    pub bios_version: String,
    pub microcode: MicrocodeStatus,
    pub smart_summary: String,
    pub smart_healthy: bool,
    pub problem_devices: Vec<String>,
    pub boot_time_sec: Option<f64>,
    pub gaming: GamingReadiness,
    #[serde(default)]
    pub energy: EnergyLifespanInfo,
    #[serde(default)]
    pub kernel_timer: KernelTimerInfo,
}

pub fn evaluate_intel_microcode(cpu_name: &str, rev: u32) -> MicrocodeStatus {
    let upper = cpu_name.to_uppercase();
    let is_affected = upper.contains("INTEL")
        && (upper.contains("13900")
            || upper.contains("13700")
            || upper.contains("13600")
            || upper.contains("14900")
            || upper.contains("14700")
            || upper.contains("14600"));

    let is_outdated = is_affected && rev > 0 && rev < 0x129;
    let rev_hex = if rev > 0 {
        format!("0x{:X}", rev)
    } else {
        "н/д".into()
    };

    let message = if is_outdated {
        format!(
            "ВНИМАНИЕ: Обнаружен Intel 13/14 gen с устаревшим микрокодом ({})! Рекомендуется обновить BIOS (до 0x129 / 0x12B+).",
            rev_hex
        )
    } else if is_affected {
        format!("Intel 13/14 gen: микрокод {} актуален (патч Vmin Shift применён).", rev_hex)
    } else {
        format!("Микрокод: {} (процессор не подвержен проблеме Intel Vmin Shift).", rev_hex)
    };

    MicrocodeStatus {
        cpu_name: cpu_name.to_string(),
        revision_hex: rev_hex,
        revision_num: rev,
        is_intel_13_14_affected: is_affected,
        is_outdated,
        message,
    }
}

pub fn parse_microcode_bytes(bytes: &[u8]) -> u32 {
    if bytes.len() >= 8 {
        let hi = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if hi != 0 {
            return hi;
        }
        return u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    if bytes.len() >= 4 {
        return u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    0
}

pub fn read_cpu_microcode() -> MicrocodeStatus {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") else {
        return MicrocodeStatus::default();
    };
    let cpu_name: String = key.get_value("ProcessorNameString").unwrap_or_else(|_| "Неизвестный CPU".into());
    let mut rev: u32 = 0;

    if let Ok(val) = key.get_raw_value("Update Revision") {
        rev = parse_microcode_bytes(&val.bytes);
    }
    if rev == 0 {
        if let Ok(val) = key.get_raw_value("Previous Update Revision") {
            rev = parse_microcode_bytes(&val.bytes);
        }
    }
    evaluate_intel_microcode(cpu_name.trim(), rev)
}

pub fn collect_quick_diagnostics() -> SystemDiagnostics {
    let mut sys = System::new_all();
    sys.refresh_all();

    let os_version = format!(
        "{} {}",
        System::name().unwrap_or_else(|| "Windows".into()),
        System::os_version().unwrap_or_default()
    );
    let ram_total_gb = (sys.total_memory() as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
    let ram_used_gb = (sys.used_memory() as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;

    let disks = Disks::new_with_refreshed_list();
    let (mut c_free_gb, mut c_total_gb) = (0.0, 0.0);
    for d in disks.list() {
        let mp = d.mount_point().to_string_lossy().to_uppercase();
        if mp.starts_with("C:") {
            c_free_gb = (d.available_space() as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
            c_total_gb = (d.total_space() as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
            break;
        }
    }

    let microcode = read_cpu_microcode();

    let ps_info = run_powershell(
        "$gpu = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $mb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $disks = Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.Model) [$($_.Status)]\" }; \
         $bad = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object -First 10 -ExpandProperty Name; \
         $boot = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} -MaxEvents 1 -ErrorAction SilentlyContinue; \
         $bootMs = if ($boot) { $boot.Properties[6].Value } else { '' }; \
         $pwr = (powercfg /getactivescheme) -replace '.*\\((.*)\\).*','$1'; \
         $hz = if ($gpu -and $gpu.CurrentRefreshRate) { \"$($gpu.CurrentRefreshRate) Гц\" } else { 'н/д' }; \
         $mbStr = if ($mb) { \"$($mb.Manufacturer) $($mb.Product)\".Trim() } else { '' }; \
         $bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $bs = Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $bf = Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1; \
         $bchg = if ($bat) { $bat.EstimatedChargeRemaining } else { '' }; \
         $bdes = if ($bs) { $bs.DesignedCapacity } else { '' }; \
         $bful = if ($bf) { $bf.FullChargedCapacity } else { '' }; \
         Write-Output \"GPU=$($gpu.Name)\"; \
         Write-Output \"GPUDRV=$($gpu.DriverVersion)\"; \
         Write-Output \"MB=$mbStr\"; \
         Write-Output \"BIOS=$($bios.SMBIOSBIOSVersion)\"; \
         Write-Output \"SMART=$($disks -join '; ')\"; \
         Write-Output \"BAD=$($bad -join '|')\"; \
         Write-Output \"BOOTMS=$bootMs\"; \
         Write-Output \"PWR=$pwr\"; \
         Write-Output \"HZ=$hz\"; \
         Write-Output \"BATCHG=$bchg\"; \
         Write-Output \"BATDES=$bdes\"; \
         Write-Output \"BATFUL=$bful\""
    )
    .unwrap_or_default();

    let mut gpu_name = "Не определена".to_string();
    let mut gpu_driver = "н/д".to_string();
    let mut motherboard = "Не определена".to_string();
    let mut bios_version = "н/д".to_string();
    let mut smart_summary = "OK".to_string();
    let mut problem_devices = Vec::new();
    let mut boot_time_sec = None;
    let mut power_plan = "Сбалансированная".to_string();
    let mut refresh_rate_hz = "н/д".to_string();
    let mut bat_charge: Option<u32> = None;
    let mut bat_design: Option<u32> = None;
    let mut bat_full: Option<u32> = None;

    for line in ps_info.lines() {
        if let Some(v) = line.strip_prefix("GPU=") { if !v.is_empty() { gpu_name = v.into(); } }
        else if let Some(v) = line.strip_prefix("GPUDRV=") { if !v.is_empty() { gpu_driver = v.into(); } }
        else if let Some(v) = line.strip_prefix("MB=") { if !v.is_empty() { motherboard = v.into(); } }
        else if let Some(v) = line.strip_prefix("BIOS=") { if !v.is_empty() { bios_version = v.into(); } }
        else if let Some(v) = line.strip_prefix("SMART=") { if !v.is_empty() { smart_summary = v.into(); } }
        else if let Some(v) = line.strip_prefix("BAD=") {
            problem_devices = v.split('|').filter(|s| !s.trim().is_empty()).map(|s| s.to_string()).collect();
        }
        else if let Some(v) = line.strip_prefix("BOOTMS=") {
            if let Ok(ms) = v.trim().parse::<f64>() {
                boot_time_sec = Some((ms / 1000.0 * 10.0).round() / 10.0);
            }
        }
        else if let Some(v) = line.strip_prefix("PWR=") { if !v.is_empty() { power_plan = v.into(); } }
        else if let Some(v) = line.strip_prefix("HZ=") { if !v.is_empty() { refresh_rate_hz = v.into(); } }
        else if let Some(v) = line.strip_prefix("BATCHG=") { bat_charge = v.trim().parse::<u32>().ok(); }
        else if let Some(v) = line.strip_prefix("BATDES=") { bat_design = v.trim().parse::<u32>().ok().filter(|&x| x > 0); }
        else if let Some(v) = line.strip_prefix("BATFUL=") { bat_full = v.trim().parse::<u32>().ok().filter(|&x| x > 0); }
    }
    gpu_driver = format_gpu_driver_version(&gpu_name, &gpu_driver);

    let smart_healthy = !smart_summary.to_uppercase().contains("PRED FAIL")
        && !smart_summary.to_uppercase().contains("ERROR");

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let game_mode_enabled = hkcu
        .open_subkey(r"Software\Microsoft\GameBar")
        .and_then(|k| k.get_value::<u32, _>("AutoGameModeEnabled"))
        .map(|v| v != 0)
        .unwrap_or(true);

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hags_enabled = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers")
        .and_then(|k| k.get_value::<u32, _>("HwSchMode"))
        .map(|v| v == 2)
        .unwrap_or(false);

    let ssd_trim_enabled = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\FileSystem")
        .and_then(|k| k.get_value::<u32, _>("DisableDeleteNotify"))
        .map(|v| v == 0)
        .unwrap_or(true);

    let has_battery = bat_charge.is_some() || bat_design.is_some();
    let wear_pct = match (bat_design, bat_full) {
        (Some(d), Some(f)) => Some(compute_battery_wear_pct(d, f)),
        _ => None,
    };

    let recommendation = if !ssd_trim_enabled {
        "ВНИМАНИЕ: TRIM для SSD отключён (DisableDeleteNotify != 0) — ускоряется износ ячеек NAND.".into()
    } else if let Some(w) = wear_pct {
        if w >= 30.0 {
            format!("Высокий износ аккумулятора ({:.1}%) — рекомендуется ограничить заряд до 80% или заменить АКБ.", w)
        } else {
            format!("Износ АКБ в пределах нормы ({:.1}%), команда TRIM для SSD активна.", w)
        }
    } else if c_total_gb > 0.0 && c_free_gb < 20.0 {
        "Для продления ресурса SSD (Over-Provisioning и выравнивание износа) рекомендуется держать свободными не менее 15–20% диска.".into()
    } else {
        "TRIM для SSD активен, запас свободного пространства оптимален для ресурса NAND-памяти.".into()
    };

    let kernel_timer = match query_nt_timer_resolution() {
        Some((cur, finest, coarsest)) => {
            let status_note = if cur <= 1.05 {
                format!(
                    "Высокоточный режим ядра ({:.3} мс) — минимальная задержка планировщика для САПР, аудио и игр",
                    cur
                )
            } else {
                format!(
                    "Энергосберегающий шаг таймера ({:.3} мс из диапазона {:.1}..{:.3} мс)",
                    cur, finest, coarsest
                )
            };
            KernelTimerInfo {
                current_ms: cur,
                finest_ms: finest,
                coarsest_ms: coarsest,
                status_note,
            }
        }
        None => KernelTimerInfo::default(),
    };

    SystemDiagnostics {
        os_version,
        ram_total_gb,
        ram_used_gb,
        c_free_gb,
        c_total_gb,
        gpu_name,
        gpu_driver,
        motherboard,
        bios_version,
        microcode,
        smart_summary,
        smart_healthy,
        problem_devices,
        boot_time_sec,
        gaming: GamingReadiness {
            refresh_rate_hz,
            game_mode_enabled,
            hags_enabled,
            power_plan,
            battery_wear_pct: wear_pct,
        },
        energy: EnergyLifespanInfo {
            has_battery,
            design_capacity_mwh: bat_design,
            full_charge_capacity_mwh: bat_full,
            wear_pct,
            charge_pct: bat_charge,
            ssd_trim_enabled,
            recommendation,
        },
        kernel_timer,
    }
}

pub fn run_cpu_benchmark() -> (u128, u128, f64) {
    let work = |seed: u64| -> u64 {
        let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        for _ in 0..400_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            x ^= x >> 17;
        }
        x
    };

    let t1 = Instant::now();
    let _sum1: u64 = (0..64u64).map(work).fold(0u64, u64::wrapping_add);
    let single_ms = t1.elapsed().as_millis().max(1);

    let t2 = Instant::now();
    let _sum2: u64 = (0..64u64).into_par_iter().map(work).reduce(|| 0u64, u64::wrapping_add);
    let multi_ms = t2.elapsed().as_millis().max(1);

    let speedup = ((single_ms as f64 / multi_ms as f64) * 100.0).round() / 100.0;
    (single_ms, multi_ms, speedup)
}

pub fn run_ram_benchmark() -> (f64, bool) {
    const SIZE_MB: usize = 64;
    let len = SIZE_MB * 1024 * 1024;
    let t = Instant::now();
    let mut buf = vec![0xA5u8; len];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31);
    }
    let ok = buf.iter().enumerate().all(|(i, &b)| b == (i as u8).wrapping_mul(31));
    let secs = t.elapsed().as_secs_f64().max(0.001);
    let mb_s = ((SIZE_MB as f64 * 2.0 / secs) * 10.0).round() / 10.0;
    (mb_s, ok)
}

pub fn run_ssd_benchmark() -> (f64, f64) {
    const SIZE_MB: usize = 64;
    let tmp_path = env::temp_dir().join("syspulse_ssd_bench.tmp");
    let chunk = vec![0x5Au8; 1024 * 1024];

    let tw = Instant::now();
    if let Ok(mut f) = File::create(&tmp_path) {
        for _ in 0..SIZE_MB {
            let _ = f.write_all(&chunk);
        }
        let _ = f.sync_all();
    }
    let write_mb_s = ((SIZE_MB as f64 / tw.elapsed().as_secs_f64().max(0.001)) * 10.0).round() / 10.0;

    let tr = Instant::now();
    if let Ok(mut f) = File::open(&tmp_path) {
        let mut rbuf = vec![0u8; 1024 * 1024];
        while let Ok(n) = f.read(&mut rbuf) {
            if n == 0 {
                break;
            }
        }
    }
    let read_mb_s = ((SIZE_MB as f64 / tr.elapsed().as_secs_f64().max(0.001)) * 10.0).round() / 10.0;
    let _ = fs::remove_file(&tmp_path);
    (write_mb_s, read_mb_s)
}

pub fn compute_battery_wear_pct(design_mwh: u32, full_mwh: u32) -> f64 {
    if design_mwh == 0 || full_mwh >= design_mwh {
        return 0.0;
    }
    let wear = (1.0 - (full_mwh as f64 / design_mwh as f64)) * 100.0;
    (wear.clamp(0.0, 100.0) * 10.0).round() / 10.0
}

pub fn run_scheduler_jitter_benchmark() -> SchedulerJitterResult {
    const SAMPLES: usize = 40;
    let target_us = 1000.0_f64;
    let mut overshoots = Vec::with_capacity(SAMPLES);

    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        thread::sleep(Duration::from_millis(1));
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        overshoots.push((elapsed_us - target_us).max(0.0));
    }

    overshoots.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg = overshoots.iter().sum::<f64>() / SAMPLES as f64;
    let p95_idx = ((SAMPLES as f64 * 0.95) as usize).min(SAMPLES - 1);
    let p95 = overshoots[p95_idx];
    let max_v = *overshoots.last().unwrap_or(&0.0);

    let round1 = |v: f64| (v * 10.0).round() / 10.0;
    let verdict = if p95 <= 1200.0 {
        "Отличная отзывчивость планировщика (< 1.2 мс P95) — готово к задачам реального времени и играм.".into()
    } else if p95 <= 8000.0 {
        "Умеренный разброс планировщика — активен сбалансированный шаг системного таймера.".into()
    } else {
        "Повышенный джиттер пробуждения (> 8 мс) — системный таймер в энергосберегающем режиме 15.6 мс или высокая фоновая нагрузка.".into()
    };

    SchedulerJitterResult {
        samples: SAMPLES,
        avg_overshoot_us: round1(avg),
        p95_overshoot_us: round1(p95),
        max_overshoot_us: round1(max_v),
        verdict,
    }
}

pub fn format_pc_passport(d: &SystemDiagnostics) -> String {
    let bat_line = if d.energy.has_battery {
        match (d.energy.wear_pct, d.energy.full_charge_capacity_mwh, d.energy.design_capacity_mwh) {
            (Some(w), Some(f), Some(des)) => format!("АКБ: износ {:.1}% ({} / {} мВт·ч)", w, f, des),
            _ => format!("АКБ: заряд {:?}%", d.energy.charge_pct),
        }
    } else {
        "Питание: стационарный ПК (AC)".into()
    };
    format!(
        "=== ХАРАКТЕРИСТИКИ ПК (SysPulse) ===\n\
         ОС: {}\n\
         CPU: {} (микрокод: {})\n\
         Материнская плата: {} (BIOS: {})\n\
         GPU: {} (драйвер: {})\n\
         RAM: {:.1} / {:.1} ГБ\n\
         Диск C:: свободно {:.1} из {:.1} ГБ (TRIM: {})\n\
         S.M.A.R.T.: {}\n\
         Энергоэффективность: {} | Схема: {}\n\
         Таймер ядра NT: {:.3} мс | Монитор: {} | HAGS: {} | Game Mode: {}",
        d.os_version,
        d.microcode.cpu_name,
        d.microcode.revision_hex,
        d.motherboard,
        d.bios_version,
        d.gpu_name,
        d.gpu_driver,
        d.ram_used_gb,
        d.ram_total_gb,
        d.c_free_gb,
        d.c_total_gb,
        if d.energy.ssd_trim_enabled { "Вкл" } else { "Выкл" },
        d.smart_summary,
        bat_line,
        d.gaming.power_plan,
        d.kernel_timer.current_ms,
        d.gaming.refresh_rate_hz,
        if d.gaming.hags_enabled { "Вкл" } else { "Выкл" },
        if d.gaming.game_mode_enabled { "Вкл" } else { "Выкл" }
    )
}

#[derive(Debug, Clone, Default)]
pub struct LiveGpuThermalSample {
    pub gpu_load_pct: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub vram_used_mb: Option<f32>,
    pub vram_total_mb: Option<f32>,
    pub gpu_clock_mhz: Option<u32>,
    pub cpu_temp_c: Option<f32>,
}

pub fn parse_nvidia_smi_csv(line: &str) -> LiveGpuThermalSample {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    let mut s = LiveGpuThermalSample::default();
    if parts.len() >= 5 {
        s.gpu_load_pct = parts[0].parse::<f32>().ok().map(|v| v.clamp(0.0, 100.0));
        s.gpu_temp_c = parts[1].parse::<f32>().ok().map(|v| (v * 10.0).round() / 10.0);
        s.vram_used_mb = parts[2].parse::<f32>().ok();
        s.vram_total_mb = parts[3].parse::<f32>().ok().filter(|&v| v > 0.0);
        s.gpu_clock_mhz = parts[4].parse::<f32>().ok().map(|v| v.round() as u32);
    }
    s
}

pub fn sample_gpu_and_thermal(probe_cpu_temp: bool) -> LiveGpuThermalSample {
    let mut out = LiveGpuThermalSample::default();

    if let Ok(res) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=utilization.gpu,temperature.gpu,memory.used,memory.total,clocks.gr",
            "--format=csv,noheader,nounits",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if res.status.success() {
            let text = String::from_utf8_lossy(&res.stdout);
            if let Some(first_line) = text.lines().find(|l| !l.trim().is_empty()) {
                out = parse_nvidia_smi_csv(first_line);
            }
        }
    }

    if probe_cpu_temp {
        let ps = run_powershell(
            "$t = $null; \
             foreach ($ns in @('root\\LibreHardwareMonitor','root\\OpenHardwareMonitor')) { \
               $s = Get-CimInstance -Namespace $ns -ClassName Sensor -ErrorAction SilentlyContinue | Where-Object { $_.SensorType -eq 'Temperature' -and $_.Name -match 'CPU|Package|Tctl|Tdie|Core' } | Select-Object -First 1; \
               if ($s -and $s.Value -gt 22 -and $s.Value -lt 115) { $t = [math]::Round($s.Value, 1); break } \
             }; \
             if ($null -eq $t) { \
               $z = Get-CimInstance -Namespace root\\wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object -First 1; \
               if ($z) { $c = [math]::Round(($z.CurrentTemperature - 2732) / 10.0, 1); if ($c -gt 22 -and $c -lt 115) { $t = $c } } \
             }; \
             if ($null -ne $t) { Write-Output $t }"
        )
        .unwrap_or_default();
        out.cpu_temp_c = ps.trim().replace(',', ".").parse::<f32>().ok();
    }

    out
}

pub fn format_gpu_driver_version(gpu_name: &str, raw_version: &str) -> String {
    let trimmed = raw_version.trim();
    if trimmed.is_empty() || trimmed == "н/д" {
        return "н/д".to_string();
    }
    if gpu_name.to_lowercase().contains("nvidia") {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 4 {
            let p2 = parts[2];
            let p3 = parts[3];
            if !p2.is_empty()
                && p3.len() == 4
                && p2.chars().all(|c| c.is_ascii_digit())
                && p3.chars().all(|c| c.is_ascii_digit())
            {
                if let Some(last_digit) = p2.chars().last() {
                    let major = format!("{}{}", last_digit, &p3[0..2]);
                    let minor = &p3[2..4];
                    return format!("{}.{} (WDDM {})", major, minor, trimmed);
                }
            }
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_outdated_intel_14th_gen_microcode() {
        let st = evaluate_intel_microcode("Intel(R) Core(TM) i9-14900K", 0x123);
        assert!(st.is_intel_13_14_affected);
        assert!(st.is_outdated);
    }

    #[test]
    fn accepts_patched_intel_14th_gen_microcode() {
        let st = evaluate_intel_microcode("Intel(R) Core(TM) i7-14700K", 0x12B);
        assert!(st.is_intel_13_14_affected);
        assert!(!st.is_outdated);
    }

    #[test]
    fn ignores_non_affected_amd_cpu() {
        let st = evaluate_intel_microcode("AMD Ryzen 7 7800X3D", 0xA601206);
        assert!(!st.is_intel_13_14_affected);
        assert!(!st.is_outdated);
    }

    #[test]
    fn parses_amd_4byte_and_intel_8byte_microcode() {
        assert_eq!(parse_microcode_bytes(&[0x3B, 0x40, 0x40, 0x0B]), 0x0B40403B);
        assert_eq!(parse_microcode_bytes(&[0, 0, 0, 0, 0x2B, 0x01, 0, 0]), 0x12B);
    }

    #[test]
    fn computes_battery_wear_percentage_accurately() {
        assert_eq!(compute_battery_wear_pct(60_000, 51_000), 15.0);
        assert_eq!(compute_battery_wear_pct(50_000, 52_000), 0.0);
    }

    #[test]
    fn parses_nvidia_smi_csv_with_fractional_temp() {
        let s = parse_nvidia_smi_csv("60, 54.74, 4790, 8188, 2850");
        assert_eq!(s.gpu_load_pct, Some(60.0));
        assert_eq!(s.gpu_temp_c, Some(54.7));
        assert_eq!(s.vram_used_mb, Some(4790.0));
        assert_eq!(s.vram_total_mb, Some(8188.0));
        assert_eq!(s.gpu_clock_mhz, Some(2850));
    }

    #[test]
    fn decodes_nvidia_wddm_driver_version() {
        assert_eq!(
            format_gpu_driver_version("NVIDIA GeForce RTX 4060", "32.0.16.2140"),
            "621.40 (WDDM 32.0.16.2140)"
        );
        assert_eq!(
            format_gpu_driver_version("NVIDIA GeForce RTX 4090", "32.0.15.6636"),
            "566.36 (WDDM 32.0.15.6636)"
        );
        assert_eq!(
            format_gpu_driver_version("AMD Radeon RX 7800 XT", "32.0.12033.1030"),
            "32.0.12033.1030"
        );
    }
}

