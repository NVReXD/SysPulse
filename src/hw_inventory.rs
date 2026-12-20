// Приватная глубокая аппаратная инвентаризация (Local-Only).
// Собирает максимальные сведения о железе (SMBIOS UUID, материнская плата, BIOS,
// каждая планка ОЗУ с парт-номером и серийником, NVMe/SSD, мониторы EDID, MAC-адреса)
// исключительно через read-only WMI/CIM без драйверов.
// ВАЖНО: эти данные НИКОГДА не передаются в SystemSnapshot, Отчёт для ИИ, HTML-паспорт или JSON-снимки.

use crate::win32::run_powershell;
use serde::Deserialize;

#[derive(Debug, Clone, Default)]
pub struct RamStickInfo {
    pub slot: String,
    pub manufacturer: String,
    pub part_number: String,
    pub serial: String,
    pub capacity_gb: f64,
    pub speed_mhz: u32,
    pub configured_mhz: u32,
    pub voltage_mv: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DiskDriveInfo {
    pub model: String,
    pub interface_type: String,
    pub size_gb: f64,
    pub firmware: String,
    pub serial: String,
}

#[derive(Debug, Clone, Default)]
pub struct MonitorEdidInfo {
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub year: u32,
}

#[derive(Debug, Clone, Default)]
pub struct NicMacInfo {
    pub name: String,
    pub mac: String,
    pub speed_mbps: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PrivateHardwareInventory {
    pub collected_at: String,
    pub system_vendor: String,
    pub system_product: String,
    pub smbios_uuid: String,
    pub board_vendor: String,
    pub board_product: String,
    pub board_serial: String,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub bios_serial: String,
    pub cpu_name: String,
    pub cpu_socket: String,
    pub cpu_id: String,
    pub cpu_cores_threads: String,
    pub cpu_l2_l3: String,
    pub ram_sticks: Vec<RamStickInfo>,
    pub disks: Vec<DiskDriveInfo>,
    pub monitors: Vec<MonitorEdidInfo>,
    pub nics: Vec<NicMacInfo>,
}

/// Маскирует серийный номер / UUID / MAC для безопасной демонстрации экрана
pub fn mask_sensitive(val: &str, hide: bool) -> String {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed == "н/д" || trimmed == "—" {
        return "—".to_string();
    }
    if !hide {
        return trimmed.to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "••••".to_string();
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}••••••{}", prefix, suffix)
}

/// Декодирует массив ASCII-кодов u16 из WmiMonitorID в чистую строку
pub fn decode_edid_u16_array(arr: &[u16]) -> String {
    arr.iter()
        .take_while(|&&c| c != 0)
        .filter_map(|&c| char::from_u32(c as u32))
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Deserialize, Default)]
struct RawInventoryJson {
    #[serde(default)]
    sys_vendor: Option<String>,
    #[serde(default)]
    sys_name: Option<String>,
    #[serde(default)]
    sys_uuid: Option<String>,
    #[serde(default)]
    mb_vendor: Option<String>,
    #[serde(default)]
    mb_prod: Option<String>,
    #[serde(default)]
    mb_serial: Option<String>,
    #[serde(default)]
    bios_vendor: Option<String>,
    #[serde(default)]
    bios_ver: Option<String>,
    #[serde(default)]
    bios_date: Option<String>,
    #[serde(default)]
    bios_serial: Option<String>,
    #[serde(default)]
    cpu_name: Option<String>,
    #[serde(default)]
    cpu_socket: Option<String>,
    #[serde(default)]
    cpu_id: Option<String>,
    #[serde(default)]
    cpu_cores: Option<u32>,
    #[serde(default)]
    cpu_threads: Option<u32>,
    #[serde(default)]
    cpu_l2_kb: Option<u32>,
    #[serde(default)]
    cpu_l3_kb: Option<u32>,
    #[serde(default)]
    ram: Vec<RawRam>,
    #[serde(default)]
    disks: Vec<RawDisk>,
    #[serde(default)]
    monitors: Vec<RawMonitor>,
    #[serde(default)]
    nics: Vec<RawNic>,
}

#[derive(Deserialize, Default)]
struct RawRam {
    #[serde(default)]
    slot: Option<String>,
    #[serde(default)]
    mfg: Option<String>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    cap: Option<u64>,
    #[serde(default)]
    speed: Option<u32>,
    #[serde(default)]
    cfg_speed: Option<u32>,
    #[serde(default)]
    volt: Option<u32>,
}

#[derive(Deserialize, Default)]
struct RawDisk {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    iface: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    fw: Option<String>,
    #[serde(default)]
    serial: Option<String>,
}

#[derive(Deserialize, Default)]
struct RawMonitor {
    #[serde(default)]
    mfg: Vec<u16>,
    #[serde(default)]
    model: Vec<u16>,
    #[serde(default)]
    serial: Vec<u16>,
    #[serde(default)]
    year: Option<u32>,
}

#[derive(Deserialize, Default)]
struct RawNic {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    speed: Option<u64>,
}

fn clean_opt(s: Option<String>) -> String {
    s.map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "—".to_string())
}

/// Собирает полный приватный дамп аппаратной конфигурации через read-only PowerShell CIM/WMI (без драйверов)
pub fn collect_private_hardware_inventory() -> PrivateHardwareInventory {
    let mut inv = PrivateHardwareInventory {
        collected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        ..Default::default()
    };

    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$csp = Get-CimInstance Win32_ComputerSystemProduct | Select-Object -First 1
$mb  = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$bi  = Get-CimInstance Win32_BIOS | Select-Object -First 1
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ram = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    [PSCustomObject]@{
        slot = $_.DeviceLocator
        mfg = $_.Manufacturer
        part = $_.PartNumber
        serial = $_.SerialNumber
        cap = [uint64]$_.Capacity
        speed = [uint32]$_.Speed
        cfg_speed = [uint32]$_.ConfiguredClockSpeed
        volt = [uint32]$_.ConfiguredVoltage
    }
})
$disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object {
    [PSCustomObject]@{
        model = $_.Model
        iface = $_.InterfaceType
        size = [uint64]$_.Size
        fw = $_.FirmwareRevision
        serial = $_.SerialNumber
    }
})
$mons = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID | ForEach-Object {
    [PSCustomObject]@{
        mfg = @($_.ManufacturerName)
        model = @($_.UserFriendlyName)
        serial = @($_.SerialNumberID)
        year = [uint32]$_.YearOfManufacture
    }
})
$nics = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PhysicalAdapter -eq $true -and $_.MACAddress } | ForEach-Object {
    [PSCustomObject]@{
        name = $_.Name
        mac = $_.MACAddress
        speed = [uint64]$_.Speed
    }
})
$bdate = if ($bi.ReleaseDate) { $bi.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }
[PSCustomObject]@{
    sys_vendor = $csp.Vendor
    sys_name = $csp.Name
    sys_uuid = $csp.UUID
    mb_vendor = $mb.Manufacturer
    mb_prod = $mb.Product
    mb_serial = $mb.SerialNumber
    bios_vendor = $bi.Manufacturer
    bios_ver = $bi.SMBIOSBIOSVersion
    bios_date = $bdate
    bios_serial = $bi.SerialNumber
    cpu_name = $cpu.Name
    cpu_socket = $cpu.SocketDesignation
    cpu_id = $cpu.ProcessorId
    cpu_cores = [uint32]$cpu.NumberOfCores
    cpu_threads = [uint32]$cpu.NumberOfLogicalProcessors
    cpu_l2_kb = [uint32]$cpu.L2CacheSize
    cpu_l3_kb = [uint32]$cpu.L3CacheSize
    ram = $ram
    disks = $disks
    monitors = $mons
    nics = $nics
} | ConvertTo-Json -Depth 4 -Compress
"#;

    if let Ok(raw_str) = run_powershell(ps) {
        if let Some(json_start) = raw_str.find('{') {
            if let Ok(parsed) = serde_json::from_str::<RawInventoryJson>(&raw_str[json_start..]) {
                inv.system_vendor = clean_opt(parsed.sys_vendor);
                inv.system_product = clean_opt(parsed.sys_name);
                inv.smbios_uuid = clean_opt(parsed.sys_uuid);
                inv.board_vendor = clean_opt(parsed.mb_vendor);
                inv.board_product = clean_opt(parsed.mb_prod);
                inv.board_serial = clean_opt(parsed.mb_serial);
                inv.bios_vendor = clean_opt(parsed.bios_vendor);
                inv.bios_version = clean_opt(parsed.bios_ver);
                inv.bios_date = clean_opt(parsed.bios_date);
                inv.bios_serial = clean_opt(parsed.bios_serial);
                inv.cpu_name = clean_opt(parsed.cpu_name);
                inv.cpu_socket = clean_opt(parsed.cpu_socket);
                inv.cpu_id = clean_opt(parsed.cpu_id);
                inv.cpu_cores_threads = format!(
                    "{} ядер / {} потоков",
                    parsed.cpu_cores.unwrap_or(0),
                    parsed.cpu_threads.unwrap_or(0)
                );
                let l2_mb = parsed.cpu_l2_kb.unwrap_or(0) as f64 / 1024.0;
                let l3_mb = parsed.cpu_l3_kb.unwrap_or(0) as f64 / 1024.0;
                inv.cpu_l2_l3 = format!("L2: {:.1} МБ | L3: {:.1} МБ", l2_mb, l3_mb);

                inv.ram_sticks = parsed
                    .ram
                    .into_iter()
                    .map(|r| RamStickInfo {
                        slot: clean_opt(r.slot),
                        manufacturer: clean_opt(r.mfg),
                        part_number: clean_opt(r.part),
                        serial: clean_opt(r.serial),
                        capacity_gb: r.cap.unwrap_or(0) as f64 / 1_073_741_824.0,
                        speed_mhz: r.speed.unwrap_or(0),
                        configured_mhz: r.cfg_speed.unwrap_or(0),
                        voltage_mv: r.volt.unwrap_or(0),
                    })
                    .collect();

                inv.disks = parsed
                    .disks
                    .into_iter()
                    .map(|d| DiskDriveInfo {
                        model: clean_opt(d.model),
                        interface_type: clean_opt(d.iface),
                        size_gb: d.size.unwrap_or(0) as f64 / 1_000_000_000.0,
                        firmware: clean_opt(d.fw),
                        serial: clean_opt(d.serial),
                    })
                    .collect();

                inv.monitors = parsed
                    .monitors
                    .into_iter()
                    .map(|m| {
                        let mfg = decode_edid_u16_array(&m.mfg);
                        let model = decode_edid_u16_array(&m.model);
                        let serial = decode_edid_u16_array(&m.serial);
                        MonitorEdidInfo {
                            manufacturer: if mfg.is_empty() { "—".into() } else { mfg },
                            model: if model.is_empty() { "—".into() } else { model },
                            serial: if serial.is_empty() { "—".into() } else { serial },
                            year: m.year.unwrap_or(0),
                        }
                    })
                    .collect();

                inv.nics = parsed
                    .nics
                    .into_iter()
                    .map(|n| {
                        let raw_mbps = n.speed.unwrap_or(0) / 1_000_000;
                        // Windows WMI возвращает i64::MAX (9223372036854 Мбит/с) для отключённых адаптеров — отфильтровываем
                        let speed_mbps = if raw_mbps > 100_000 { 0 } else { raw_mbps };
                        NicMacInfo {
                            name: clean_opt(n.name),
                            mac: clean_opt(n.mac),
                            speed_mbps,
                        }
                    })
                    .collect();
            }
        }
    }

    inv
}

/// Форматирует локальный текстовый отчёт (для ручного копирования пользователем)
pub fn format_private_inventory_text(inv: &PrivateHardwareInventory, hide_serials: bool) -> String {
    let mut s = format!(
        "=== SysPulse Private Hardware Inventory (LOCAL-ONLY, {}) ===\n\
         System: {} {} | UUID: {}\n\
         Motherboard: {} {} | S/N: {}\n\
         BIOS: {} {} ({}) | S/N: {}\n\
         CPU: {} | Socket: {} | ID: {} | {} | {}\n",
        inv.collected_at,
        inv.system_vendor,
        inv.system_product,
        mask_sensitive(&inv.smbios_uuid, hide_serials),
        inv.board_vendor,
        inv.board_product,
        mask_sensitive(&inv.board_serial, hide_serials),
        inv.bios_vendor,
        inv.bios_version,
        inv.bios_date,
        mask_sensitive(&inv.bios_serial, hide_serials),
        inv.cpu_name,
        inv.cpu_socket,
        mask_sensitive(&inv.cpu_id, hide_serials),
        inv.cpu_cores_threads,
        inv.cpu_l2_l3,
    );
    if !inv.ram_sticks.is_empty() {
        s.push_str("\n[RAM Modules]\n");
        for r in &inv.ram_sticks {
            s.push_str(&format!(
                "- {} | {} {} | {:.0} GB | {} MHz (cfg {} MHz, {} mV) | S/N: {}\n",
                r.slot,
                r.manufacturer,
                r.part_number,
                r.capacity_gb,
                r.speed_mhz,
                r.configured_mhz,
                r.voltage_mv,
                mask_sensitive(&r.serial, hide_serials),
            ));
        }
    }
    if !inv.disks.is_empty() {
        s.push_str("\n[Storage Drives]\n");
        for d in &inv.disks {
            s.push_str(&format!(
                "- {} ({}) | {:.0} GB | FW: {} | S/N: {}\n",
                d.model,
                d.interface_type,
                d.size_gb,
                d.firmware,
                mask_sensitive(&d.serial, hide_serials),
            ));
        }
    }
    if !inv.monitors.is_empty() {
        s.push_str("\n[Monitors (EDID)]\n");
        for m in &inv.monitors {
            s.push_str(&format!(
                "- {} {} ({}) | S/N: {}\n",
                m.manufacturer,
                m.model,
                m.year,
                mask_sensitive(&m.serial, hide_serials),
            ));
        }
    }
    if !inv.nics.is_empty() {
        s.push_str("\n[Physical Network Adapters]\n");
        for n in &inv.nics {
            s.push_str(&format!(
                "- {} | MAC: {} | {} Mbps\n",
                n.name,
                mask_sensitive(&n.mac, hide_serials),
                n.speed_mbps,
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_edid_and_masks_serials_safely() {
        let edid = [65_u16, 83, 85, 83, 0, 0];
        assert_eq!(decode_edid_u16_array(&edid), "ASUS");
        assert_eq!(mask_sensitive("SN1234567890", false), "SN1234567890");
        let masked = mask_sensitive("SN1234567890", true);
        assert!(masked.starts_with("SN") && masked.ends_with("90") && masked.contains("••"));
        assert!(!masked.contains("345678"));
    }
}
