// Модуль 6: Сетевой монитор (адаптация NetMonitor на базе прямого вызова iphlpapi.dll)
// + Диагностика сети (пинг и джиттер до шлюза роутера vs внешний узел) и кнопка сброса DNS.

use crate::win32::{CREATE_NO_WINDOW, local_hms, run_powershell};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use sysinfo::{ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketRow {
    pub protocol: String,
    pub pid: u32,
    pub process_name: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub scope: String, // WAN / LAN / Loopback
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetEvent {
    pub time: String,
    pub kind: String, // [НОВОЕ] / [ЗАКРЫТО]
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingDiagnostics {
    pub gateway_ip: String,
    pub gateway_avg_ms: Option<f64>,
    pub gateway_jitter_ms: Option<f64>,
    pub gateway_loss_pct: u32,
    pub external_host: String,
    pub external_avg_ms: Option<f64>,
    pub external_jitter_ms: Option<f64>,
    pub external_loss_pct: u32,
    pub verdict: String,
}

/// Полный диагностический дамп сетевых адаптеров, маршрутов, DNS/NRPT, MTU и прокси
/// (помогает быстро найти причину поломки интернета после кривой установки/удаления VPN).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkAdapterDump {
    pub collected_at: String,
    pub warnings: Vec<String>,
    pub full_text: String,
}

// Структуры Win32 iphlpapi.dll для мгновенного чтения таблицы сокетов без сторонних драйверов
#[repr(C)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        p_udp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn classify_ip(ip: Ipv4Addr) -> &'static str {
    if ip.is_loopback() || ip.is_unspecified() {
        "Loopback"
    } else if ip.is_private() || ip.is_link_local() {
        "LAN"
    } else {
        "WAN"
    }
}

/// Читает все активные TCP/UDP соединения системы напрямую через iphlpapi.dll (за 1-2 мс)
pub fn snapshot_sockets() -> Vec<SocketRow> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut pid_names: HashMap<u32, String> = HashMap::new();
    for (pid, proc_) in sys.processes() {
        pid_names.insert(pid.as_u32(), proc_.name().to_string_lossy().to_string());
    }

    let mut rows = Vec::new();
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;

    // 1. Чтение TCP-таблицы
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 1, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 1, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                let count = *(buf.as_ptr() as *const u32) as usize;
                let table_ptr = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
                for i in 0..count {
                    let r = &*table_ptr.add(i);
                    let lip = Ipv4Addr::from(u32::from_be(r.dw_local_addr));
                    let lport = u16::from_be((r.dw_local_port & 0xFFFF) as u16);
                    let rip = Ipv4Addr::from(u32::from_be(r.dw_remote_addr));
                    let rport = u16::from_be((r.dw_remote_port & 0xFFFF) as u16);
                    let pname = pid_names
                        .get(&r.dw_owning_pid)
                        .cloned()
                        .unwrap_or_else(|| format!("PID {}", r.dw_owning_pid));
                    rows.push(SocketRow {
                        protocol: "TCP".into(),
                        pid: r.dw_owning_pid,
                        process_name: pname,
                        local_addr: format!("{}:{}", lip, lport),
                        remote_addr: format!("{}:{}", rip, rport),
                        state: tcp_state_name(r.dw_state).into(),
                        scope: classify_ip(rip).into(),
                    });
                }
            }
        }

        // 2. Чтение UDP-таблицы
        let mut usize_buf: u32 = 0;
        GetExtendedUdpTable(std::ptr::null_mut(), &mut usize_buf, 1, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if usize_buf > 0 {
            let mut buf = vec![0u8; usize_buf as usize];
            if GetExtendedUdpTable(buf.as_mut_ptr(), &mut usize_buf, 1, AF_INET, UDP_TABLE_OWNER_PID, 0) == 0 {
                let count = *(buf.as_ptr() as *const u32) as usize;
                let table_ptr = buf.as_ptr().add(4) as *const MibUdpRowOwnerPid;
                for i in 0..count {
                    let r = &*table_ptr.add(i);
                    let lip = Ipv4Addr::from(u32::from_be(r.dw_local_addr));
                    let lport = u16::from_be((r.dw_local_port & 0xFFFF) as u16);
                    let pname = pid_names
                        .get(&r.dw_owning_pid)
                        .cloned()
                        .unwrap_or_else(|| format!("PID {}", r.dw_owning_pid));
                    rows.push(SocketRow {
                        protocol: "UDP".into(),
                        pid: r.dw_owning_pid,
                        process_name: pname,
                        local_addr: format!("{}:{}", lip, lport),
                        remote_addr: "*:*".into(),
                        state: "LISTENING".into(),
                        scope: classify_ip(lip).into(),
                    });
                }
            }
        }
    }

    rows
}

/// Вычисляет события `[НОВОЕ]` и `[ЗАКРЫТО]` между двумя снимками сокетов
pub fn diff_socket_events(prev: &HashSet<String>, current: &[SocketRow]) -> (HashSet<String>, Vec<NetEvent>) {
    let mut next_set = HashSet::new();
    let mut events = Vec::new();
    let now = local_hms();

    for row in current {
        if row.scope == "Loopback" || row.state == "LISTENING" {
            continue;
        }
        let key = format!("{} {} -> {} ({})", row.protocol, row.process_name, row.remote_addr, row.state);
        if !prev.contains(&key) {
            events.push(NetEvent {
                time: now.clone(),
                kind: "[НОВОЕ]".into(),
                summary: key.clone(),
            });
        }
        next_set.insert(key);
    }

    for old in prev {
        if !next_set.contains(old) {
            events.push(NetEvent {
                time: now.clone(),
                kind: "[ЗАКРЫТО]".into(),
                summary: old.clone(),
            });
        }
    }
    (next_set, events)
}

/// Сбрасывает локальный DNS-кэш Windows (`ipconfig /flushdns`)
pub fn flush_dns_cache() -> String {
    match Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => "DNS-кэш Windows успешно очищен (ipconfig /flushdns).".into(),
        Ok(o) => format!("Ошибка flushdns: код {:?}", o.status.code()),
        Err(e) => format!("Не удалось запустить ipconfig: {}", e),
    }
}

/// Выполняет диагностику пинга и джиттера: шлюз роутера vs внешний узел (77.88.8.8)
pub fn run_ping_diagnostics() -> PingDiagnostics {
    let gw_ip = run_powershell(
        "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop)"
    )
    .unwrap_or_default()
    .trim()
    .to_string();

    let (gw_avg, gw_jit, gw_loss) = if !gw_ip.is_empty() {
        measure_ping(&gw_ip)
    } else {
        (None, None, 100)
    };

    let ext_host = "77.88.8.8".to_string();
    let (ext_avg, ext_jit, ext_loss) = measure_ping(&ext_host);

    let verdict = if gw_loss >= 50 || gw_avg.unwrap_or(0.0) > 25.0 {
        "Проблема на локальном участке (Wi-Fi / роутер / кабель).".into()
    } else if ext_loss > 0 || ext_avg.unwrap_or(0.0) > 100.0 {
        "Локальная сеть в норме, задержки или потери на стороне провайдера.".into()
    } else {
        "Сеть стабильна: и роутер, и внешний канал отвечают без потерь.".into()
    };

    PingDiagnostics {
        gateway_ip: if gw_ip.is_empty() { "не определён".into() } else { gw_ip },
        gateway_avg_ms: gw_avg,
        gateway_jitter_ms: gw_jit,
        gateway_loss_pct: gw_loss,
        external_host: ext_host,
        external_avg_ms: ext_avg,
        external_jitter_ms: ext_jit,
        external_loss_pct: ext_loss,
        verdict,
    }
}

fn measure_ping(host: &str) -> (Option<f64>, Option<f64>, u32) {
    let script = format!(
        "$r = Test-Connection -ComputerName '{}' -Count 4 -ErrorAction SilentlyContinue; if ($r) {{ ($r | ForEach-Object {{ $_.ResponseTime }}) -join ',' }}",
        host
    );
    let out = run_powershell(&script).unwrap_or_default();
    let times: Vec<f64> = out
        .split(',')
        .filter_map(|s| s.trim().parse::<f64>().ok())
        .collect();
    if times.is_empty() {
        return (None, None, 100);
    }
    let avg = times.iter().sum::<f64>() / times.len() as f64;
    let jitter = if times.len() > 1 {
        let diffs: f64 = times.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some((diffs / (times.len() - 1) as f64 * 10.0).round() / 10.0)
    } else {
        Some(0.0)
    };
    let loss = ((4usize.saturating_sub(times.len())) * 25) as u32;
    (Some((avg * 10.0).round() / 10.0), jitter, loss)
}

/// Анализирует ключевые признаки «сломанной сети после VPN» (прокси, NRPT, несколько шлюзов, VPN-адаптеры).
pub fn analyze_vpn_dump_warnings(
    proxy_enabled: bool,
    proxy_server: &str,
    winhttp_has_proxy: bool,
    nrpt_count: usize,
    default_routes_count: usize,
    vpn_adapters: &[String],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if proxy_enabled {
        let srv = if proxy_server.trim().is_empty() {
            "не указан"
        } else {
            proxy_server.trim()
        };
        warnings.push(format!(
            "Включён системный прокси WinINET (ProxyEnable=1, сервер: {}). После удаления VPN это часто блокирует выход в сеть.",
            srv
        ));
    }
    if winhttp_has_proxy {
        warnings.push(
            "Обнаружен системный прокси WinHTTP (не Direct Access). Сброс: netsh winhttp reset proxy."
                .to_string(),
        );
    }
    if nrpt_count > 0 {
        warnings.push(format!(
            "Найдены правила DNS NRPT ({} шт.) — часто остаются от VPN и ломают разрешение доменов.",
            nrpt_count
        ));
    }
    if default_routes_count > 1 {
        warnings.push(format!(
            "Обнаружено {} маршрутов по умолчанию (0.0.0.0/0) — возможен конфликт метрик/шлюзов после VPN.",
            default_routes_count
        ));
    }
    if !vpn_adapters.is_empty() {
        warnings.push(format!(
            "Найдены виртуальные/VPN-адаптеры ({} шт.): {}",
            vpn_adapters.len(),
            vpn_adapters.join(", ")
        ));
    }
    warnings
}

/// Собирает полный дамп всех сетевых адаптеров, IP/DNS, NRPT, системного прокси, маршрутов и MTU.
/// Полностью read-only операция (ничего не меняет в системе).
pub fn collect_network_adapter_dump() -> NetworkAdapterDump {
    let collected_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    // 1. Быстрые флаги диагностики проблем после VPN (одним компактным вызовом PowerShell)
    let diag_script = r#"
$ie = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$pe = if ($ie.ProxyEnable -eq 1) { '1' } else { '0' }
$ps = if ($ie.ProxyServer) { "$($ie.ProxyServer)" } else { '' }
$wh = (netsh winhttp show proxy 2>$null | Out-String)
$whp = if ($wh -match 'Direct access|Прямой доступ|без прокси') { '0' } elseif ($wh -match 'Proxy Server|Прокси-сервер') { '1' } else { '0' }
$nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue).Count
$defRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count
$vpns = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    ($_.Name -match 'VPN|WireGuard|Wintun|TAP|TUN|Tailscale|Amnezia|OpenVPN|ZeroTier|Radmin|sing-box|Mihomo|Clash') -or
    ($_.InterfaceDescription -match 'VPN|WireGuard|Wintun|TAP|TUN|Tailscale|Amnezia|OpenVPN|ZeroTier|Radmin|Virtual|Tunnel')
} | ForEach-Object { "$($_.Name) [$($_.Status)]" }) -join '|'
Write-Output "PE=$pe"
Write-Output "PS=$ps"
Write-Output "WHP=$whp"
Write-Output "NRPT=$nrpt"
Write-Output "DEFR=$defRoutes"
Write-Output "VPNS=$vpns"
"#;

    let diag_raw = run_powershell(diag_script).unwrap_or_default();
    let mut proxy_enabled = false;
    let mut proxy_server = String::new();
    let mut winhttp_has_proxy = false;
    let mut nrpt_count = 0usize;
    let mut default_routes_count = 0usize;
    let mut vpn_adapters: Vec<String> = Vec::new();

    for line in diag_raw.lines() {
        if let Some(v) = line.strip_prefix("PE=") {
            proxy_enabled = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("PS=") {
            proxy_server = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("WHP=") {
            winhttp_has_proxy = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("NRPT=") {
            nrpt_count = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("DEFR=") {
            default_routes_count = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("VPNS=") {
            vpn_adapters = v
                .split('|')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
        }
    }

    let warnings = analyze_vpn_dump_warnings(
        proxy_enabled,
        &proxy_server,
        winhttp_has_proxy,
        nrpt_count,
        default_routes_count,
        &vpn_adapters,
    );

    // 2. Полный текстовый дамп всех сетевых подсистем Windows
    let dump_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$w = 180
Write-Output "=== 1. СЕТЕВЫЕ АДАПТЕРЫ (Get-NetAdapter) ==="
(Get-NetAdapter | Sort-Object ifIndex | Format-Table ifIndex, Name, Status, LinkSpeed, MacAddress, InterfaceDescription -AutoSize | Out-String -Width $w).Trim()

Write-Output "`n=== 2. IP-КОНФИГУРАЦИЯ, ШЛЮЗЫ И DNS (Get-NetIPConfiguration) ==="
(Get-NetIPConfiguration -Detailed | Out-String -Width $w).Trim()

Write-Output "`n=== 3. DNS-СЕРВЕРЫ И ПОЛИТИКИ NRPT (Get-DnsClientServerAddress / NRPT) ==="
(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | Format-Table InterfaceIndex, InterfaceAlias, AddressFamily, ServerAddresses -AutoSize | Out-String -Width $w).Trim()
$nrptRules = Get-DnsClientNrptRule
if ($nrptRules) {
    Write-Output "`n[NRPT Rules]:"
    ($nrptRules | Format-List Namespace, NameServers, DirectAccessEnabled, Comment | Out-String -Width $w).Trim()
} else {
    Write-Output "`n[NRPT Rules]: отсутствуют (чисто)"
}

Write-Output "`n=== 4. СИСТЕМНЫЙ ПРОКСИ (WinINET + WinHTTP) ==="
$ie = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Write-Output "WinINET ProxyEnable: $($ie.ProxyEnable)"
Write-Output "WinINET ProxyServer: $($ie.ProxyServer)"
Write-Output "WinINET ProxyOverride: $($ie.ProxyOverride)"
Write-Output "WinINET AutoConfigURL: $($ie.AutoConfigURL)"
Write-Output "`n[WinHTTP]:"
(netsh winhttp show proxy | Out-String).Trim()

Write-Output "`n=== 5. ТАБЛИЦА МАРШРУТИЗАЦИИ IPv4 (Get-NetRoute) ==="
(Get-NetRoute -AddressFamily IPv4 | Sort-Object RouteMetric, DestinationPrefix | Format-Table ifIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric, Publish -AutoSize | Out-String -Width $w).Trim()

Write-Output "`n=== 6. ИНТЕРФЕЙСЫ И MTU (netsh interface ipv4 show interfaces) ==="
(netsh interface ipv4 show interfaces | Out-String).Trim()

Write-Output "`n=== 7. ГЛОБАЛЬНЫЕ ПАРАМЕТРЫ TCP/IP (netsh int tcp show global) ==="
(netsh int tcp show global | Out-String).Trim()
"#;

    let body = run_powershell(dump_script).unwrap_or_else(|e| format!("Ошибка сбора дампа: {}", e));
    let header = format!(
        "# Полный дамп сетевых адаптеров и настроек Windows (SysPulse)\n# Время снятия: {}\n\n",
        collected_at
    );

    NetworkAdapterDump {
        collected_at,
        warnings,
        full_text: format!("{}{}", header, body.trim()),
    }
}

/// Извлекает чистый IP-адрес из строки вида `1.2.3.4:443` или `[2606:4700::1]:443`.
pub fn extract_remote_ip(remote_addr: &str) -> &str {
    let trimmed = remote_addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else {
        trimmed.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(trimmed)
    }
}

fn is_meaningful_remote_ip(ip: &str) -> bool {
    !ip.is_empty() && ip != "*" && ip != "0.0.0.0" && ip != "::"
}

fn csv_escape(s: &str) -> String {
    if s.contains(';') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Формирует CSV-таблицу (разделитель `;` для удобного открытия в Excel) из выбранных/отфильтрованных сокетов.
pub fn format_sockets_table_csv(rows: &[SocketRow]) -> String {
    let mut out = String::from("Процесс;PID;Протокол;IP;Удалённый адрес;Локальный адрес;Состояние;Область\n");
    for r in rows {
        let ip = extract_remote_ip(&r.remote_addr);
        out.push_str(&format!(
            "{};{};{};{};{};{};{};{}\n",
            csv_escape(&r.process_name),
            r.pid,
            csv_escape(&r.protocol),
            csv_escape(ip),
            csv_escape(&r.remote_addr),
            csv_escape(&r.local_addr),
            csv_escape(&r.state),
            csv_escape(&r.scope),
        ));
    }
    out
}

/// Формирует читаемую текстовую таблицу сокетов + сводку уникальных IP-адресов по каждому процессу.
pub fn format_sockets_table_txt(rows: &[SocketRow]) -> String {
    use std::collections::{BTreeMap, BTreeSet};

    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_ips: BTreeSet<String> = BTreeSet::new();
    for r in rows {
        let entry = grouped.entry(r.process_name.clone()).or_default();
        let ip = extract_remote_ip(&r.remote_addr);
        if is_meaningful_remote_ip(ip) {
            entry.insert(ip.to_string());
            all_ips.insert(ip.to_string());
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "# Экспорт активных сокетов SysPulse ({})\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    ));
    out.push_str(&format!(
        "# Процессов: {} | Соединений: {} | Уникальных удалённых IP: {}\n\n",
        grouped.len(),
        rows.len(),
        all_ips.len()
    ));

    out.push_str("## Сводка по процессам (уникальные IP-адреса)\n");
    for (proc_name, ips) in &grouped {
        if ips.is_empty() {
            out.push_str(&format!("- {}: (нет удалённых IP)\n", proc_name));
        } else {
            let list: Vec<&str> = ips.iter().map(|s| s.as_str()).collect();
            out.push_str(&format!("- {}: {}\n", proc_name, list.join(", ")));
        }
    }

    out.push_str("\n## Подробная таблица соединений\n");
    out.push_str("| Процесс | Протокол | Удалённый адрес (IP:порт) | Локальный адрес | Состояние | Область |\n");
    out.push_str("| :--- | :---: | :--- | :--- | :--- | :---: |\n");
    for r in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            r.process_name, r.protocol, r.remote_addr, r.local_addr, r.state, r.scope
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_broken_vpn_proxy_and_nrpt_warnings() {
        let w = analyze_vpn_dump_warnings(
            true,
            "127.0.0.1:10808",
            true,
            2,
            2,
            &["Wintun [Up]".to_string()],
        );
        assert_eq!(w.len(), 5);
        assert!(w[0].contains("127.0.0.1:10808"));
        assert!(w[2].contains("NRPT"));
        assert!(w[3].contains("0.0.0.0/0"));

        let clean = analyze_vpn_dump_warnings(false, "", false, 0, 1, &[]);
        assert!(clean.is_empty());
    }

    #[test]
    fn formats_sockets_export_csv_and_txt_grouped() {
        let rows = vec![
            SocketRow {
                protocol: "TCP".into(),
                pid: 1234,
                process_name: "steam.exe".into(),
                local_addr: "192.168.1.10:50000".into(),
                remote_addr: "162.254.196.67:27018".into(),
                state: "ESTABLISHED".into(),
                scope: "WAN".into(),
            },
            SocketRow {
                protocol: "TCP".into(),
                pid: 1234,
                process_name: "steam.exe".into(),
                local_addr: "192.168.1.10:50001".into(),
                remote_addr: "162.254.196.67:443".into(),
                state: "ESTABLISHED".into(),
                scope: "WAN".into(),
            },
            SocketRow {
                protocol: "TCP".into(),
                pid: 5678,
                process_name: "discord.exe".into(),
                local_addr: "192.168.1.10:51000".into(),
                remote_addr: "[2606:4700::1]:443".into(),
                state: "ESTABLISHED".into(),
                scope: "WAN".into(),
            },
            SocketRow {
                protocol: "UDP".into(),
                pid: 5678,
                process_name: "discord.exe".into(),
                local_addr: "0.0.0.0:50005".into(),
                remote_addr: "*:*".into(),
                state: "UDP".into(),
                scope: "LAN".into(),
            },
        ];

        let csv = format_sockets_table_csv(&rows);
        assert!(csv.starts_with("Процесс;PID;Протокол;IP;Удалённый адрес;"));
        assert!(csv.contains("steam.exe;1234;TCP;162.254.196.67;162.254.196.67:27018;"));
        assert!(csv.contains("discord.exe;5678;TCP;2606:4700::1;[2606:4700::1]:443;"));

        let txt = format_sockets_table_txt(&rows);
        assert!(txt.contains("steam.exe: 162.254.196.67"));
        assert!(txt.contains("discord.exe: 2606:4700::1"));
        assert!(txt.contains("| steam.exe"));
        assert!(!txt.contains("discord.exe: *"));
    }
}
