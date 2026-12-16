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
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetEvent {
    pub time: String,
    pub kind: String,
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

