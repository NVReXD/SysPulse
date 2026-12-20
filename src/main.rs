#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(dead_code)]

mod ai_export;
mod cleaner;
mod demo_stand;
mod diagnostics;
mod gfx;
mod html_report;
mod hw_inventory;
mod i18n;
mod logger;
mod logs_crash;
mod net_monitor;
mod processes;
mod recovery;
mod security;
mod settings;
mod telemetry;
mod win32;

use crate::ai_export::{AiExportFormat, SystemSnapshot, build_ai_report, compute_health_score, diff_snapshots, save_snapshot};
use crate::cleaner::{CleanMode, build_presets, format_bytes, process_preset, scan_top_heavy_files};
use crate::demo_stand::{activate_demo_stand, cleanup_demo_stand};
use crate::diagnostics::{
    BenchmarkResults, SchedulerJitterResult, SystemDiagnostics, collect_quick_diagnostics, format_pc_passport,
    run_cpu_benchmark, run_cpu_full_stress, run_ram_benchmark, run_ram_stream_stress,
    run_scheduler_jitter_benchmark, run_ssd_benchmark, run_ssd_full_4k_benchmark, sample_gpu_and_thermal,
};
use crate::gfx::{render_gradient_ring, render_isometric_chip, render_pulse_logo, render_sparkline, rgba_to_slint_image};
use crate::html_report::save_html_passport;
use crate::hw_inventory::{
    PrivateHardwareInventory, collect_private_hardware_inventory, format_private_inventory_text, mask_sensitive,
};
use crate::i18n::Lang;
use crate::logs_crash::{WinEventEntry, analyze_log_file, inspect_crash_report, scan_crash_reports, scan_windows_events};
use crate::net_monitor::{
    SocketRow, collect_network_adapter_dump, diff_socket_events, extract_remote_ip, flush_dns_cache,
    format_sockets_table_csv, format_sockets_table_txt, run_ping_diagnostics, snapshot_sockets,
};
use crate::processes::{
    ProcessEntry, ProcessSort, collect_processes, enable_se_debug_privilege, extract_exe_icon_rgba,
    filter_and_sort_processes, list_process_modules, list_process_threads, list_services_for_pid,
    query_process_details, set_process_ecoqos, set_process_priority, set_process_suspended, terminate_process,
};
use crate::recovery::{RecoveryAction, run_recovery_action};
use crate::security::{
    ScriptHeuristicReport, SecurityAudit, analyze_script_file_heuristics, analyze_script_or_command_heuristics,
    collect_security_audit, download_and_launch_kvrt, download_and_launch_minersearch,
    inspect_file_hashes_and_signature, query_or_upload_virustotal, run_defender_quick_scan,
};
use crate::settings::{AccentPreset, AppSettings, SettingsService, ThemeMode};
use crate::telemetry::{
    TelemetryCsvLogger, TelemetryStatus, collect_per_core_telemetry, collect_telemetry_status,
    download_and_launch_lhm, download_and_launch_pawnio, extract_cpu_temp_and_power,
};
use crate::win32::{
    close_window, drag_window, find_locking_processes, find_own_window_hwnd, is_context_menu_installed,
    is_running_as_admin, minimize_window, open_shell_target, restart_as_admin, reveal_in_explorer,
    set_context_menu_installed, set_window_backdrop, toggle_maximize_window,
};
use chrono::Local;
use slint::{ComponentHandle, Image, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

slint::include_modules!();

struct AppState {
    settings_svc: SettingsService,
    settings: AppSettings,
    diag: SystemDiagnostics,
    sec: SecurityAudit,
    crashes: Vec<logs_crash::CrashReport>,
    benchmarks: BenchmarkResults,
    health_score: u8,
    health_reasons: Vec<String>,
    procs: Vec<ProcessEntry>,
    proc_exe_by_name: HashMap<String, String>,
    icon_cache: HashMap<String, Image>,
    sockets: Vec<SocketRow>,
    prev_socket_keys: HashSet<String>,
    net_events: VecDeque<(String, bool)>,
    net_selected_chips: HashSet<String>,
    preset_sizes: HashMap<String, String>,
    priv_hw: Option<PrivateHardwareInventory>,
    live_sys: sysinfo::System,
    live_nets: sysinfo::Networks,
    cpu_hist: VecDeque<f32>,
    ram_hist: VecDeque<f32>,
    gpu_load_hist: VecDeque<f32>,
    gpu_temp_hist: VecDeque<f32>,
    cpu_temp_hist: VecDeque<f32>,
    cpu_power_hist: VecDeque<f32>,
    vram_hist: VecDeque<f32>,
    net_hist: VecDeque<f32>,
    last_gpu_load: Option<f32>,
    last_gpu_temp: Option<f32>,
    last_vram_mb: Option<f64>,
    csv_logger: TelemetryCsvLogger,
    toast_ticks: u32,
}

fn theme_to_id(s: &AppSettings) -> i32 {
    match s.custom_theme.as_str() {
        "builtin:catppuccin_mocha" => 2,
        "builtin:tokyo_night" => 3,
        "builtin:nord" => 4,
        "builtin:oled_black" => 5,
        "builtin:light_frost" => 6,
        "builtin:emerald_forest" => 7,
        "builtin:crimson_obsidian" => 8,
        _ => match s.theme {
            ThemeMode::Light => 1,
            ThemeMode::Dark => 0,
        },
    }
}

fn apply_theme_id_to_settings(s: &mut AppSettings, id: i32) {
    match id {
        1 => { s.theme = ThemeMode::Light; s.custom_theme.clear(); }
        2 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:catppuccin_mocha".into(); }
        3 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:tokyo_night".into(); }
        4 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:nord".into(); }
        5 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:oled_black".into(); }
        6 => { s.theme = ThemeMode::Light; s.custom_theme = "builtin:light_frost".into(); }
        7 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:emerald_forest".into(); }
        8 => { s.theme = ThemeMode::Dark; s.custom_theme = "builtin:crimson_obsidian".into(); }
        _ => { s.theme = ThemeMode::Dark; s.custom_theme.clear(); }
    }
}

fn accent_to_id(a: AccentPreset) -> i32 {
    match a {
        AccentPreset::Indigo => 0,
        AccentPreset::Emerald => 1,
        AccentPreset::Cyan => 2,
        AccentPreset::Amber => 3,
        AccentPreset::Crimson => 4,
    }
}

fn id_to_accent(id: i32) -> AccentPreset {
    match id {
        1 => AccentPreset::Emerald,
        2 => AccentPreset::Cyan,
        3 => AccentPreset::Amber,
        4 => AccentPreset::Crimson,
        _ => AccentPreset::Indigo,
    }
}

fn get_or_load_icon(cache: &mut HashMap<String, Image>, exe_path: &str) -> Image {
    if exe_path.is_empty() {
        return Image::default();
    }
    if let Some(img) = cache.get(exe_path) {
        return img.clone();
    }
    let img = extract_exe_icon_rgba(exe_path)
        .map(|(w, h, rgba)| rgba_to_slint_image(w, h, &rgba))
        .unwrap_or_default();
    cache.insert(exe_path.to_string(), img.clone());
    img
}

fn chart_palette(theme_id: i32) -> ((u8, u8, u8), (u8, u8, u8)) {
    if theme_id == 1 || theme_id == 6 {
        ((243, 245, 250), (200, 210, 228))
    } else if theme_id == 5 {
        ((5, 6, 10), (35, 40, 62))
    } else {
        ((22, 23, 36), (52, 56, 84))
    }
}

fn update_charts_ui(ui: &MainWindow, st: &AppState) {
    let (bg, grid) = chart_palette(ui.get_theme_id());
    let cpu_v: Vec<f32> = st.cpu_hist.iter().copied().collect();
    let ram_v: Vec<f32> = st.ram_hist.iter().copied().collect();
    let gl_v: Vec<f32> = st.gpu_load_hist.iter().copied().collect();
    let gt_v: Vec<f32> = st.gpu_temp_hist.iter().copied().collect();
    let ct_v: Vec<f32> = st.cpu_temp_hist.iter().copied().collect();
    let cp_v: Vec<f32> = st.cpu_power_hist.iter().copied().collect();
    let vr_v: Vec<f32> = st.vram_hist.iter().copied().collect();
    let nt_v: Vec<f32> = st.net_hist.iter().copied().collect();
    ui.set_cpu_chart(render_sparkline(&cpu_v, 360, 88, (232, 121, 154), bg, grid));
    ui.set_ram_chart(render_sparkline(&ram_v, 360, 88, (192, 153, 255), bg, grid));
    ui.set_gpu_load_chart(render_sparkline(&gl_v, 360, 88, (96, 165, 250), bg, grid));
    ui.set_gpu_temp_chart(render_sparkline(&gt_v, 360, 88, (56, 189, 248), bg, grid));
    ui.set_cpu_temp_chart(render_sparkline(&ct_v, 360, 88, (251, 146, 60), bg, grid));
    ui.set_cpu_power_chart(render_sparkline(&cp_v, 360, 88, (251, 191, 36), bg, grid));
    ui.set_vram_chart(render_sparkline(&vr_v, 360, 88, (167, 139, 250), bg, grid));
    ui.set_net_chart(render_sparkline(&nt_v, 360, 88, (52, 211, 153), bg, grid));
}

fn update_rings_ui(ui: &MainWindow, health: u8, gaming: i32, smart_ok: bool) {
    let track = (46, 50, 74);
    ui.set_health_ring_img(render_gradient_ring(120, health as f32 / 100.0, 10.0, (192, 153, 255), (56, 189, 248), track));
    ui.set_gaming_ring_img(render_gradient_ring(88, (gaming as f32 / 100.0).clamp(0.0, 1.0), 8.0, (192, 153, 255), (56, 189, 248), track));
    let sc = if smart_ok { (52, 211, 153) } else { (248, 113, 113) };
    ui.set_smart_ring_img(render_gradient_ring(88, 1.0, 8.0, sc, (45, 212, 191), track));
}

fn show_toast(ui: &MainWindow, st: &mut AppState, msg: impl Into<String>) {
    ui.set_toast_msg(msg.into().into());
    st.toast_ticks = 30;
}

fn make_snapshot(st: &AppState) -> SystemSnapshot {
    SystemSnapshot {
        created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        pc_host: std::env::var("COMPUTERNAME").unwrap_or_default(),
        pc_user: std::env::var("USERNAME").unwrap_or_default(),
        health_score: st.health_score,
        health_reasons: st.health_reasons.clone(),
        diagnostics: st.diag.clone(),
        benchmarks: st.benchmarks.clone(),
        security: st.sec.clone(),
        crash_count: st.crashes.len(),
        recent_crashes: st.crashes.iter().take(15).cloned().collect(),
        recent_win_events: Vec::new(),
        inspected_crashes: Vec::new(),
    }
}

fn copy_text_to_clipboard(text: &str) {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    if let Ok(mut child) = Command::new("clip").stdin(Stdio::piped()).creation_flags(0x0800_0000).spawn() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
    }
}

fn format_script_heuristics(rep: &ScriptHeuristicReport) -> String {
    let mut out = format!(
        "Источник: {}\nОценка риска: {}/100 — {}\nЭнтропия Шеннона: {:.2} бит/байт\n",
        rep.source_name, rep.risk_score, rep.verdict, rep.entropy
    );
    if rep.hits.is_empty() {
        out.push_str("\nСработавших правил ИБ нет.");
    } else {
        out.push_str("\nСработавшие правила:\n");
        for h in &rep.hits {
            out.push_str(&format!("- [{}] (+{}): {}\n", h.rule, h.weight, h.detail));
        }
    }
    out
}

fn push_clean_presets_to_ui(ui: &MainWindow, selected_ids: &[String], sizes: &HashMap<String, String>) {
    let presets = build_presets();
    let rows: Vec<CleanPresetUi> = presets
        .into_iter()
        .map(|p| {
            let adm = if p.requires_admin { " [Admin]" } else { "" };
            CleanPresetUi {
                id: p.id.into(),
                label: format!("{} — {}{}", p.category_ru, p.name_en, adm).into(),
                size_info: sizes.get(p.id).cloned().unwrap_or_default().into(),
                selected: selected_ids.iter().any(|x| x == p.id),
            }
        })
        .collect();
    ui.set_clean_presets(ModelRc::new(VecModel::from(rows)));
}

fn push_priv_hw_to_ui(ui: &MainWindow, inv: &PrivateHardwareInventory, hide: bool) {
    ui.set_priv_captured(inv.collected_at.clone().into());
    let sys_rows = vec![
        KeyValRow { k: "System".into(), v: format!("{} {}", inv.system_vendor, inv.system_product).into(), accent: false },
        KeyValRow { k: "SMBIOS UUID".into(), v: mask_sensitive(&inv.smbios_uuid, hide).into(), accent: true },
        KeyValRow { k: "Motherboard".into(), v: format!("{} {}", inv.board_vendor, inv.board_product).into(), accent: false },
        KeyValRow { k: "Board S/N".into(), v: mask_sensitive(&inv.board_serial, hide).into(), accent: false },
        KeyValRow { k: "BIOS".into(), v: format!("{} {} ({})", inv.bios_vendor, inv.bios_version, inv.bios_date).into(), accent: false },
        KeyValRow { k: "CPU".into(), v: format!("{} ({} | {})", inv.cpu_name, inv.cpu_cores_threads, inv.cpu_l2_l3).into(), accent: false },
        KeyValRow { k: "Socket / ProcessorId".into(), v: format!("{} | {}", inv.cpu_socket, mask_sensitive(&inv.cpu_id, hide)).into(), accent: false },
    ];
    ui.set_priv_sys_rows(ModelRc::new(VecModel::from(sys_rows)));

    let ram_rows: Vec<KeyValRow> = inv.ram_sticks.iter().map(|r| KeyValRow {
        k: format!("[{}] {:.0} ГБ {} {}", r.slot, r.capacity_gb, r.manufacturer, r.part_number).into(),
        v: format!("{} МГц (раб. {} МГц, {} мВ) · S/N: {}", r.speed_mhz, r.configured_mhz, r.voltage_mv, mask_sensitive(&r.serial, hide)).into(),
        accent: false,
    }).collect();
    ui.set_priv_ram_rows(ModelRc::new(VecModel::from(ram_rows)));

    let disk_rows: Vec<KeyValRow> = inv.disks.iter().map(|d| KeyValRow {
        k: format!("{} ({:.0} ГБ)", d.model, d.size_gb).into(),
        v: format!("{} | FW: {} · S/N: {}", d.interface_type, d.firmware, mask_sensitive(&d.serial, hide)).into(),
        accent: true,
    }).collect();
    ui.set_priv_disk_rows(ModelRc::new(VecModel::from(disk_rows)));

    let mon_rows: Vec<KeyValRow> = inv.monitors.iter().map(|m| KeyValRow {
        k: format!("{} {}", m.manufacturer, m.model).into(),
        v: format!("Year: {} · S/N: {}", m.year, mask_sensitive(&m.serial, hide)).into(),
        accent: false,
    }).collect();
    ui.set_priv_mon_rows(ModelRc::new(VecModel::from(mon_rows)));

    let nic_rows: Vec<KeyValRow> = inv.nics.iter().map(|n| {
        let sp = if n.speed_mbps > 0 { format!(" ({} Мбит/с)", n.speed_mbps) } else { String::new() };
        KeyValRow {
            k: n.name.clone().into(),
            v: format!("MAC: {}{}", mask_sensitive(&n.mac, hide), sp).into(),
            accent: true,
        }
    }).collect();
    ui.set_priv_nic_rows(ModelRc::new(VecModel::from(nic_rows)));
}

fn push_procs_to_ui(ui: &MainWindow, st: &mut AppState) {
    let needle = ui.get_proc_filter().to_string();
    let hide_sys = ui.get_proc_hide_sys();
    let sort = match ui.get_proc_sort_col() {
        1 => ProcessSort::Ram,
        2 => ProcessSort::Name,
        3 => ProcessSort::Type,
        _ => ProcessSort::Cpu,
    };
    let asc = ui.get_proc_sort_asc();
    let filtered = filter_and_sort_processes(&st.procs, &needle, hide_sys, sort, asc);
    ui.set_proc_total(filtered.len() as i32);

    let rows: Vec<ProcRow> = filtered
        .into_iter()
        .map(|p| {
            let icon = get_or_load_icon(&mut st.icon_cache, &p.exe_path);
            ProcRow {
                pid: p.pid as i32,
                ppid: p.parent_pid.unwrap_or(0) as i32,
                name: p.name.into(),
                cpu: format!("{:.1}%", p.cpu_pct).into(),
                ram: format!("{:.1}", p.ram_mb).into(),
                tag: if p.is_system { "SYS".into() } else { "USR".into() },
                is_sys: p.is_system,
                path: p.exe_path.into(),
                cmd: p.cmd_line.into(),
                icon,
            }
        })
        .collect();
    ui.set_proc_rows(ModelRc::new(VecModel::from(rows)));
}

fn filtered_sockets<'a>(ui: &MainWindow, st: &'a AppState) -> Vec<&'a SocketRow> {
    let q = ui.get_net_filter().trim().to_lowercase();
    let hide_lb = ui.get_net_hide_loopback();
    let mut list: Vec<&SocketRow> = st
        .sockets
        .iter()
        .filter(|s| !hide_lb || s.scope != "Loopback")
        .filter(|s| {
            if !st.net_selected_chips.is_empty() && !st.net_selected_chips.contains(&s.process_name) {
                return false;
            }
            q.is_empty()
                || s.process_name.to_lowercase().contains(&q)
                || s.remote_addr.to_lowercase().contains(&q)
                || s.local_addr.to_lowercase().contains(&q)
        })
        .collect();

    let col = ui.get_net_sort_col();
    let asc = ui.get_net_sort_asc();
    list.sort_by(|a, b| {
        let ord = match col {
            1 => a.protocol.cmp(&b.protocol),
            2 => a.state.cmp(&b.state),
            3 => a.scope.cmp(&b.scope),
            _ => a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()),
        };
        if asc { ord } else { ord.reverse() }
    });
    list
}

fn push_sockets_to_ui(ui: &MainWindow, st: &mut AppState) {
    let hide_lb = ui.get_net_hide_loopback();
    let mut counts: BTreeMap<String, i32> = BTreeMap::new();
    for s in &st.sockets {
        if hide_lb && s.scope == "Loopback" { continue; }
        if !s.process_name.is_empty() {
            *counts.entry(s.process_name.clone()).or_insert(0) += 1;
        }
    }
    let mut chip_vec: Vec<(String, i32)> = counts.into_iter().collect();
    chip_vec.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    let chips: Vec<ProcChipUi> = chip_vec
        .into_iter()
        .take(24)
        .map(|(name, count)| {
            let selected = st.net_selected_chips.contains(&name);
            let exe = st.proc_exe_by_name.get(&name.to_lowercase()).cloned().unwrap_or_default();
            let icon = get_or_load_icon(&mut st.icon_cache, &exe);
            ProcChipUi { name: name.into(), count, selected, icon }
        })
        .collect();
    let mut chip_rows: Vec<ModelRc<ProcChipUi>> = Vec::new();
    for chunk in chips.chunks(6) {
        chip_rows.push(ModelRc::new(VecModel::from(chunk.to_vec())));
    }
    ui.set_net_chip_rows(ModelRc::new(VecModel::from(chip_rows)));

    let list_owned: Vec<SocketRow> = filtered_sockets(ui, st).into_iter().cloned().collect();
    ui.set_net_rows_count(list_owned.len() as i32);
    let rows: Vec<SocketRowUi> = list_owned
        .into_iter()
        .map(|s| {
            let exe = st.proc_exe_by_name.get(&s.process_name.to_lowercase()).cloned().unwrap_or_default();
            let icon = get_or_load_icon(&mut st.icon_cache, &exe);
            let rip = extract_remote_ip(&s.remote_addr).to_string();
            SocketRowUi {
                proto: s.protocol.into(),
                proc_name: s.process_name.into(),
                local_addr: s.local_addr.into(),
                remote_addr: s.remote_addr.into(),
                remote_ip: rip.into(),
                state: s.state.into(),
                scope: s.scope.into(),
                icon,
            }
        })
        .collect();
    ui.set_socket_rows(ModelRc::new(VecModel::from(rows)));

    let ev_ui: Vec<NetEventUi> = st.net_events.iter().map(|(t, is_new)| NetEventUi {
        text: t.clone().into(),
        is_new: *is_new,
    }).collect();
    ui.set_net_events(ModelRc::new(VecModel::from(ev_ui)));
}

fn apply_diag_sec_to_ui(ui: &MainWindow, st: &mut AppState) {
    let (score, reasons) = compute_health_score(&st.diag, &st.sec, &st.crashes);
    st.health_score = score;
    st.health_reasons = reasons;

    ui.set_health_score(score as i32);
    ui.set_health_issues_count(st.health_reasons.len() as i32);
    ui.set_health_tooltip(if st.health_reasons.is_empty() {
        "Все проверки пройдены — замечаний нет!".into()
    } else {
        st.health_reasons.iter().map(|r| format!("• {}", r)).collect::<Vec<_>>().join("\n").into()
    });

    // Игровой индекс 0..100 + подробный разбор при наведении
    let mut g_score = 45i32;
    let mut g_notes = Vec::new();
    if st.diag.gaming.game_mode_enabled {
        g_score += 18;
        g_notes.push("+18% Game Mode включён".to_string());
    } else {
        g_notes.push("0% Game Mode выключен (вкл. в Windows -> Игры)".to_string());
    }
    if st.diag.gaming.hags_enabled {
        g_score += 15;
        g_notes.push("+15% HAGS (аппаратное планирование GPU) вкл.".to_string());
    } else {
        g_notes.push("0% HAGS выключен (Настройки дисплея -> Графика)".to_string());
    }
    if st.diag.gaming.power_plan.to_lowercase().contains("высок") || st.diag.gaming.power_plan.to_lowercase().contains("high") {
        g_score += 12;
        g_notes.push(format!("+12% Питание: {}", st.diag.gaming.power_plan));
    } else {
        g_score += 6;
        g_notes.push(format!("+6% Питание: {} (лучше Высокая произв.)", st.diag.gaming.power_plan));
    }
    if st.diag.energy.ssd_trim_enabled {
        g_score += 10;
        g_notes.push("+10% SSD TRIM активен".to_string());
    } else {
        g_notes.push("0% SSD TRIM выключен".to_string());
    }
    g_notes.push(format!("Экран: {}", st.diag.gaming.refresh_rate_hz));
    g_score = g_score.clamp(20, 100);
    ui.set_gaming_tooltip(g_notes.join("\n").into());
    let smart_ok = st.diag.smart_summary.contains("OK") || !st.diag.smart_summary.to_lowercase().contains("fail");
    ui.set_gaming_score(g_score);
    ui.set_smart_badge(if smart_ok { "OK".into() } else { "WARN".into() });
    update_rings_ui(ui, score, g_score, smart_ok);

    ui.set_os_version(st.diag.os_version.clone().into());
    ui.set_cpu_name(st.diag.microcode.cpu_name.clone().into());
    ui.set_microcode_msg(st.diag.microcode.message.clone().into());
    ui.set_motherboard(format!("{} (BIOS: {})", st.diag.motherboard, st.diag.bios_version).into());
    ui.set_gpu_name(format!("{} ({})", st.diag.gpu_name, st.diag.gpu_driver).into());

    let ram_frac = if st.diag.ram_total_gb > 0.0 { (st.diag.ram_used_gb / st.diag.ram_total_gb) as f32 } else { 0.0 };
    ui.set_ram_text(format!("{:.1} / {:.1} ГБ", st.diag.ram_used_gb, st.diag.ram_total_gb).into());
    ui.set_ram_frac(ram_frac);

    let c_used = (st.diag.c_total_gb - st.diag.c_free_gb).max(0.0);
    let c_frac = if st.diag.c_total_gb > 0.0 { (c_used / st.diag.c_total_gb) as f32 } else { 0.0 };
    ui.set_disk_text(format!("free: {:.1} / {:.1} ГБ", st.diag.c_free_gb, st.diag.c_total_gb).into());
    ui.set_disk_frac(c_frac);

    let insight = format!(
        "• CPU microcode: {}\n• Memory overhead: {:.1}% ({:.1} / {:.1} ГБ)\n• Drive C: {:.1} ГБ free\n• SSD TRIM: {}",
        if st.diag.microcode.is_outdated { "update recommended" } else { "patched & up to date" },
        ram_frac * 100.0, st.diag.ram_used_gb, st.diag.ram_total_gb,
        st.diag.c_free_gb,
        if st.diag.energy.ssd_trim_enabled { "active (NAND protected)" } else { "disabled" }
    );
    ui.set_insight_summary(insight.into());

    ui.set_smart_summary(st.diag.smart_summary.clone().into());
    ui.set_boot_summary(match st.diag.boot_time_sec {
        Some(sec) => format!("Время загрузки Windows (Event ID 100): {:.1} сек", sec),
        None => "Время загрузки Windows (Event ID 100): н/д".into(),
    }.into());
    ui.set_gaming_summary(format!(
        "Игровая готовность: {} | Питание: {} | Game Mode: {} | HAGS: {}",
        st.diag.gaming.refresh_rate_hz,
        st.diag.gaming.power_plan,
        if st.diag.gaming.game_mode_enabled { "Вкл" } else { "Выкл" },
        if st.diag.gaming.hags_enabled { "Вкл" } else { "Выкл" },
    ).into());
    let power_txt = if st.diag.energy.has_battery {
        format!("Power source: Battery (wear: {:?}%, charge: {:?}%)", st.diag.energy.wear_pct, st.diag.energy.charge_pct)
    } else {
        "Power source: Desktop PC (AC Mains)".into()
    };
    ui.set_power_summary(power_txt.into());
    ui.set_trim_summary(if st.diag.energy.ssd_trim_enabled {
        "Команда SSD TRIM (выравнивание износа NAND): Активна (DisableDeleteNotify = 0)".into()
    } else {
        "Команда SSD TRIM: Отключена".into()
    });
    ui.set_timer_summary(format!(
        "NtQueryTimerResolution: текущий шаг = {:.3} мс ({})",
        st.diag.kernel_timer.current_ms, st.diag.kernel_timer.status_note
    ).into());

    let shields: Vec<ShieldRow> = st.sec.shield_items.iter().map(|s| ShieldRow {
        title: s.title.clone().into(),
        status: s.status.clone().into(),
        is_ok: s.is_ok,
        settings_uri: s.settings_uri.clone().unwrap_or_default().into(),
        guide: s.manual_guide.clone().into(),
    }).collect();
    ui.set_shield_rows(ModelRc::new(VecModel::from(shields)));
    ui.set_sec_last_update(st.sec.last_windows_update.clone().into());
    ui.set_sec_rdp_status(if st.sec.rdp_enabled { "Включён".into() } else { "Отключён".into() });
    ui.set_sec_hosts_text(if st.sec.hosts_custom_lines.is_empty() {
        "Кастомных записей в hosts не найдено.".into()
    } else {
        st.sec.hosts_custom_lines.join("\n").into()
    });
    ui.set_sec_masq_status(if st.sec.masquerade_alerts.is_empty() {
        "All critical Windows processes match canonical System32/Windows paths; zero typosquatting detected.".into()
    } else {
        format!("ВНИМАНИЕ! Подозрений маскировки: {}", st.sec.masquerade_alerts.len()).into()
    });
    ui.set_sec_miner_status(if st.sec.miner_warnings.is_empty() {
        "Встроенный детектор майнеров: подозрений не найдено.".into()
    } else {
        format!("Подозрений майнеров: {}", st.sec.miner_warnings.len()).into()
    });

    let crashes_ui: Vec<CrashRowUi> = st.crashes.iter().map(|c| CrashRowUi {
        title: format!("[{}] {} — {} ({})", c.source, c.app_or_module, c.event_type, c.timestamp).into(),
        path: c.path.clone().into(),
    }).collect();
    ui.set_crash_rows(ModelRc::new(VecModel::from(crashes_ui)));

    let startups: Vec<StartupRow> = st.sec.startup_entries.iter().map(|e| StartupRow {
        scope: e.scope.clone().into(),
        name: e.name.clone().into(),
        exe_name: e.exe_name.clone().into(),
        exe_path: e.exe_path.clone().into(),
        args: e.args.clone().into(),
        suspicious: e.suspicious,
    }).collect();
    ui.set_startup_rows(ModelRc::new(VecModel::from(startups)));
}

fn main() -> Result<(), slint::PlatformError> {
    enable_se_debug_privilege();
    let settings_svc = SettingsService::new();
    let settings = settings_svc.load();
    let debug_log_p = settings_svc.debug_log_path();
    logger::init(debug_log_p.clone());

    let ui = MainWindow::new()?;
    ui.set_is_admin(is_running_as_admin());
    ui.set_logo_img(render_pulse_logo(64));
    ui.set_chip_img(render_isometric_chip(160));
    update_rings_ui(&ui, 100, 70, true);

    ui.set_theme_id(theme_to_id(&settings));
    ui.set_accent_id(accent_to_id(settings.accent));
    ui.set_animations_enabled(settings.animations_enabled);
    ui.set_liquid_glass(settings.liquid_glass);
    ui.set_glass_strength(settings.glass_strength.clamp(0.15, 1.0));
    ui.set_custom_titlebar(settings.custom_titlebar);
    ui.set_lang_en(settings.lang == Lang::En);
    ui.set_ai_anonymize(settings.anonymize_ai_export);
    ui.set_ctx_menu_installed(is_context_menu_installed());
    ui.set_data_dir_path(settings_svc.base_dir.display().to_string().into());
    ui.set_debug_log_path(debug_log_p.display().to_string().into());
    ui.set_sec_vt_key(settings.vt_api_key.clone().into());
    ui.set_clean_min_age(settings.min_age_hours.to_string().into());

    let mut live_sys = sysinfo::System::new();
    live_sys.refresh_cpu_all();
    live_sys.refresh_memory();
    let live_nets = sysinfo::Networks::new_with_refreshed_list();

    let empty_sizes = HashMap::new();
    push_clean_presets_to_ui(&ui, &settings.selected_preset_ids, &empty_sizes);

    let state = Rc::new(RefCell::new(AppState {
        settings_svc,
        settings,
        diag: SystemDiagnostics::default(),
        sec: SecurityAudit::default(),
        crashes: Vec::new(),
        benchmarks: BenchmarkResults::default(),
        health_score: 100,
        health_reasons: Vec::new(),
        procs: Vec::new(),
        proc_exe_by_name: HashMap::new(),
        icon_cache: HashMap::new(),
        sockets: Vec::new(),
        prev_socket_keys: HashSet::new(),
        net_events: VecDeque::with_capacity(200),
        net_selected_chips: HashSet::new(),
        preset_sizes: HashMap::new(),
        priv_hw: None,
        live_sys,
        live_nets,
        cpu_hist: VecDeque::from(vec![0.04f32; 45]),
        ram_hist: VecDeque::from(vec![0.32f32; 45]),
        gpu_load_hist: VecDeque::from(vec![0.04f32; 45]),
        gpu_temp_hist: VecDeque::from(vec![0.42f32; 45]),
        cpu_temp_hist: VecDeque::from(vec![0.04f32; 45]),
        cpu_power_hist: VecDeque::from(vec![0.04f32; 45]),
        vram_hist: VecDeque::from(vec![0.22f32; 45]),
        net_hist: VecDeque::from(vec![0.02f32; 45]),
        last_gpu_load: None,
        last_gpu_temp: None,
        last_vram_mb: None,
        csv_logger: TelemetryCsvLogger::new(),
        toast_ticks: 0,
    }));
    update_charts_ui(&ui, &state.borrow());

    struct ProcPropsData {
        pid: u32,
        title: String,
        general: String,
        heuristics: String,
        modules: Vec<String>,
        threads: Vec<String>,
        services: Vec<String>,
        sockets: Vec<String>,
    }

    enum BgRes {
        Full { diag: SystemDiagnostics, sec: SecurityAudit, crashes: Vec<logs_crash::CrashReport> },
        Crashes(Vec<logs_crash::CrashReport>),
        PrivHw(PrivateHardwareInventory),
        Procs(Vec<ProcessEntry>),
        ProcProps(ProcPropsData),
        Sockets(Vec<SocketRow>),
        NetPing(String),
        NetVpn(String),
        CleanResult { summary: String, per_preset: HashMap<String, String> },
        HeavyFiles(Vec<String>),
        RecoveryLine(String),
        WinEvents(Vec<WinEventEntry>),
        SecFileReport(String),
        SecToast(String),
        DemoMsg(String),
        Gpu { load: Option<f32>, temp: Option<f32>, cpu_temp: Option<f32>, gpu_clock_mhz: Option<u32>, vram_used_mb: Option<f64>, vram_tot_mb: Option<f64> },
        BenchCpu(u128, u128, f64),
        BenchRam(f64, bool),
        BenchSsd(f64, f64),
        BenchJitter(SchedulerJitterResult),
        StressCpu(String),
        StressRam(String),
        StressSsd(String),
        Telemetry(TelemetryStatus),
    }
    let (tx, rx) = crossbeam_channel::unbounded::<BgRes>();

    // Один общий персистентный System для фонового сбора процессов (чтобы CPU % считался по реальной дельте, а не с нуля!)
    let proc_sys: Arc<Mutex<sysinfo::System>> = {
        let mut s = sysinfo::System::new();
        s.refresh_cpu_all();
        Arc::new(Mutex::new(s))
    };

    // Стартовое фоновое обновление + предзагрузка процессов (для иконок в Сети и первого замера CPU!)
    {
        let tx0 = tx.clone();
        let ps = proc_sys.clone();
        thread::spawn(move || {
            if let Ok(mut s) = ps.lock() {
                let _ = tx0.send(BgRes::Procs(collect_processes(&mut s)));
            }
            let diag = collect_quick_diagnostics();
            let sec = collect_security_audit();
            let crashes = scan_crash_reports();
            let _ = tx0.send(BgRes::Full { diag, sec, crashes });
        });
    }

    // Шапка: Refresh All, Run as Admin, PC Specs, HTML Passport, AI Report
    {
        let tx_ref = tx.clone(); let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_refresh_all(move || {
            if let Some(u) = ui_w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), "Refreshing diagnostics & security audit..."); }
            let tx1 = tx_ref.clone();
            thread::spawn(move || {
                let diag = collect_quick_diagnostics();
                let sec = collect_security_audit();
                let crashes = scan_crash_reports();
                let _ = tx1.send(BgRes::Full { diag, sec, crashes });
            });
        });
    }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_run_as_admin(move || {
            match restart_as_admin() {
                Ok(_) => std::process::exit(0),
                Err(e) => if let Some(u) = ui_w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), format!("UAC error: {}", e)); },
            }
        });
    }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_open_specs_modal(move || {
            if let Some(u) = ui_w.upgrade() {
                let txt = format_pc_passport(&st_rc.borrow().diag);
                u.set_specs_text(txt.into());
                u.set_specs_modal_open(true);
            }
        });
    }
    let regen_ai = {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        move || {
            if let Some(u) = ui_w.upgrade() {
                let st = st_rc.borrow();
                let fmt = match u.get_ai_format() { 1 => AiExportFormat::CleanMarkdown, 2 => AiExportFormat::Json, _ => AiExportFormat::MarkdownPrompt };
                u.set_ai_report_text(build_ai_report(&make_snapshot(&st), fmt, u.get_ai_anonymize()).into());
            }
        }
    };
    { let f = regen_ai.clone(); let ui_w = ui.as_weak(); ui.on_open_ai_modal(move || { f(); if let Some(u) = ui_w.upgrade() { u.set_ai_modal_open(true); } }); }
    { let f = regen_ai.clone(); ui.on_regenerate_ai_report(move || { f(); }); }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_copy_ai_clipboard(move || {
            if let Some(u) = ui_w.upgrade() { copy_text_to_clipboard(&u.get_ai_report_text()); show_toast(&u, &mut st_rc.borrow_mut(), "AI Report copied to clipboard!"); }
        });
    }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_save_ai_file(move || {
            if let Some(u) = ui_w.upgrade() {
                let ext = if u.get_ai_format() == 2 { "json" } else { "md" };
                if let Some(path) = rfd::FileDialog::new().set_file_name(format!("SysPulse_AI_Report.{}", ext)).save_file() {
                    let _ = std::fs::write(&path, u.get_ai_report_text().as_str());
                    show_toast(&u, &mut st_rc.borrow_mut(), format!("Saved: {}", path.display()));
                }
            }
        });
    }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_export_html(move || {
            let mut st = st_rc.borrow_mut();
            if let Some(p) = save_html_passport(&st.settings_svc.snapshots_dir(), &make_snapshot(&st), false) {
                open_shell_target(&p.display().to_string());
                if let Some(u) = ui_w.upgrade() { show_toast(&u, &mut st, format!("HTML Passport opened: {}", p.display())); }
            }
        });
    }

    // Снимки и бенчмарки
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_save_json_snapshot(move || {
            let mut st = st_rc.borrow_mut();
            if let Some(p) = save_snapshot(&st.settings_svc.snapshots_dir(), &make_snapshot(&st)) {
                if let Some(u) = ui_w.upgrade() { show_toast(&u, &mut st, format!("Snapshot saved: {}", p)); }
            }
        });
    }
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        ui.on_diff_last_snapshot(move || {
            let st = st_rc.borrow();
            let mut files: Vec<_> = std::fs::read_dir(st.settings_svc.snapshots_dir()).ok().into_iter().flatten().flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json")).collect();
            files.sort_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
            let msg = if let Some(last) = files.last() {
                std::fs::read_to_string(last.path()).ok()
                    .and_then(|raw| serde_json::from_str::<SystemSnapshot>(&raw).ok())
                    .map(|old| {
                        let diffs = diff_snapshots(&old, &make_snapshot(&st));
                        if diffs.is_empty() { "Изменений по сравнению с последним снимком не найдено.".into() } else { diffs.join("\n") }
                    }).unwrap_or_else(|| "Не удалось разобрать JSON снимка.".into())
            } else { "Снимков ещё нет — нажмите Save Snapshot (JSON).".into() };
            if let Some(u) = ui_w.upgrade() { u.set_snap_diff_text(msg.into()); }
        });
    }
    { let t = tx.clone(); let w = ui.as_weak(); ui.on_run_bench_cpu(move || { if let Some(u) = w.upgrade() { u.set_bench_cpu("Running...".into()); } let tx1 = t.clone(); thread::spawn(move || { let (s, m, idx) = run_cpu_benchmark(); let _ = tx1.send(BgRes::BenchCpu(s, m, idx)); }); }); }
    { let t = tx.clone(); let w = ui.as_weak(); ui.on_run_bench_ram(move || { if let Some(u) = w.upgrade() { u.set_bench_ram("Running...".into()); } let tx1 = t.clone(); thread::spawn(move || { let (m, ok) = run_ram_benchmark(); let _ = tx1.send(BgRes::BenchRam(m, ok)); }); }); }
    { let t = tx.clone(); let w = ui.as_weak(); ui.on_run_bench_ssd(move || { if let Some(u) = w.upgrade() { u.set_bench_ssd("Running...".into()); } let tx1 = t.clone(); thread::spawn(move || { let (wr, rd) = run_ssd_benchmark(); let _ = tx1.send(BgRes::BenchSsd(wr, rd)); }); }); }
    { let t = tx.clone(); let w = ui.as_weak(); ui.on_run_bench_jitter(move || { if let Some(u) = w.upgrade() { u.set_bench_jitter("Measuring...".into()); } let tx1 = t.clone(); thread::spawn(move || { let _ = tx1.send(BgRes::BenchJitter(run_scheduler_jitter_benchmark())); }); }); }

    // ===== ПОЛНЫЕ СТРЕСС-БЕНЧМАРКИ (100% НАГРУЗКА С ОТМЕНОЙ) =====
    let stress_cancel = Arc::new(AtomicBool::new(false));
    {
        let t = tx.clone(); let w = ui.as_weak(); let c = stress_cancel.clone();
        ui.on_run_stress_cpu(move || {
            c.store(false, std::sync::atomic::Ordering::Relaxed);
            if let Some(u) = w.upgrade() { u.set_stress_running(true); u.set_stress_cpu_res("100% All-Core Stress running (10s)...".into()); }
            let tx1 = t.clone(); let c1 = c.clone();
            thread::spawn(move || {
                let (th, mops, score, secs) = run_cpu_full_stress(10, &c1);
                let _ = tx1.send(BgRes::StressCpu(format!("{} потоков · {:.1} Mops/s · Score: {} ({:.1}s)", th, mops, score, secs)));
            });
        });
    }
    {
        let t = tx.clone(); let w = ui.as_weak(); let c = stress_cancel.clone();
        ui.on_run_stress_ram(move || {
            c.store(false, std::sync::atomic::Ordering::Relaxed);
            if let Some(u) = w.upgrade() { u.set_stress_running(true); u.set_stress_ram_res("Running 512 MB Multi-Thread STREAM Triad...".into()); }
            let tx1 = t.clone(); let c1 = c.clone();
            thread::spawn(move || {
                let (gbs, ok) = run_ram_stream_stress(&c1);
                let _ = tx1.send(BgRes::StressRam(format!("{:.1} ГБ/с многоканальная пропускная способность ({})", gbs, if ok { "Integrity OK" } else { "Check failed" })));
            });
        });
    }
    {
        let t = tx.clone(); let w = ui.as_weak(); let c = stress_cancel.clone();
        ui.on_run_stress_ssd(move || {
            c.store(false, std::sync::atomic::Ordering::Relaxed);
            if let Some(u) = w.upgrade() { u.set_stress_running(true); u.set_stress_ssd_res("Testing 256 MB Sequential + Random 4K IOPS...".into()); }
            let tx1 = t.clone(); let c1 = c.clone();
            thread::spawn(move || {
                let (wr, rd, iops) = run_ssd_full_4k_benchmark(&c1);
                let _ = tx1.send(BgRes::StressSsd(format!("Seq Write: {:.0} МБ/с | Seq Read: {:.0} МБ/с | Random 4K: {} IOPS", wr, rd, iops)));
            });
        });
    }
    {
        let c = stress_cancel.clone(); let w = ui.as_weak();
        ui.on_stop_stress(move || {
            c.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(u) = w.upgrade() { u.set_stress_running(false); }
        });
    }

    // ===== ТЕЛЕМЕТРИЯ (PAWNIO / LHM / АНТИЧИТ / CSV-ЛОГГЕР) =====
    {
        let tx_t = tx.clone(); let ps = proc_sys.clone();
        ui.on_refresh_telemetry(move || {
            let tx1 = tx_t.clone(); let ps1 = ps.clone();
            thread::spawn(move || {
                if let Ok(s) = ps1.lock() {
                    let _ = tx1.send(BgRes::Telemetry(collect_telemetry_status(&s)));
                }
            });
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_toggle_tel_logging(move || {
            let mut st = st_rc.borrow_mut();
            if st.csv_logger.is_recording() {
                if let Some((path, n)) = st.csv_logger.stop() {
                    if let Some(u) = w.upgrade() {
                        u.set_tel_logging(false);
                        u.set_tel_log_status(format!("Запись остановлена: {} строк сохранено в {}", n, path.display()).into());
                    }
                }
            } else {
                let base = st.settings_svc.base_dir.clone();
                match st.csv_logger.start(&base) {
                    Ok(path) => {
                        if let Some(u) = w.upgrade() {
                            u.set_tel_logging(true);
                            u.set_tel_log_status(format!("Идёт фоновая запись (1 Гц): {}", path.display()).into());
                        }
                    }
                    Err(e) => if let Some(u) = w.upgrade() { u.set_tel_log_status(e.into()); },
                }
            }
        });
    }
    {
        let st_rc = state.clone();
        ui.on_open_tel_folder(move || {
            let dir = st_rc.borrow().settings_svc.base_dir.join("telemetry");
            let _ = std::fs::create_dir_all(&dir);
            open_shell_target(&dir.display().to_string());
        });
    }
    {
        let st_rc = state.clone(); let tx1 = tx.clone(); let w = ui.as_weak();
        ui.on_download_pawnio(move || {
            let base = st_rc.borrow().settings_svc.base_dir.clone();
            if let Some(u) = w.upgrade() {
                u.set_tel_pawnio_status("Загрузка официального PawnIO_setup.exe с GitHub (namazso/PawnIO.Setup)...".into());
                show_toast(&u, &mut st_rc.borrow_mut(), "Скачивание PawnIO (автор: namazso, GitHub)...");
            }
            let t = tx1.clone();
            thread::spawn(move || {
                let msg = match download_and_launch_pawnio(&base) { Ok(m) => m, Err(e) => e };
                let _ = t.send(BgRes::SecToast(msg));
            });
        });
    }
    {
        ui.on_open_pawnio_github(move || {
            open_shell_target("https://github.com/namazso/PawnIO.Setup");
        });
    }
    {
        let st_rc = state.clone(); let tx1 = tx.clone(); let w = ui.as_weak(); let ps = proc_sys.clone();
        ui.on_download_lhm(move || {
            let base = st_rc.borrow().settings_svc.base_dir.clone();
            if let Some(u) = w.upgrade() {
                show_toast(&u, &mut st_rc.borrow_mut(), "Скачивание и распаковка LibreHardwareMonitor (GitHub)...");
            }
            let t = tx1.clone();
            let ps1 = ps.clone();
            thread::spawn(move || {
                let msg = match download_and_launch_lhm(&base) {
                    Ok(m) => {
                        let _ = t.send(BgRes::SecToast(m));
                        // Ждём ~4 сек пока LibreHardwareMonitor поднимет WMI-провайдер root\LibreHardwareMonitor
                        thread::sleep(Duration::from_secs(4));
                        if let Ok(s) = ps1.lock() {
                            let _ = t.send(BgRes::Telemetry(collect_telemetry_status(&s)));
                        }
                        return;
                    }
                    Err(e) => e,
                };
                let _ = t.send(BgRes::SecToast(msg));
            });
        });
    }
    {
        ui.on_open_lhm_github(move || {
            open_shell_target("https://github.com/LibreHardwareMonitor/LibreHardwareMonitor");
        });
    }

    // ===== ПРОЦЕССЫ =====
    {
        let tx_p = tx.clone();
        let ps = proc_sys.clone();
        ui.on_refresh_procs(move || {
            let tx1 = tx_p.clone();
            let ps1 = ps.clone();
            thread::spawn(move || {
                if let Ok(mut s) = ps1.lock() {
                    let _ = tx1.send(BgRes::Procs(collect_processes(&mut s)));
                }
            });
        });
    }
    { let st_rc = state.clone(); let w = ui.as_weak(); ui.on_filter_procs(move |_| { if let Some(u) = w.upgrade() { push_procs_to_ui(&u, &mut st_rc.borrow_mut()); } }); }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_sort_procs(move |col: i32| {
            if let Some(u) = w.upgrade() {
                if u.get_proc_sort_col() == col { u.set_proc_sort_asc(!u.get_proc_sort_asc()); }
                else { u.set_proc_sort_col(col); u.set_proc_sort_asc(col == 2); }
                push_procs_to_ui(&u, &mut st_rc.borrow_mut());
            }
        });
    }
    { let st_rc = state.clone(); let w = ui.as_weak(); ui.on_toggle_proc_hide_sys(move || { if let Some(u) = w.upgrade() { push_procs_to_ui(&u, &mut st_rc.borrow_mut()); } }); }
    {
        let tx_p = tx.clone(); let st_rc = state.clone(); let w = ui.as_weak(); let ps = proc_sys.clone();
        ui.on_kill_proc(move |pid: i32, tree: bool| {
            let msg = match terminate_process(pid as u32, tree) { Ok(m) | Err(m) => m };
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), msg); }
            let tx1 = tx_p.clone(); let ps1 = ps.clone();
            thread::spawn(move || {
                if let Ok(mut s) = ps1.lock() {
                    let _ = tx1.send(BgRes::Procs(collect_processes(&mut s)));
                }
            });
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_suspend_proc(move |pid: i32, suspend: bool| {
            let msg = match set_process_suspended(pid as u32, suspend) { Ok(m) | Err(m) => m };
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), msg); }
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_priority_proc(move |pid: i32, lvl: i32| {
            let (cls, lbl) = match lvl {
                0 => (0x0000_0040u32, "Low"),
                2 => (0x0000_8000u32, "Above Normal"),
                3 => (0x0000_0080u32, "High"),
                _ => (0x0000_0020u32, "Normal"),
            };
            let msg = match set_process_priority(pid as u32, cls, lbl) { Ok(m) | Err(m) => m };
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), msg); }
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_ecoqos_proc(move |pid: i32, enable: bool| {
            let msg = match set_process_ecoqos(pid as u32, enable) { Ok(m) | Err(m) => m };
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), msg); }
        });
    }
    { ui.on_open_proc_folder(move |path: SharedString| { reveal_in_explorer(Path::new(path.as_str())); }); }
    {
        let tx_v = tx.clone(); let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_scan_proc_vt(move |path: SharedString| {
            let api_key = st_rc.borrow().settings.vt_api_key.clone();
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), "Checking .exe hash & VirusTotal..."); }
            let tx1 = tx_v.clone(); let p = path.to_string();
            thread::spawn(move || {
                if let Ok(fc) = inspect_file_hashes_and_signature(Path::new(&p)) {
                    if api_key.trim().is_empty() { open_shell_target(&fc.vt_url); let _ = tx1.send(BgRes::SecToast(format!("Opened VirusTotal for {}", fc.file_name))); }
                    else { let vt = query_or_upload_virustotal(&fc.sha256, Some(Path::new(&p)), &api_key); let _ = tx1.send(BgRes::SecToast(format!("{}: {}", fc.file_name, vt))); }
                }
            });
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak(); let tx_s = tx.clone();
        ui.on_view_proc_sockets(move |name: SharedString| {
            if let Some(u) = w.upgrade() {
                let mut st = st_rc.borrow_mut();
                st.net_selected_chips.clear();
                st.net_selected_chips.insert(name.to_string());
                u.set_active_tab(6);
                u.set_net_subtab(0);
                let tx1 = tx_s.clone();
                thread::spawn(move || { let _ = tx1.send(BgRes::Sockets(snapshot_sockets())); });
            }
        });
    }
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_copy_text(move |txt: SharedString| { copy_text_to_clipboard(&txt); if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), "Copied to clipboard"); } });
    }
    {
        let st_rc = state.clone(); let tx_pr = tx.clone(); let w = ui.as_weak();
        ui.on_open_proc_props(move |pid: i32| {
            let entry_opt = st_rc.borrow().procs.iter().find(|p| p.pid == pid as u32).cloned();
            if let Some(u) = w.upgrade() {
                u.set_proc_props_pid(pid); u.set_proc_props_tab(0);
                u.set_proc_props_title(format!("{} (PID {})", entry_opt.as_ref().map(|e| e.name.as_str()).unwrap_or("?"), pid).into());
                u.set_proc_props_general("Loading details (I/O, DLLs, threads, services, sockets)...".into());
                u.set_proc_props_heuristics(String::new().into());
                u.set_proc_props_open(true);
            }
            let tx1 = tx_pr.clone();
            thread::spawn(move || {
                let pid_u = pid as u32;
                let det = query_process_details(pid_u);
                let mods = list_process_modules(pid_u);
                let threads: Vec<String> = list_process_threads(pid_u).into_iter().map(|t| format!("TID {} · Base Priority: {}", t.tid, t.base_priority)).collect();
                let svcs: Vec<String> = list_services_for_pid(pid_u).into_iter().map(|s| format!("{} — {} [{}]", s.name, s.display_name, s.state)).collect();
                let socks: Vec<String> = snapshot_sockets().into_iter().filter(|s| s.pid == pid_u).map(|s| format!("{} {} -> {} [{} | {}]", s.protocol, s.local_addr, s.remote_addr, s.state, s.scope)).collect();
                let (name, exe, cmd, cpu, ram, ppid) = if let Some(e) = entry_opt {
                    (e.name, e.exe_path, e.cmd_line, e.cpu_pct, e.ram_mb, e.parent_pid.map(|x| x.to_string()).unwrap_or_else(|| "—".into()))
                } else { ("?".into(), "—".into(), "—".into(), 0.0, 0.0, "—".into()) };
                let general = format!(
                    "Process: {} (PID: {}, PPID: {})\nCPU: {:.1}% | RAM: {:.1} MB\nPath: {}\nCommand Line: {}\n\nDisk I/O: Read {:.2} MB | Write {:.2} MB | Other ops: {}\nHandles: {} | CPU Affinity: {:?}",
                    name, pid_u, ppid, cpu, ram, exe, cmd, det.read_mb, det.write_mb, det.other_ops, det.handle_count, det.affinity_mask
                );
                let heur = if !cmd.trim().is_empty() { format_script_heuristics(&analyze_script_or_command_heuristics(&cmd, &name)) } else { String::new() };
                let _ = tx1.send(BgRes::ProcProps(ProcPropsData {
                    pid: pid_u, title: format!("{} (PID {})", name, pid_u), general, heuristics: heur,
                    modules: if mods.is_empty() { vec!["No access or empty DLL list (try Run as Admin)".into()] } else { mods },
                    threads: if threads.is_empty() { vec!["No thread info".into()] } else { threads },
                    services: if svcs.is_empty() { vec!["No Windows services for this PID".into()] } else { svcs },
                    sockets: if socks.is_empty() { vec!["No active sockets for this process".into()] } else { socks },
                }));
            });
        });
    }

    // ===== ОЧИСТКА =====
    {
        let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_toggle_clean_preset(move |id: SharedString| {
            let mut st = st_rc.borrow_mut();
            let s = id.to_string();
            if let Some(pos) = st.settings.selected_preset_ids.iter().position(|x| x == &s) { st.settings.selected_preset_ids.remove(pos); }
            else { st.settings.selected_preset_ids.push(s); }
            st.settings_svc.save(&st.settings);
            if let Some(u) = w.upgrade() { push_clean_presets_to_ui(&u, &st.settings.selected_preset_ids, &st.preset_sizes); }
        });
    }
    let spawn_clean = |mode: CleanMode, st_rc: Rc<RefCell<AppState>>, tx_c: crossbeam_channel::Sender<BgRes>, w: slint::Weak<MainWindow>| {
        let sel = st_rc.borrow().settings.selected_preset_ids.clone();
        let min_age = w.upgrade().and_then(|u| u.get_clean_min_age().trim().parse::<u64>().ok()).unwrap_or(0);
        if let Some(u) = w.upgrade() {
            u.set_clean_status(if mode == CleanMode::DryRun { "Анализ (Dry Run)...".into() } else { "Выполняется очистка...".into() });
        }
        thread::spawn(move || {
            let presets = build_presets();
            let cancel = Arc::new(AtomicBool::new(false));
            let (mut tb, mut tf, mut skipped) = (0u64, 0u64, 0u64);
            let mut per_preset = HashMap::new();
            for pr in &presets {
                if !sel.iter().any(|x| x == pr.id) { continue; }
                let res = process_preset(pr, mode, min_age, &cancel);
                tb += res.bytes; tf += res.files; skipped += res.skipped;
                let info = if res.files == 0 { "0 Б (чисто)".into() } else { format!("{} ({} файлов)", format_bytes(res.bytes), res.files) };
                per_preset.insert(pr.id.to_string(), info);
            }
            let prefix = if mode == CleanMode::DryRun { "Найдено (Dry Run)" } else { "Удалено" };
            let summary = format!("{}: {} файлов ({}), пропущено занятых: {}", prefix, tf, format_bytes(tb), skipped);
            let _ = tx_c.send(BgRes::CleanResult { summary, per_preset });
        });
    };
    { let s = state.clone(); let t = tx.clone(); let w = ui.as_weak(); ui.on_run_dry_clean(move || spawn_clean(CleanMode::DryRun, s.clone(), t.clone(), w.clone())); }
    { let s = state.clone(); let t = tx.clone(); let w = ui.as_weak(); ui.on_run_real_clean(move || spawn_clean(CleanMode::Clean, s.clone(), t.clone(), w.clone())); }
    {
        let tx_c = tx.clone(); let w = ui.as_weak();
        ui.on_scan_heavy_files(move || {
            if let Some(u) = w.upgrade() { u.set_clean_status("Scanning Top-20 heaviest files...".into()); }
            let tx1 = tx_c.clone();
            thread::spawn(move || {
                let root = std::env::var("USERPROFILE").map(std::path::PathBuf::from).unwrap_or_else(|_| std::path::PathBuf::from("C:\\"));
                let rows: Vec<String> = scan_top_heavy_files(&root, 20).into_iter().map(|h| format!("{} — {}", format_bytes(h.bytes), h.path.display())).collect();
                let _ = tx1.send(BgRes::HeavyFiles(rows));
            });
        });
    }
    {
        let w = ui.as_weak();
        ui.on_pick_locked_file(move || {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                let msg = match find_locking_processes(&path) {
                    Ok(list) if list.is_empty() => format!("Файл свободен (никто не блокирует): {}", path.display()),
                    Ok(list) => format!("Блокируют {}: {}", path.display(), list.into_iter().map(|(pid, n)| format!("{} (PID {})", n, pid)).collect::<Vec<_>>().join(", ")),
                    Err(e) => format!("Ошибка проверки блокировок: {}", e),
                };
                if let Some(u) = w.upgrade() { u.set_locker_status(msg.into()); }
            }
        });
    }

    // ===== ВОССТАНОВЛЕНИЕ =====
    {
        let tx_r = tx.clone(); let w = ui.as_weak();
        ui.on_run_recovery(move |kind: i32| {
            if let Some(u) = w.upgrade() { u.set_recovery_log("Starting action...\n".into()); }
            let tx1 = tx_r.clone();
            thread::spawn(move || {
                let act = match kind {
                    0 => RecoveryAction::RestorePoint, 1 => RecoveryAction::SfcScannow,
                    2 => RecoveryAction::DismCheckHealth, 3 => RecoveryAction::DismRestoreHealth,
                    _ => RecoveryAction::ChkdskSystem,
                };
                let (ltx, lrx) = crossbeam_channel::unbounded::<String>();
                let tf = tx1.clone();
                let fwd = thread::spawn(move || { while let Ok(line) = lrx.recv() { let _ = tf.send(BgRes::RecoveryLine(line)); } });
                run_recovery_action(act, ltx);
                let _ = fwd.join();
            });
        });
    }

    // ===== ЛОГИ И КРАШИ =====
    { let tx1 = tx.clone(); ui.on_refresh_crashes(move || { let t = tx1.clone(); thread::spawn(move || { let _ = t.send(BgRes::Crashes(scan_crash_reports())); }); }); }
    {
        let w = ui.as_weak();
        ui.on_inspect_crash(move |path: SharedString| {
            let rep = inspect_crash_report(Path::new(path.as_str()));
            let txt = format!("File: {}\nLines: {} | Errors: {} | Warnings: {} | Crashes: {}\n\nKey lines:\n{}", rep.file_path, rep.total_lines, rep.errors, rep.warnings, rep.crashes, rep.sample_errors.join("\n"));
            if let Some(u) = w.upgrade() { u.set_log_inspect_text(txt.into()); }
        });
    }
    { ui.on_reveal_path(move |path: SharedString| { reveal_in_explorer(Path::new(path.as_str())); }); }
    {
        let w = ui.as_weak();
        ui.on_open_log_file(move || {
            if let Some(path) = rfd::FileDialog::new().add_filter("Logs", &["log", "txt", "wer"]).pick_file() {
                let rep = analyze_log_file(&path);
                let txt = format!("Log: {}\nLines: {} | Errors: {} | Warnings: {} | Crashes: {}\n\nSample errors:\n{}", rep.file_path, rep.total_lines, rep.errors, rep.warnings, rep.crashes, rep.sample_errors.join("\n"));
                if let Some(u) = w.upgrade() { u.set_log_inspect_text(txt.into()); }
            }
        });
    }
    {
        let st_rc = state.clone();
        ui.on_open_debug_log(move || { open_shell_target(&st_rc.borrow().settings_svc.debug_log_path().display().to_string()); });
    }
    {
        let tx_e = tx.clone(); let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_refresh_win_events(move || {
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), "Loading Windows Event Viewer (7 days)..."); }
            let tx1 = tx_e.clone();
            thread::spawn(move || { let _ = tx1.send(BgRes::WinEvents(scan_windows_events(60))); });
        });
    }

    // ===== БЕЗОПАСНОСТЬ =====
    { ui.on_open_shell(move |target: SharedString| { open_shell_target(&target); }); }
    {
        let tx_v = tx.clone(); let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_check_startup_vt(move |path: SharedString| {
            let api_key = st_rc.borrow().settings.vt_api_key.clone();
            if let Some(u) = w.upgrade() { show_toast(&u, &mut st_rc.borrow_mut(), "Computing SHA-256 & opening VirusTotal..."); }
            let tx1 = tx_v.clone(); let p = path.to_string();
            thread::spawn(move || {
                match inspect_file_hashes_and_signature(Path::new(&p)) {
                    Ok(fc) => {
                        if api_key.trim().is_empty() { open_shell_target(&fc.vt_url); let _ = tx1.send(BgRes::SecToast(format!("Opened VirusTotal for {}", fc.file_name))); }
                        else { let vt = query_or_upload_virustotal(&fc.sha256, Some(Path::new(&p)), &api_key); let _ = tx1.send(BgRes::SecFileReport(format!("File: {}\nSHA-256: {}\nSig: {}\nVT: {}", fc.file_name, fc.sha256, fc.signature_status, vt))); }
                    }
                    Err(e) => { let _ = tx1.send(BgRes::SecToast(format!("Error: {}", e))); }
                }
            });
        });
    }
    { let st_rc = state.clone(); ui.on_save_vt_key(move |k: SharedString| { let mut st = st_rc.borrow_mut(); st.settings.vt_api_key = k.to_string(); st.settings_svc.save(&st.settings); }); }
    {
        let tx_f = tx.clone(); let st_rc = state.clone(); let w = ui.as_weak();
        ui.on_pick_file_check(move || {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                let api_key = st_rc.borrow().settings.vt_api_key.clone();
                if let Some(u) = w.upgrade() { u.set_sec_file_report("Inspecting file (SHA-256, BLAKE3, signature, PE entropy)...".into()); }
                let tx1 = tx_f.clone();
                thread::spawn(move || {
                    let msg = match inspect_file_hashes_and_signature(&path) {
                        Ok(fc) => {
                            let vt = if api_key.trim().is_empty() { format!("VT URL: {}", fc.vt_url) } else { query_or_upload_virustotal(&fc.sha256, Some(&path), &api_key) };
                            let pe = fc.pe_entropy.map(|p| format!("\nPE Entropy: {} (packed: {})", p.verdict, p.packed_suspect)).unwrap_or_default();
                            format!("File: {}\nSHA-256: {}\nBLAKE3: {}\nSignature: {}{}\n{}", fc.file_name, fc.sha256, fc.blake3_hash, fc.signature_status, pe, vt)
                        }
                        Err(e) => format!("Error: {}", e),
                    };
                    let _ = tx1.send(BgRes::SecFileReport(msg));
                });
            }
        });
    }
    { let t = tx.clone(); ui.on_run_defender_scan(move || { let tx1 = t.clone(); thread::spawn(move || { let _ = tx1.send(BgRes::SecToast(run_defender_quick_scan())); }); }); }
    { let t = tx.clone(); let s = state.clone(); let w = ui.as_weak(); ui.on_run_kvrt(move || { if let Some(u) = w.upgrade() { show_toast(&u, &mut s.borrow_mut(), "Downloading & launching KVRT..."); } let tx1 = t.clone(); thread::spawn(move || { let m = match download_and_launch_kvrt() { Ok(x) => x, Err(e) => format!("KVRT: {}", e) }; let _ = tx1.send(BgRes::SecToast(m)); }); }); }
    { let t = tx.clone(); let s = state.clone(); let w = ui.as_weak(); ui.on_run_minersearch(move || { if let Some(u) = w.upgrade() { show_toast(&u, &mut s.borrow_mut(), "Downloading MinerSearch..."); } let tx1 = t.clone(); thread::spawn(move || { let m = match download_and_launch_minersearch() { Ok(x) => x, Err(e) => format!("MinerSearch: {}", e) }; let _ = tx1.send(BgRes::SecToast(m)); }); }); }
    { let w = ui.as_weak(); ui.on_analyze_script_text(move |txt: SharedString| { let rep = analyze_script_or_command_heuristics(txt.as_str(), "Input"); if let Some(u) = w.upgrade() { u.set_sec_script_report(format_script_heuristics(&rep).into()); } }); }
    {
        let w = ui.as_weak();
        ui.on_analyze_script_file(move || {
            if let Some(path) = rfd::FileDialog::new().add_filter("Scripts", &["ps1", "bat", "cmd", "vbs", "js", "hta", "txt"]).pick_file() {
                let out = match analyze_script_file_heuristics(&path) { Ok(r) => format_script_heuristics(&r), Err(e) => e };
                if let Some(u) = w.upgrade() { u.set_sec_script_report(out.into()); }
            }
        });
    }

    // ===== СЕТЬ =====
    { let t = tx.clone(); ui.on_refresh_sockets(move || { let tx1 = t.clone(); thread::spawn(move || { let _ = tx1.send(BgRes::Sockets(snapshot_sockets())); }); }); }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_filter_sockets(move |_| { if let Some(u) = w.upgrade() { push_sockets_to_ui(&u, &mut s.borrow_mut()); } }); }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_sort_sockets(move |col: i32| {
            if let Some(u) = w.upgrade() {
                if u.get_net_sort_col() == col { u.set_net_sort_asc(!u.get_net_sort_asc()); } else { u.set_net_sort_col(col); u.set_net_sort_asc(true); }
                push_sockets_to_ui(&u, &mut s.borrow_mut());
            }
        });
    }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_toggle_net_loopback(move || { if let Some(u) = w.upgrade() { push_sockets_to_ui(&u, &mut s.borrow_mut()); } }); }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_toggle_net_chip(move |name: SharedString| {
            let mut st = s.borrow_mut();
            let k = name.to_string();
            if !st.net_selected_chips.remove(&k) { st.net_selected_chips.insert(k); }
            if let Some(u) = w.upgrade() { push_sockets_to_ui(&u, &mut st); }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_copy_sockets_table(move || {
            if let Some(u) = w.upgrade() {
                let mut st = s.borrow_mut();
                let rows: Vec<SocketRow> = filtered_sockets(&u, &st).into_iter().cloned().collect();
                copy_text_to_clipboard(&format_sockets_table_txt(&rows));
                show_toast(&u, &mut st, format!("Copied {} rows to clipboard", rows.len()));
            }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_export_sockets(move |is_csv: bool| {
            if let Some(u) = w.upgrade() {
                let mut st = s.borrow_mut();
                let rows: Vec<SocketRow> = filtered_sockets(&u, &st).into_iter().cloned().collect();
                let content = if is_csv { format_sockets_table_csv(&rows) } else { format_sockets_table_txt(&rows) };
                let ext = if is_csv { "csv" } else { "txt" };
                if let Some(path) = rfd::FileDialog::new().set_file_name(format!("SysPulse_Sockets.{}", ext)).save_file() {
                    let _ = std::fs::write(&path, &content);
                    show_toast(&u, &mut st, format!("Exported {} rows to {}", rows.len(), path.display()));
                }
            }
        });
    }
    { ui.on_check_ip_vt(move |ip: SharedString| { if !ip.is_empty() && ip.as_str() != "0.0.0.0" && ip.as_str() != "::" { open_shell_target(&format!("https://www.virustotal.com/gui/ip-address/{}", ip)); } }); }
    {
        let t = tx.clone(); let w = ui.as_weak();
        ui.on_run_net_ping(move || {
            if let Some(u) = w.upgrade() { u.set_net_ping_output("Running Ping / Jitter test...".into()); }
            let tx1 = t.clone();
            thread::spawn(move || {
                let p = run_ping_diagnostics();
                let txt = format!("Gateway ({}): {:?} ms (loss {}%) | External ({}): {:?} ms (loss {}%)\nVerdict: {}", p.gateway_ip, p.gateway_avg_ms, p.gateway_loss_pct, p.external_host, p.external_avg_ms, p.external_loss_pct, p.verdict);
                let _ = tx1.send(BgRes::NetPing(txt));
            });
        });
    }
    { let t = tx.clone(); ui.on_run_flush_dns(move || { let tx1 = t.clone(); thread::spawn(move || { let _ = tx1.send(BgRes::NetPing(flush_dns_cache())); }); }); }
    {
        let t = tx.clone(); let w = ui.as_weak();
        ui.on_run_net_vpn_dump(move || {
            if let Some(u) = w.upgrade() { u.set_net_vpn_output("Collecting adapters, DNS, proxy & routing table...".into()); }
            let tx1 = t.clone();
            thread::spawn(move || {
                let d = collect_network_adapter_dump();
                let warns = if d.warnings.is_empty() { "No VPN/routing conflicts detected.".into() } else { d.warnings.join("\n") };
                let _ = tx1.send(BgRes::NetVpn(format!("=== Warnings ({}) ===\n{}\n\n{}", d.collected_at, warns, d.full_text)));
            });
        });
    }

    // ===== ПРИВАТНОЕ ЖЕЛЕЗО И ДЕМО =====
    {
        let t = tx.clone(); let s = state.clone(); let w = ui.as_weak();
        ui.on_refresh_priv_hw(move || {
            if let Some(u) = w.upgrade() { show_toast(&u, &mut s.borrow_mut(), "Collecting SMBIOS / WMI / EDID..."); }
            let tx1 = t.clone();
            thread::spawn(move || { let _ = tx1.send(BgRes::PrivHw(collect_private_hardware_inventory())); });
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_toggle_priv_mask(move || {
            if let Some(u) = w.upgrade() {
                let next = !u.get_priv_mask();
                u.set_priv_mask(next);
                if let Some(inv) = &s.borrow().priv_hw { push_priv_hw_to_ui(&u, inv, next); }
            }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_copy_priv_hw(move || {
            if let Some(u) = w.upgrade() {
                let mut st = s.borrow_mut();
                if let Some(inv) = &st.priv_hw {
                    copy_text_to_clipboard(&format_private_inventory_text(inv, u.get_priv_mask()));
                    show_toast(&u, &mut st, "Hardware inventory copied locally!");
                }
            }
        });
    }
    {
        let s = state.clone(); let t = tx.clone();
        ui.on_activate_demo(move || {
            let (base, diag, sec) = { let st = s.borrow(); (st.settings_svc.base_dir.clone(), st.diag.clone(), st.sec.clone()) };
            let tx1 = t.clone();
            thread::spawn(move || {
                let msg = match activate_demo_stand(&base, &diag, &sec) { Ok(b) => format!("Demo Stand active in {}", b.demo_dir.display()), Err(e) => format!("Error: {}", e) };
                let _ = tx1.send(BgRes::DemoMsg(msg));
            });
        });
    }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_cleanup_demo(move || { cleanup_demo_stand(&s.borrow().settings_svc.base_dir); if let Some(u) = w.upgrade() { u.set_demo_status("Demo Stand files removed.".into()); } }); }

    // ===== ПЕРЕКЛЮЧЕНИЕ ВКЛАДОК С ПЛАВНЫМ CROSS-FADE =====
    {
        let tx_tab = tx.clone();
        let ps = proc_sys.clone();
        let w = ui.as_weak();
        ui.on_select_tab(move |idx: i32| {
            let Some(u) = w.upgrade() else { return };
            u.set_proc_ctx_open(false);
            if u.get_active_tab() != idx {
                if u.get_animations_enabled() {
                    u.set_tab_opacity(0.0);
                    let w2 = w.clone();
                    Timer::single_shot(Duration::from_millis(16), move || {
                        if let Some(u2) = w2.upgrade() {
                            u2.set_tab_opacity(1.0);
                        }
                    });
                } else {
                    u.set_tab_opacity(1.0);
                }
                u.set_active_tab(idx);
            }
            if idx == 1 {
                let tx1 = tx_tab.clone();
                let ps1 = ps.clone();
                thread::spawn(move || {
                    if let Ok(mut s) = ps1.lock() {
                        let _ = tx1.send(BgRes::Procs(collect_processes(&mut s)));
                    }
                });
            } else if idx == 6 {
                let tx1 = tx_tab.clone();
                thread::spawn(move || { let _ = tx1.send(BgRes::Sockets(snapshot_sockets())); });
            } else if idx == 7 {
                let tx1 = tx_tab.clone();
                let ps1 = ps.clone();
                thread::spawn(move || {
                    if let Ok(s) = ps1.lock() {
                        let _ = tx1.send(BgRes::Telemetry(collect_telemetry_status(&s)));
                    }
                });
            } else if idx == 8 {
                let tx1 = tx_tab.clone();
                thread::spawn(move || { let _ = tx1.send(BgRes::PrivHw(collect_private_hardware_inventory())); });
            }
        });
    }

    // Применяем DWM-атрибуты при старте (нативное frameless-окно без ручной правки GWL_STYLE -> 0 белых рамок!)
    {
        let w = ui.as_weak();
        let init_glass = state.borrow().settings.liquid_glass;
        Timer::single_shot(Duration::from_millis(250), move || {
            if let Some(u) = w.upgrade() {
                if let Some(hwnd) = find_own_window_hwnd() {
                    let dark = u.get_theme_id() != 1 && u.get_theme_id() != 6;
                    set_window_backdrop(hwnd, init_glass, dark);
                }
            }
        });
    }

    // ===== НАСТРОЙКИ (ПЛАВАЮЩЕЕ ОКНО) =====
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_apply_theme(move |id| {
            let mut st = s.borrow_mut(); apply_theme_id_to_settings(&mut st.settings, id); st.settings_svc.save(&st.settings);
            let glass = st.settings.liquid_glass;
            if let Some(u) = w.upgrade() {
                u.set_theme_id(id);
                update_charts_ui(&u, &st);
                if let Some(hwnd) = find_own_window_hwnd() {
                    let dark = id != 1 && id != 6;
                    set_window_backdrop(hwnd, glass, dark);
                }
            }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_toggle_liquid_glass(move || {
            let mut st = s.borrow_mut();
            st.settings.liquid_glass = !st.settings.liquid_glass;
            let glass = st.settings.liquid_glass;
            st.settings_svc.save(&st.settings);
            if let Some(u) = w.upgrade() {
                u.set_liquid_glass(glass);
                if let Some(hwnd) = find_own_window_hwnd() {
                    let dark = u.get_theme_id() != 1 && u.get_theme_id() != 6;
                    set_window_backdrop(hwnd, glass, dark);
                }
                show_toast(&u, &mut st, if glass { "Liquid Glass (Windows 11 Acrylic) enabled" } else { "Liquid Glass disabled" });
            }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_set_glass_strength(move |val: f32| {
            let clamped = val.clamp(0.15, 1.0);
            let mut st = s.borrow_mut();
            st.settings.glass_strength = clamped;
            st.settings_svc.save(&st.settings);
            if let Some(u) = w.upgrade() { u.set_glass_strength(clamped); }
        });
    }
    {
        let s = state.clone(); let w = ui.as_weak();
        ui.on_toggle_custom_titlebar(move || {
            let mut st = s.borrow_mut();
            st.settings.custom_titlebar = true;
            st.settings_svc.save(&st.settings);
            if let Some(u) = w.upgrade() {
                u.set_custom_titlebar(true);
                show_toast(&u, &mut st, "Интегрированная шапка окна всегда активна в v2.0 (без белых рамок Windows)");
            }
        });
    }
    { ui.on_win_drag(move || { if let Some(hwnd) = find_own_window_hwnd() { drag_window(hwnd); } }); }
    { ui.on_win_minimize(move || { if let Some(hwnd) = find_own_window_hwnd() { minimize_window(hwnd); } }); }
    {
        let w = ui.as_weak();
        ui.on_win_maximize(move || {
            if let Some(u) = w.upgrade() {
                if let Some(hwnd) = find_own_window_hwnd() {
                    let is_max = toggle_maximize_window(hwnd, true);
                    u.set_win_maximized(is_max);
                }
            }
        });
    }
    { ui.on_win_close(move || { if let Some(hwnd) = find_own_window_hwnd() { close_window(hwnd); } }); }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_apply_accent(move |id| { let mut st = s.borrow_mut(); st.settings.accent = id_to_accent(id); st.settings_svc.save(&st.settings); if let Some(u) = w.upgrade() { u.set_accent_id(id); } }); }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_toggle_animations(move || { let mut st = s.borrow_mut(); st.settings.animations_enabled = !st.settings.animations_enabled; let v = st.settings.animations_enabled; st.settings_svc.save(&st.settings); if let Some(u) = w.upgrade() { u.set_animations_enabled(v); } }); }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_toggle_lang(move || { let mut st = s.borrow_mut(); st.settings.lang = if st.settings.lang == Lang::Ru { Lang::En } else { Lang::Ru }; let en = st.settings.lang == Lang::En; st.settings_svc.save(&st.settings); if let Some(u) = w.upgrade() { u.set_lang_en(en); } }); }
    { let s = state.clone(); let w = ui.as_weak(); ui.on_toggle_ctx_menu(move || { let next = !is_context_menu_installed(); let msg = match set_context_menu_installed(next) { Ok(m) => m, Err(e) => format!("Error: {}", e) }; if let Some(u) = w.upgrade() { u.set_ctx_menu_installed(is_context_menu_installed()); show_toast(&u, &mut s.borrow_mut(), msg); } }); }
    { let s = state.clone(); ui.on_open_data_folder(move || { open_shell_target(&s.borrow().settings_svc.base_dir.display().to_string()); }); }
    { let s = state.clone(); ui.on_open_github(move || { open_shell_target(&s.borrow().settings.github_repo_url); }); }

    // Таймер приёма фоновых результатов (150 мс)
    let poll_timer = Timer::default();
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak();
        poll_timer.start(TimerMode::Repeated, Duration::from_millis(150), move || {
            let Some(u) = ui_w.upgrade() else { return };
            {
                let mut st = st_rc.borrow_mut();
                if st.toast_ticks > 0 { st.toast_ticks -= 1; if st.toast_ticks == 0 { u.set_toast_msg(String::new().into()); } }
            }
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    BgRes::Full { diag, sec, crashes } => {
                        let mut st = st_rc.borrow_mut();
                        st.diag = diag; st.sec = sec; st.crashes = crashes;
                        apply_diag_sec_to_ui(&u, &mut st);
                    }
                    BgRes::Crashes(c) => {
                        let mut st = st_rc.borrow_mut();
                        st.crashes = c;
                        let rows: Vec<CrashRowUi> = st.crashes.iter().map(|x| CrashRowUi { title: format!("[{}] {} — {} ({})", x.source, x.app_or_module, x.event_type, x.timestamp).into(), path: x.path.clone().into() }).collect();
                        u.set_crash_rows(ModelRc::new(VecModel::from(rows)));
                    }
                    BgRes::PrivHw(inv) => {
                        push_priv_hw_to_ui(&u, &inv, u.get_priv_mask());
                        st_rc.borrow_mut().priv_hw = Some(inv);
                    }
                    BgRes::Procs(list) => {
                        let mut st = st_rc.borrow_mut();
                        for p in &list {
                            if !p.exe_path.is_empty() {
                                st.proc_exe_by_name.entry(p.name.to_lowercase()).or_insert_with(|| p.exe_path.clone());
                            }
                        }
                        st.procs = list;
                        if u.get_active_tab() == 1 { push_procs_to_ui(&u, &mut st); }
                    }
                    BgRes::ProcProps(d) => if u.get_proc_props_pid() == d.pid as i32 {
                        u.set_proc_props_title(d.title.into()); u.set_proc_props_general(d.general.into()); u.set_proc_props_heuristics(d.heuristics.into());
                        u.set_proc_props_modules(ModelRc::new(VecModel::from(d.modules.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                        u.set_proc_props_threads(ModelRc::new(VecModel::from(d.threads.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                        u.set_proc_props_services(ModelRc::new(VecModel::from(d.services.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                        u.set_proc_props_sockets(ModelRc::new(VecModel::from(d.sockets.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                    },
                    BgRes::Sockets(list) => {
                        let mut st = st_rc.borrow_mut();
                        let (next_keys, evs) = diff_socket_events(&st.prev_socket_keys, &list);
                        if !st.prev_socket_keys.is_empty() {
                            for e in evs {
                                let is_new = e.kind.contains("НОВОЕ") || e.kind.contains("NEW");
                                st.net_events.push_front((format!("[{}] [{}] {}", e.time, e.kind, e.summary), is_new));
                                while st.net_events.len() > 150 { st.net_events.pop_back(); }
                            }
                        }
                        st.prev_socket_keys = next_keys;
                        st.sockets = list;
                        push_sockets_to_ui(&u, &mut st);
                    }
                    BgRes::NetPing(txt) => u.set_net_ping_output(txt.into()),
                    BgRes::NetVpn(txt) => u.set_net_vpn_output(txt.into()),
                    BgRes::CleanResult { summary, per_preset } => {
                        let mut st = st_rc.borrow_mut();
                        st.preset_sizes = per_preset;
                        push_clean_presets_to_ui(&u, &st.settings.selected_preset_ids, &st.preset_sizes);
                        u.set_clean_status(summary.into());
                    }
                    BgRes::HeavyFiles(rows) => {
                        u.set_heavy_files(ModelRc::new(VecModel::from(rows.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                        u.set_clean_status("Top-20 heaviest files scan complete.".into());
                    }
                    BgRes::RecoveryLine(line) => {
                        let mut cur = u.get_recovery_log().to_string();
                        cur.push_str(&line); cur.push('\n');
                        u.set_recovery_log(cur.into());
                    }
                    BgRes::WinEvents(evs) => {
                        let rows: Vec<WinEventRowUi> = evs.into_iter().map(|e| WinEventRowUi {
                            level: e.level.into(), time: e.time_created.into(), provider: e.provider.into(),
                            event_id: e.event_id as i32, msg: e.message.into(), hint: e.hint.into(),
                        }).collect();
                        u.set_win_event_rows(ModelRc::new(VecModel::from(rows)));
                    }
                    BgRes::SecFileReport(txt) => u.set_sec_file_report(txt.into()),
                    BgRes::SecToast(msg) => show_toast(&u, &mut st_rc.borrow_mut(), msg),
                    BgRes::DemoMsg(txt) => u.set_demo_status(txt.into()),
                    BgRes::Gpu { load, temp, cpu_temp, gpu_clock_mhz, vram_used_mb, vram_tot_mb } => {
                        let mut st = st_rc.borrow_mut();
                        st.last_gpu_load = load;
                        st.last_gpu_temp = temp;
                        st.last_vram_mb = vram_used_mb;
                        u.set_live_gpu_load(load.map(|v| format!("{:.0}%", v)).unwrap_or_else(|| "н/д".into()).into());
                        u.set_live_gpu_temp(temp.map(|v| format!("{:.1}°C", v)).unwrap_or_else(|| "н/д".into()).into());
                        if let Some(ct) = cpu_temp {
                            u.set_live_cpu_temp(format!("{:.1}°C", ct).into());
                            st.cpu_temp_hist.pop_front();
                            st.cpu_temp_hist.push_back((ct / 100.0).clamp(0.02, 1.0));
                        }
                        if let Some(clk) = gpu_clock_mhz {
                            if u.get_live_cpu_power().as_str() == "н/д" || u.get_live_cpu_power().ends_with("МГц") {
                                u.set_live_cpu_power(format!("GPU {} МГц", clk).into());
                                st.cpu_power_hist.pop_front();
                                st.cpu_power_hist.push_back((clk as f32 / 3000.0).clamp(0.02, 1.0));
                            }
                        }
                        let (vram_txt, vram_frac) = match (vram_used_mb, vram_tot_mb) {
                            (Some(u_mb), Some(t_mb)) if t_mb > 0.0 => (format!("{:.1}/{:.1} ГБ ({:.0}%)", u_mb / 1024.0, t_mb / 1024.0, (u_mb / t_mb) * 100.0), (u_mb / t_mb) as f32),
                            _ => ("н/д".into(), 0.05),
                        };
                        u.set_live_vram(vram_txt.into());
                        st.gpu_load_hist.pop_front(); st.gpu_load_hist.push_back((load.unwrap_or(0.0) / 100.0).clamp(0.02, 1.0));
                        st.gpu_temp_hist.pop_front(); st.gpu_temp_hist.push_back((temp.unwrap_or(40.0) / 100.0).clamp(0.02, 1.0));
                        st.vram_hist.pop_front(); st.vram_hist.push_back(vram_frac.clamp(0.02, 1.0));
                        if u.get_active_tab() == 0 || u.get_active_tab() == 7 { update_charts_ui(&u, &st); }
                    }
                    BgRes::BenchCpu(s, m, idx) => { let mut st = st_rc.borrow_mut(); st.benchmarks.cpu_single_ms = Some(s); st.benchmarks.cpu_multi_ms = Some(m); st.benchmarks.cpu_speedup = Some(idx); u.set_bench_cpu(format!("1T: {} ms | MT: {} ms | Speedup: {:.2}x", s, m, idx).into()); }
                    BgRes::BenchRam(mbs, ok) => { let mut st = st_rc.borrow_mut(); st.benchmarks.ram_mb_s = Some(mbs); st.benchmarks.ram_integrity_ok = Some(ok); u.set_bench_ram(format!("{:.0} MB/s ({})", mbs, if ok { "OK" } else { "ERR" }).into()); }
                    BgRes::BenchSsd(w, r) => { let mut st = st_rc.borrow_mut(); st.benchmarks.ssd_write_mb_s = Some(w); st.benchmarks.ssd_read_mb_s = Some(r); u.set_bench_ssd(format!("Write: {:.0} | Read: {:.0} MB/s", w, r).into()); }
                    BgRes::BenchJitter(j) => { let mut st = st_rc.borrow_mut(); let txt = format!("Avg: {:.0} us | P95: {:.0} us | Max: {:.0} us ({})", j.avg_overshoot_us, j.p95_overshoot_us, j.max_overshoot_us, j.verdict); st.benchmarks.scheduler_jitter = Some(j); u.set_bench_jitter(txt.into()); }
                    BgRes::StressCpu(txt) => { u.set_stress_running(false); u.set_stress_cpu_res(txt.into()); }
                    BgRes::StressRam(txt) => { u.set_stress_running(false); u.set_stress_ram_res(txt.into()); }
                    BgRes::StressSsd(txt) => { u.set_stress_running(false); u.set_stress_ssd_res(txt.into()); }
                    BgRes::Telemetry(ts) => {
                        let (ct, cp) = extract_cpu_temp_and_power(&ts.sensors);
                        {
                            let mut st = st_rc.borrow_mut();
                            if let Some(t) = ct {
                                u.set_live_cpu_temp(format!("{:.1}°C", t).into());
                                st.cpu_temp_hist.pop_front();
                                st.cpu_temp_hist.push_back((t / 100.0).clamp(0.02, 1.0));
                            }
                            if let Some(p) = cp {
                                u.set_live_cpu_power(format!("{:.1} Вт", p).into());
                                st.cpu_power_hist.pop_front();
                                st.cpu_power_hist.push_back((p / 180.0).clamp(0.02, 1.0));
                            }
                            if u.get_active_tab() == 7 { update_charts_ui(&u, &st); }
                        }
                        u.set_tel_pawnio_ok(ts.pawnio_installed || ts.lhm_bridge_active);
                        u.set_tel_lhm_ok(ts.lhm_bridge_active);
                        u.set_tel_pawnio_status(ts.pawnio_status.into());
                        u.set_tel_anticheat_active(ts.anticheat_active);
                        u.set_tel_anticheat_text(if ts.anticheat_active {
                            format!("АКТИВЕН ({}) — драйверные запросы приостановлены для безопасности аккаунта!", ts.active_anticheats.join(", ")).into()
                        } else {
                            "Безопасно: ядерные античиты (Vanguard / FACEIT / EAC / BattlEye) не обнаружены".into()
                        });
                        let s_rows: Vec<SensorRowUi> = ts.sensors.into_iter().map(|s| SensorRowUi {
                            category: s.category.into(), name: s.name.into(), value: s.value.into(), source: s.source.into(),
                        }).collect();
                        u.set_tel_sensors(ModelRc::new(VecModel::from(s_rows)));
                    }
                }
            }
        });
    }

    // Быстрый базовый таймер 500 мс (Процессы 0.5с/1с/2с, Диагностика 1 Гц, Телеметрия + фоновый CSV-логгер 1 Гц)
    let live_timer = Timer::default();
    {
        let st_rc = state.clone(); let ui_w = ui.as_weak(); let tx_g = tx.clone(); let ps_live = proc_sys.clone();
        let mut half_tick = 0u32;
        live_timer.start(TimerMode::Repeated, Duration::from_millis(500), move || {
            let Some(u) = ui_w.upgrade() else { return };
            half_tick = half_tick.wrapping_add(1);
            let is_1s = half_tick % 2 == 0;
            let tab = u.get_active_tab();

            // 1. Обновление телеметрии (Диагностика, вкладка Телеметрия или активная фоновая запись CSV) раз в 1с
            let is_rec = st_rc.borrow().csv_logger.is_recording();
            if is_1s && (tab == 0 || tab == 7 || is_rec) {
                let mut st = st_rc.borrow_mut();
                st.live_sys.refresh_cpu_all();
                st.live_sys.refresh_memory();
                st.live_nets.refresh(false);
                let cpu = st.live_sys.global_cpu_usage().clamp(0.0, 100.0);
                let mhz = st.live_sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);
                let tot = st.live_sys.total_memory() as f64;
                let used = st.live_sys.used_memory() as f64;
                let ram_pct = if tot > 0.0 { (used / tot) * 100.0 } else { 0.0 };
                let used_gb = used / 1_073_741_824.0;
                let mut bytes = 0u64;
                for (_, d) in &st.live_nets { bytes = bytes.saturating_add(d.received()).saturating_add(d.transmitted()); }
                let kbps = bytes as f64 / 1024.0;

                if tab == 0 || tab == 7 {
                    u.set_chip_caption(format!("{} МГц · {:.1}%", mhz, cpu).into());
                    u.set_live_cpu(format!("{:.1}% | {} МГц", cpu, mhz).into());
                    u.set_live_ram(format!("{:.1}% ({:.1} ГБ)", ram_pct, used_gb).into());
                    u.set_live_net(if kbps >= 1024.0 { format!("{:.2} МБ/с", kbps / 1024.0).into() } else { format!("{:.0} КБ/с", kbps).into() });

                    st.cpu_hist.pop_front(); st.cpu_hist.push_back((cpu / 100.0).clamp(0.02, 1.0));
                    st.ram_hist.pop_front(); st.ram_hist.push_back(((ram_pct as f32) / 100.0).clamp(0.02, 1.0));
                    st.net_hist.pop_front(); st.net_hist.push_back(((kbps as f32) / 2048.0).clamp(0.02, 1.0));
                    update_charts_ui(&u, &st);
                }

                if tab == 7 {
                    let cores: Vec<CoreRowUi> = collect_per_core_telemetry(&st.live_sys).into_iter().map(|c| CoreRowUi {
                        label: format!("Core #{:02}", c.core_id).into(),
                        freq: format!("{} МГц", c.freq_mhz).into(),
                        pct_text: format!("{:.0}%", c.load_pct).into(),
                        frac: (c.load_pct / 100.0).clamp(0.0, 1.0),
                    }).collect();
                    u.set_tel_cores(ModelRc::new(VecModel::from(cores)));
                }

                if st.csv_logger.is_recording() {
                    let (gl, gt, vr) = (st.last_gpu_load, st.last_gpu_temp, st.last_vram_mb);
                    st.csv_logger.append_sample(cpu, mhz, ram_pct, used_gb, gl, gt, vr, kbps);
                    let rows = st.csv_logger.rows_written;
                    if let Some(p) = &st.csv_logger.active_path {
                        u.set_tel_log_status(format!("Идёт запись ({} строк): {}", rows, p.display()).into());
                    }
                }

                if (half_tick / 2) % 2 == 1 {
                    let tx1 = tx_g.clone();
                    thread::spawn(move || {
                        let s = sample_gpu_and_thermal(true);
                        let _ = tx1.send(BgRes::Gpu {
                            load: s.gpu_load_pct,
                            temp: s.gpu_temp_c,
                            cpu_temp: s.cpu_temp_c,
                            gpu_clock_mhz: s.gpu_clock_mhz,
                            vram_used_mb: s.vram_used_mb.map(|v| v as f64),
                            vram_tot_mb: s.vram_total_mb.map(|v| v as f64),
                        });
                    });
                }
            }

            // 2. Быстрое обновление Процессов (0.5с / 1с / 2с)
            if tab == 1 && u.get_proc_auto_refresh() && !u.get_proc_ctx_open() {
                let step = match u.get_proc_refresh_ms() { 500 => 1, 2000 => 4, _ => 2 };
                if half_tick % step == 0 {
                    let tx1 = tx_g.clone();
                    let ps1 = ps_live.clone();
                    thread::spawn(move || {
                        if let Ok(mut s) = ps1.lock() {
                            let _ = tx1.send(BgRes::Procs(collect_processes(&mut s)));
                        }
                    });
                }
            } else if tab == 6 && u.get_net_auto_refresh() && is_1s {
                let tx1 = tx_g.clone();
                thread::spawn(move || { let _ = tx1.send(BgRes::Sockets(snapshot_sockets())); });
            }
        });
    }

    ui.run()
}
