use crate::ai_export::{
    AiExportFormat, SystemSnapshot, build_ai_report, compute_health_score, diff_snapshots,
    save_snapshot,
};
use crate::cleaner::{
    CleanMode, CleanPreset, CleanStats, HeavyItem, build_presets, format_bytes, process_preset,
    scan_top_heavy_files,
};
use crate::demo_stand::{activate_demo_stand, cleanup_demo_stand};
use crate::diagnostics::{
    BenchmarkResults, LiveGpuThermalSample, SchedulerJitterResult, SystemDiagnostics,
    collect_quick_diagnostics, format_pc_passport, run_cpu_benchmark, run_ram_benchmark,
    run_scheduler_jitter_benchmark, run_ssd_benchmark, sample_gpu_and_thermal,
};
use crate::html_report::save_html_passport;
use crate::hw_inventory::{
    PrivateHardwareInventory, collect_private_hardware_inventory, format_private_inventory_text,
    mask_sensitive,
};
use crate::i18n::{Lang, tr};
use crate::logger;
use crate::logs_crash::{
    CrashReport, LogSummary, WinEventEntry, analyze_log_file, inspect_crash_report,
    scan_crash_reports, scan_windows_events, win_events_to_log_summary,
};
use crate::net_monitor::{
    NetEvent, NetworkAdapterDump, PingDiagnostics, SocketRow, collect_network_adapter_dump,
    diff_socket_events, flush_dns_cache, format_sockets_table_csv, format_sockets_table_txt,
    run_ping_diagnostics, snapshot_sockets,
};
use crate::processes::{
    PRIORITY_ABOVE_NORMAL, PRIORITY_BELOW_NORMAL, PRIORITY_HIGH, PRIORITY_IDLE, PRIORITY_NORMAL,
    ProcessDetails, ProcessEntry, ProcessSort, ServiceEntry, ThreadInfo, build_process_tree,
    collect_processes, extract_exe_icon_rgba, filter_and_sort_processes, list_process_modules,
    list_process_threads, list_services_for_pid, query_process_details, set_process_affinity,
    set_process_ecoqos, set_process_priority, set_process_suspended, terminate_process,
};
use crate::recovery::{RecoveryAction, run_recovery_action};
use crate::security::{
    FileCheckResult, ScriptHeuristicReport, SecurityAudit, analyze_script_file_heuristics,
    analyze_script_or_command_heuristics, apply_auto_fix, collect_security_audit,
    download_and_launch_kvrt, download_and_launch_minersearch, inspect_file_hashes_and_signature,
    query_or_upload_virustotal, run_defender_quick_scan,
};
use crate::settings::{AccentPreset, AppSettings, NavLayout, SettingsService, ThemeMode};
use crate::theme::{
    CustomThemeDef, accent_button, accent_swatch, animations_enabled, apply_theme,
    bento_subcard_frame, builtin_theme_presets, card_frame, chip, chip_with_icon, draw_bg_grid,
    draw_brand_header, draw_gradient_ring, draw_vector_chip_art, gradient_accent_button,
    help_badge, ic, icons, install_windows_fonts, load_custom_themes, metric_bar, nav_item,
    nav_item_animated, palette, resolve_custom_theme, set_accent_preset, set_animations_enabled,
    set_backdrop_ok, set_custom_theme, set_glass_strength, settings_row, sparkline_chart,
    status_pill, toggle_switch, with_icon, write_example_theme,
};
use crate::win32::{
    ensure_frameless_style_clean, find_locking_processes, is_context_menu_installed,
    is_running_as_admin, open_shell_target, restart_as_admin, reveal_in_explorer,
    set_context_menu_installed, set_window_backdrop, sync_frameless_window_style,
};
use chrono::Local;
use crossbeam_channel::{Receiver, Sender, unbounded};
use eframe::egui::{self, Color32, CornerRadius, FontId, Frame, Margin, RichText, ScrollArea, Stroke};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainTab {
    Cleaner,
    Diagnostics,
    Recovery,
    LogsCrash,
    Security,
    Network,
    Processes,
    PrivateHardware,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecuritySubTab {
    Shield,
    Startup,
    NetworkHosts,
    ThreatsTools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetSubTab {
    Sockets,
    Events,
    PingDns,
    AdapterDump,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetSort {
    Name,
    Protocol,
    State,
    Scope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcPropTab {
    General,
    Modules,
    Threads,
    Services,
    Sockets,
}

#[derive(Debug, Clone)]
enum ConfirmDialog {
    AutoFix { id: String, title: String, warning: String },
    Chkdsk,
    DownloadKvrt,
    DownloadMinerSearch,
}

enum BgMsg {
    QuickRefreshDone {
        diag: SystemDiagnostics,
        sec: SecurityAudit,
        crashes: Vec<CrashReport>,
    },
    DiagDone(SystemDiagnostics),
    SecDone(SecurityAudit),
    CrashesDone(Vec<CrashReport>),
    CleanDone {
        mode: CleanMode,
        stats: CleanStats,
        per_preset: HashMap<String, CleanStats>,
    },
    HeavyScanDone(Vec<HeavyItem>),
    BenchCpuDone {
        single: u128,
        multi: u128,
        speedup: f64,
    },
    BenchRamDone {
        mb_s: f64,
        ok: bool,
    },
    BenchSsdDone {
        write_mb_s: f64,
        read_mb_s: f64,
    },
    BenchJitterDone(SchedulerJitterResult),
    LiveGpuThermal(LiveGpuThermalSample),
    PingDone(PingDiagnostics),
    NetDumpDone(NetworkAdapterDump),
    WinEventsDone(Vec<WinEventEntry>),
    ProcServicesDone {
        pid: u32,
        services: Vec<ServiceEntry>,
    },
    ProcHashDone {
        exe_path: String,
        info: FileCheckResult,
    },
    PrivateHwDone(PrivateHardwareInventory),
    FileCheckDone(Result<FileCheckResult, String>),
    WarningVtDone {
        idx: usize,
        verdict: String,
    },
    Toast(String),
}

pub struct SysPulseApp {
    settings_svc: SettingsService,
    settings: AppSettings,
    is_admin: bool,
    active_tab: MainTab,
    sec_subtab: SecuritySubTab,
    net_subtab: NetSubTab,

    bg_tx: Sender<BgMsg>,
    bg_rx: Receiver<BgMsg>,
    rec_tx: Sender<String>,
    rec_rx: Receiver<String>,

    health_score: u8,
    health_reasons: Vec<String>,
    diag: SystemDiagnostics,
    benchmarks: BenchmarkResults,
    sec: SecurityAudit,
    crashes: Vec<CrashReport>,
    busy_refresh: bool,

    presets: Vec<CleanPreset>,
    preset_stats: HashMap<String, CleanStats>,
    clean_busy: bool,
    clean_cancel: Arc<AtomicBool>,
    last_clean_msg: String,
    heavy_busy: bool,
    heavy_items: Vec<HeavyItem>,
    lock_check_result: String,
    ctx_menu_installed: bool,

    bench_busy: bool,
    diff_lines: Vec<String>,
    live_sys: sysinfo::System,
    live_nets: sysinfo::Networks,
    live_cpu_hist: VecDeque<f32>,
    live_ram_hist: VecDeque<f32>,
    live_gpu_load_hist: VecDeque<f32>,
    live_gpu_temp_hist: VecDeque<f32>,
    live_vram_hist: VecDeque<f32>,
    live_net_hist: VecDeque<f32>,
    live_cpu_pct: f32,
    live_cpu_mhz: u64,
    live_cpu_temp_c: Option<f32>,
    live_gpu_sample: LiveGpuThermalSample,
    live_net_kbps: f64,
    live_gpu_in_flight: bool,
    live_tick_count: u32,
    live_last_sample: Instant,
    live_graphs_enabled: bool,

    recovery_log: Vec<String>,

    log_summary: Option<LogSummary>,
    ai_attached_crashes: Vec<LogSummary>,

    file_check: Option<FileCheckResult>,
    file_check_err: Option<String>,
    warning_vt_results: HashMap<usize, String>,
    tool_status_msg: String,

    net_sockets: Vec<SocketRow>,
    net_prev_keys: HashSet<String>,
    net_events: VecDeque<NetEvent>,
    net_filter: String,
    net_selected_procs: HashSet<String>,
    net_sort: NetSort,
    net_sort_asc: bool,
    net_auto_refresh: bool,
    net_hide_loopback: bool,
    net_last_poll: Instant,
    net_ping: Option<PingDiagnostics>,
    net_ping_busy: bool,
    net_dns_msg: String,
    net_dump: Option<NetworkAdapterDump>,
    net_dump_busy: bool,

    demo_mode_active: bool,
    hwnd: Option<isize>,
    pending_frame_sync: u8,
    startup_frame_sync_at: Option<Instant>,
    last_window_rect: Option<egui::Rect>,
    backdrop_ok: bool,
    show_settings: bool,
    show_ai_modal: bool,
    ai_format: AiExportFormat,
    ai_preview: String,
    confirm_dialog: Option<ConfirmDialog>,
    toast_msg: Option<(String, Instant)>,
    custom_themes_list: Vec<(String, CustomThemeDef)>,
    win_events: Vec<WinEventEntry>,
    win_events_busy: bool,
    win_events_filter: String,
    win_events_only_critical: bool,

    proc_list: Vec<ProcessEntry>,
    proc_filter: String,
    proc_hide_system: bool,
    proc_sort: ProcessSort,
    proc_sort_asc: bool,
    proc_display_cache: Vec<(ProcessEntry, usize)>,
    proc_cache_dirty: bool,
    proc_selected_pid: Option<u32>,
    proc_auto_refresh: bool,
    proc_last_poll: Instant,
    proc_status_msg: String,
    proc_icon_cache: std::collections::HashMap<String, Option<egui::TextureHandle>>,
    proc_props_pid: Option<u32>,
    proc_props_opened_at: Option<Instant>,
    proc_tree_view: bool,
    proc_prop_tab: ProcPropTab,
    proc_prop_tab_from: Option<ProcPropTab>,
    proc_prop_tab_switch_at: Option<Instant>,
    proc_prop_details: ProcessDetails,
    proc_prop_modules: Vec<String>,
    proc_prop_modules_filter: String,
    proc_prop_threads: Vec<ThreadInfo>,
    proc_prop_services: Vec<ServiceEntry>,
    proc_hash_cache: std::collections::HashMap<String, FileCheckResult>,
    proc_prop_cmd_heur: Option<ScriptHeuristicReport>,
    proc_suspended_pids: HashSet<u32>,
    script_heur_input: String,
    script_heur_report: Option<ScriptHeuristicReport>,
    priv_hw: Option<PrivateHardwareInventory>,
    priv_hw_busy: bool,
    priv_hw_mask: bool,
    sidebar_grp_other: bool,
    tab_switch_at: Option<Instant>,
    tab_fade_from: Option<MainTab>,
    main_scroll_cur: f32,
    main_scroll_target: f32,
    main_scroll_max: f32,
    main_scroll_tab: MainTab,
    last_frame_at: Instant,
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 6 {
        return s.to_string();
    }
    let keep = (max_chars - 1) / 2;
    let tail = max_chars - 1 - keep;
    let left: String = chars[..keep].iter().collect();
    let right: String = chars[chars.len() - tail..].iter().collect();
    format!("{}…{}", left, right)
}

impl SysPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_lock_check: Option<PathBuf>) -> Self {
        let settings_svc = SettingsService::new();
        let settings = settings_svc.load();
        let custom_themes_list = load_custom_themes(&settings_svc.themes_dir());
        let active_custom = resolve_custom_theme(&settings.custom_theme, &settings_svc.themes_dir());
        set_custom_theme(active_custom);
        set_animations_enabled(settings.animations_enabled);
        set_glass_strength(settings.glass_strength);
        install_windows_fonts(&cc.egui_ctx);
        cc.egui_ctx.set_zoom_factor(settings.ui_scale.clamp(0.5, 2.0));

        let hwnd = cc.window_handle().ok().and_then(|wh| match wh.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get() as isize),
            _ => None,
        });

        let (bg_tx, bg_rx) = unbounded();
        let (rec_tx, rec_rx) = unbounded();

        let mut live_sys = sysinfo::System::new();
        live_sys.refresh_cpu_usage();
        live_sys.refresh_memory();
        let live_nets = sysinfo::Networks::new_with_refreshed_list();

        let mut app = Self {
            settings_svc,
            settings,
            is_admin: is_running_as_admin(),
            active_tab: if initial_lock_check.is_some() { MainTab::Cleaner } else { MainTab::Diagnostics },
            sec_subtab: SecuritySubTab::Shield,
            net_subtab: NetSubTab::Sockets,
            bg_tx,
            bg_rx,
            rec_tx,
            rec_rx,
            health_score: 100,
            health_reasons: Vec::new(),
            diag: SystemDiagnostics::default(),
            benchmarks: BenchmarkResults::default(),
            sec: SecurityAudit::default(),
            crashes: Vec::new(),
            busy_refresh: false,
            presets: build_presets(),
            preset_stats: HashMap::new(),
            clean_busy: false,
            clean_cancel: Arc::new(AtomicBool::new(false)),
            last_clean_msg: String::new(),
            heavy_busy: false,
            heavy_items: Vec::new(),
            lock_check_result: String::new(),
            ctx_menu_installed: is_context_menu_installed(),
            bench_busy: false,
            diff_lines: Vec::new(),
            live_sys,
            live_nets,
            live_cpu_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_ram_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_gpu_load_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_gpu_temp_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_vram_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_net_hist: VecDeque::from(vec![0.0_f32; 2]),
            live_cpu_pct: 0.0,
            live_cpu_mhz: 0,
            live_cpu_temp_c: None,
            live_gpu_sample: LiveGpuThermalSample::default(),
            live_net_kbps: 0.0,
            live_gpu_in_flight: false,
            live_tick_count: 0,
            live_last_sample: Instant::now() - Duration::from_secs(2),
            live_graphs_enabled: true,
            recovery_log: Vec::new(),
            log_summary: None,
            ai_attached_crashes: Vec::new(),
            file_check: None,
            file_check_err: None,
            warning_vt_results: HashMap::new(),
            tool_status_msg: String::new(),
            net_sockets: Vec::new(),
            net_prev_keys: HashSet::new(),
            net_events: VecDeque::with_capacity(200),
            net_filter: String::new(),
            net_selected_procs: HashSet::new(),
            net_sort: NetSort::Name,
            net_sort_asc: true,
            net_auto_refresh: true,
            net_hide_loopback: true,
            net_last_poll: Instant::now() - Duration::from_secs(10),
            net_ping: None,
            net_ping_busy: false,
            net_dns_msg: String::new(),
            net_dump: None,
            net_dump_busy: false,
            demo_mode_active: false,
            hwnd,
            pending_frame_sync: 6,
            startup_frame_sync_at: Some(Instant::now() + Duration::from_millis(350)),
            last_window_rect: None,
            backdrop_ok: false,
            show_settings: false,
            show_ai_modal: false,
            ai_format: AiExportFormat::MarkdownPrompt,
            ai_preview: String::new(),
            confirm_dialog: None,
            toast_msg: None,
            custom_themes_list,
            win_events: Vec::new(),
            win_events_busy: false,
            win_events_filter: String::new(),
            win_events_only_critical: false,
            proc_list: Vec::new(),
            proc_filter: String::new(),
            proc_hide_system: false,
            proc_sort: ProcessSort::Cpu,
            proc_sort_asc: false,
            proc_display_cache: Vec::new(),
            proc_cache_dirty: true,
            proc_selected_pid: None,
            proc_auto_refresh: true,
            proc_last_poll: Instant::now() - Duration::from_secs(10),
            proc_status_msg: String::new(),
            proc_icon_cache: std::collections::HashMap::new(),
            proc_props_pid: None,
            proc_props_opened_at: None,
            proc_tree_view: false,
            proc_prop_tab: ProcPropTab::General,
            proc_prop_tab_from: None,
            proc_prop_tab_switch_at: None,
            proc_prop_details: ProcessDetails::default(),
            proc_prop_modules: Vec::new(),
            proc_prop_modules_filter: String::new(),
            proc_prop_threads: Vec::new(),
            proc_prop_services: Vec::new(),
            proc_hash_cache: std::collections::HashMap::new(),
            proc_prop_cmd_heur: None,
            proc_suspended_pids: HashSet::new(),
            script_heur_input: String::new(),
            script_heur_report: None,
            priv_hw: None,
            priv_hw_busy: false,
            priv_hw_mask: false,
            sidebar_grp_other: false,
            tab_switch_at: None,
            tab_fade_from: None,
            main_scroll_cur: 0.0,
            main_scroll_target: 0.0,
            main_scroll_max: 0.0,
            main_scroll_tab: MainTab::Diagnostics,
            last_frame_at: Instant::now(),
        };

        app.apply_visual_settings(&cc.egui_ctx);

        if let Some(p) = initial_lock_check {
            app.check_file_lock(&p);
        }

        app.trigger_global_refresh();
        app
    }

    fn check_file_lock(&mut self, path: &std::path::Path) {
        logger::log_action("LOCK_CHECK", &format!("Проверка блокировки файла: {}", path.display()));
        match find_locking_processes(path) {
            Ok(list) if list.is_empty() => {
                self.lock_check_result = format!("Файл «{}» сейчас не заблокирован процессами.", path.display());
            }
            Ok(list) => {
                let names: Vec<String> = list.into_iter().map(|(pid, n)| format!("{} (PID {})", n, pid)).collect();
                self.lock_check_result = format!("Файл «{}» держат процессы: {}", path.display(), names.join(", "));
            }
            Err(e) => {
                logger::log_error("LOCK_CHECK", &e.to_string());
                self.lock_check_result = format!("Ошибка проверки: {}", e);
            }
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        logger::log_action("TOAST", &s);
        self.toast_msg = Some((s, Instant::now()));
    }

    fn recalculate_health(&mut self) {
        let (score, reasons) = compute_health_score(&self.diag, &self.sec, &self.crashes);
        self.health_score = score;
        self.health_reasons = reasons;
    }

    fn build_current_snapshot(&self) -> SystemSnapshot {
        SystemSnapshot {
            created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            pc_host: std::env::var("COMPUTERNAME").unwrap_or_default(),
            pc_user: std::env::var("USERNAME").unwrap_or_default(),
            health_score: self.health_score,
            health_reasons: self.health_reasons.clone(),
            diagnostics: self.diag.clone(),
            benchmarks: self.benchmarks.clone(),
            security: self.sec.clone(),
            crash_count: self.crashes.len(),
            recent_crashes: self.crashes.iter().take(15).cloned().collect(),
            recent_win_events: self.win_events.iter().take(20).cloned().collect(),
            inspected_crashes: self.ai_attached_crashes.clone(),
        }
    }

    fn refresh_ai_preview(&mut self) {
        let snap = self.build_current_snapshot();
        self.ai_preview = build_ai_report(&snap, self.ai_format, self.settings.anonymize_ai_export);
    }

    fn trigger_global_refresh(&mut self) {
        if self.busy_refresh {
            return;
        }
        logger::log_action("REFRESH", "Запущено глобальное обновление (Диагностика + Безопасность + Краши)");
        self.busy_refresh = true;
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let diag = collect_quick_diagnostics();
            let sec = collect_security_audit();
            let crashes = scan_crash_reports();
            let _ = tx.send(BgMsg::QuickRefreshDone { diag, sec, crashes });
        });
    }

    fn poll_background_messages(&mut self) {
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                BgMsg::QuickRefreshDone { diag, sec, crashes } => {
                    self.diag = diag;
                    self.sec = sec;
                    self.crashes = crashes;
                    self.busy_refresh = false;
                    self.recalculate_health();
                    logger::log_action(
                        "REFRESH",
                        &format!(
                            "Глобальное обновление завершено | Health={}% | Причин={} | Крашей={}",
                            self.health_score,
                            self.health_reasons.len(),
                            self.crashes.len()
                        ),
                    );
                }
                BgMsg::DiagDone(d) => {
                    self.diag = d;
                    self.busy_refresh = false;
                    self.recalculate_health();
                }
                BgMsg::SecDone(s) => {
                    self.sec = s;
                    self.warning_vt_results.clear();
                    self.busy_refresh = false;
                    self.recalculate_health();
                }
                BgMsg::CrashesDone(c) => {
                    self.crashes = c;
                    self.busy_refresh = false;
                    self.recalculate_health();
                }
                BgMsg::CleanDone { mode, stats, per_preset } => {
                    self.clean_busy = false;
                    self.preset_stats = per_preset;
                    let action = match mode {
                        CleanMode::DryRun => "Найдено (Dry Run)",
                        CleanMode::Clean => "Очищено",
                    };
                    self.last_clean_msg = format!(
                        "{}: {} файлов ({}), пропущено занятых: {}",
                        action,
                        stats.files,
                        format_bytes(stats.bytes),
                        stats.skipped
                    );
                    logger::log_action("CLEANER", &self.last_clean_msg);
                }
                BgMsg::HeavyScanDone(items) => {
                    self.heavy_busy = false;
                    logger::log_action("CLEANER", &format!("Скан Топ-20 тяжёлых файлов завершён: найдено {}", items.len()));
                    self.heavy_items = items;
                }
                BgMsg::BenchCpuDone { single, multi, speedup } => {
                    self.bench_busy = false;
                    logger::log_action("BENCH", &format!("CPU: single={}ms multi={}ms speedup={:.2}x", single, multi, speedup));
                    self.benchmarks.cpu_single_ms = Some(single);
                    self.benchmarks.cpu_multi_ms = Some(multi);
                    self.benchmarks.cpu_speedup = Some(speedup);
                }
                BgMsg::BenchRamDone { mb_s, ok } => {
                    self.bench_busy = false;
                    logger::log_action("BENCH", &format!("RAM: {:.1} MB/s integrity_ok={}", mb_s, ok));
                    self.benchmarks.ram_mb_s = Some(mb_s);
                    self.benchmarks.ram_integrity_ok = Some(ok);
                }
                BgMsg::BenchSsdDone { write_mb_s, read_mb_s } => {
                    self.bench_busy = false;
                    logger::log_action("BENCH", &format!("SSD: write={:.1} MB/s read={:.1} MB/s", write_mb_s, read_mb_s));
                    self.benchmarks.ssd_write_mb_s = Some(write_mb_s);
                    self.benchmarks.ssd_read_mb_s = Some(read_mb_s);
                }
                BgMsg::BenchJitterDone(jit) => {
                    self.bench_busy = false;
                    logger::log_action(
                        "BENCH",
                        &format!(
                            "Джиттер планировщика: avg={:.1}us p95={:.1}us max={:.1}us",
                            jit.avg_overshoot_us, jit.p95_overshoot_us, jit.max_overshoot_us
                        ),
                    );
                    self.benchmarks.scheduler_jitter = Some(jit);
                }
                BgMsg::LiveGpuThermal(s) => {
                    self.live_gpu_in_flight = false;
                    if let Some(t) = s.cpu_temp_c {
                        self.live_cpu_temp_c = Some(t);
                    }
                    if let Some(gl) = s.gpu_load_pct {
                        if self.live_gpu_load_hist.len() >= 60 {
                            self.live_gpu_load_hist.pop_front();
                        }
                        self.live_gpu_load_hist.push_back(gl);
                    }
                    if let Some(gt) = s.gpu_temp_c {
                        if self.live_gpu_temp_hist.len() >= 60 {
                            self.live_gpu_temp_hist.pop_front();
                        }
                        self.live_gpu_temp_hist.push_back(gt.clamp(0.0, 100.0));
                    }
                    if let (Some(used), Some(tot)) = (s.vram_used_mb, s.vram_total_mb) {
                        let pct = ((used / tot) * 100.0).clamp(0.0, 100.0);
                        if self.live_vram_hist.len() >= 60 {
                            self.live_vram_hist.pop_front();
                        }
                        self.live_vram_hist.push_back((pct * 10.0).round() / 10.0);
                    }
                    self.live_gpu_sample = s;
                }
                BgMsg::PingDone(p) => {
                    self.net_ping_busy = false;
                    logger::log_action("NET", &format!("Пинг-тест завершён: {}", p.verdict));
                    self.net_ping = Some(p);
                }
                BgMsg::NetDumpDone(d) => {
                    self.net_dump_busy = false;
                    logger::log_action(
                        "NET",
                        &format!(
                            "Снят полный дамп сетевых адаптеров ({} байт, предупреждений VPN: {})",
                            d.full_text.len(),
                            d.warnings.len()
                        ),
                    );
                    self.net_dump = Some(d);
                }
                BgMsg::WinEventsDone(evs) => {
                    self.win_events_busy = false;
                    logger::log_action("LOGS", &format!("Загружен журнал событий Windows: {} записей", evs.len()));
                    self.win_events = evs;
                    if self.show_ai_modal {
                        self.refresh_ai_preview();
                    }
                }
                BgMsg::ProcServicesDone { pid, services } => {
                    if self.proc_props_pid == Some(pid) {
                        self.proc_prop_services = services;
                    }
                }
                BgMsg::ProcHashDone { exe_path, info } => {
                    self.proc_hash_cache.insert(exe_path, info);
                }
                BgMsg::PrivateHwDone(inv) => {
                    self.priv_hw_busy = false;
                    self.priv_hw = Some(inv);
                }
                BgMsg::FileCheckDone(res) => match res {
                    Ok(r) => {
                        logger::log_action("SECURITY", &format!("Проверка файла '{}': SHA256={} | {}", r.file_name, r.sha256, r.signature_status));
                        self.file_check = Some(r);
                        self.file_check_err = None;
                    }
                    Err(e) => {
                        logger::log_error("SECURITY", &format!("Ошибка проверки файла: {}", e));
                        self.file_check_err = Some(e);
                    }
                },
                BgMsg::WarningVtDone { idx, verdict } => {
                    logger::log_action("VIRUSTOTAL", &format!("Результат VT для предупреждения #{}: {}", idx, verdict));
                    self.warning_vt_results.insert(idx, verdict);
                }
                BgMsg::Toast(t) => {
                    self.tool_status_msg = t.clone();
                    self.set_toast(t);
                }
            }
        }

        while let Ok(line) = self.rec_rx.try_recv() {
            logger::log_action("RECOVERY", &line);
            self.recovery_log.push(line);
        }
    }

    fn maybe_poll_live_metrics(&mut self) {
        if self.active_tab == MainTab::Diagnostics
            && self.live_graphs_enabled
            && self.live_last_sample.elapsed() >= Duration::from_millis(1000)
        {
            let dt = self.live_last_sample.elapsed().as_secs_f64().max(0.2);
            self.live_sys.refresh_cpu_all();
            self.live_sys.refresh_memory();
            self.live_nets.refresh(false);

            let cpu = self.live_sys.global_cpu_usage().clamp(0.0, 100.0);
            self.live_cpu_mhz = self.live_sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);
            let tot = self.live_sys.total_memory() as f64;
            let used = self.live_sys.used_memory() as f64;
            let ram_pct = if tot > 0.0 { ((used / tot) * 100.0).clamp(0.0, 100.0) as f32 } else { 0.0 };

            if tot > 0.0 {
                self.diag.ram_total_gb = (tot / 1_073_741_824.0 * 10.0).round() / 10.0;
                self.diag.ram_used_gb = (used / 1_073_741_824.0 * 10.0).round() / 10.0;
            }
            self.live_cpu_pct = (cpu * 10.0).round() / 10.0;

            let mut bytes_delta: u64 = 0;
            for (_name, data) in &self.live_nets {
                bytes_delta = bytes_delta
                    .saturating_add(data.received())
                    .saturating_add(data.transmitted());
            }
            self.live_net_kbps = (bytes_delta as f64 / 1024.0) / dt;

            let net_norm = ((self.live_net_kbps / 12800.0) * 100.0).clamp(0.0, 100.0) as f32;

            if self.live_cpu_hist.len() >= 60 {
                self.live_cpu_hist.pop_front();
            }
            self.live_cpu_hist.push_back(self.live_cpu_pct);

            if self.live_ram_hist.len() >= 60 {
                self.live_ram_hist.pop_front();
            }
            self.live_ram_hist.push_back((ram_pct * 10.0).round() / 10.0);

            if self.live_net_hist.len() >= 60 {
                self.live_net_hist.pop_front();
            }
            self.live_net_hist.push_back(net_norm);

            self.live_tick_count = self.live_tick_count.wrapping_add(1);
            if !self.live_gpu_in_flight {
                self.live_gpu_in_flight = true;
                let probe_cpu = self.live_tick_count % 6 == 1;
                let tx = self.bg_tx.clone();
                thread::spawn(move || {
                    let _ = tx.send(BgMsg::LiveGpuThermal(sample_gpu_and_thermal(probe_cpu)));
                });
            }

            self.live_last_sample = Instant::now();
        }
    }

    fn maybe_poll_network(&mut self) {
        if self.active_tab == MainTab::Network
            && self.net_auto_refresh
            && self.net_last_poll.elapsed() >= Duration::from_millis(500)
        {
            self.refresh_network_now();
        }
    }

    fn refresh_network_now(&mut self) {
        let rows = snapshot_sockets();
        let (next_keys, new_events) = diff_socket_events(&self.net_prev_keys, &rows);
        if !self.net_prev_keys.is_empty() {
            for ev in new_events {
                if self.net_events.len() >= 200 {
                    self.net_events.pop_back();
                }
                self.net_events.push_front(ev);
            }
        }
        self.net_prev_keys = next_keys;
        self.net_sockets = rows;
        self.net_last_poll = Instant::now();
    }

    fn tab_meta(&self, tab: MainTab) -> (char, &'static str, &'static str) {
        let lang = self.settings.lang;
        match tab {
            MainTab::Diagnostics => (
                icons::DIAG,
                tr(lang, "Диагностика", "Diagnostics"),
                tr(
                    lang,
                    "Железо, микрокод, S.M.A.R.T., игровая готовность и бенчмарки",
                    "Hardware, microcode, S.M.A.R.T., gaming readiness and benchmarks",
                ),
            ),
            MainTab::Cleaner => (
                icons::CLEAN,
                tr(lang, "Очистка", "Cleaner"),
                tr(
                    lang,
                    "Кэш системы и программ, тяжёлые и заблокированные файлы",
                    "System & app cache, heavy and locked files",
                ),
            ),
            MainTab::Recovery => (
                icons::REPAIR,
                tr(lang, "Восстановление", "Recovery"),
                tr(
                    lang,
                    "Точки восстановления, SFC, DISM и CHKDSK",
                    "Restore points, SFC, DISM and CHKDSK",
                ),
            ),
            MainTab::LogsCrash => (
                icons::LOGS,
                tr(lang, "Логи и краши", "Logs & Crashes"),
                tr(
                    lang,
                    "Парсер логов, синие экраны (Minidump) и отчёты WER",
                    "Log parser, BSOD minidumps and WER reports",
                ),
            ),
            MainTab::Security => (
                icons::SHIELD,
                tr(lang, "Безопасность", "Security"),
                tr(
                    lang,
                    "Защита ОС, автозагрузка, hosts и проверка угроз",
                    "OS protection, startup, hosts and threat checks",
                ),
            ),
            MainTab::Network => (
                icons::GLOBE,
                tr(lang, "Сеть", "Network"),
                tr(
                    lang,
                    "Активные соединения процессов, пинг, джиттер и DNS",
                    "Live process connections, ping, jitter and DNS",
                ),
            ),
            MainTab::Processes => (
                icons::PROCESS,
                tr(lang, "Процессы", "Processes"),
                tr(
                    lang,
                    "Диспетчер задач (CPU / RAM), заморозка, приоритет и VirusTotal",
                    "Task manager (CPU / RAM), suspend, priority and VirusTotal",
                ),
            ),
            MainTab::PrivateHardware => (
                icons::SHIELD,
                tr(lang, "Железо (Private)", "Hardware (Private)"),
                tr(
                    lang,
                    "Глубокая аппаратная инвентаризация с серийниками (Local-Only, никогда не уходит в отчёты)",
                    "Deep local-only hardware inventory with serial numbers (never exported to AI/HTML/JSON)",
                ),
            ),
        }
    }

    fn apply_visual_settings(&mut self, ctx: &egui::Context) {
        let dark = self.settings.theme == ThemeMode::Dark;
        set_accent_preset(self.settings.accent);
        ctx.send_viewport_cmd(egui::ViewportCommand::Decorations(!self.settings.custom_titlebar));

        self.pending_frame_sync = 4;
        if let Some(h) = self.hwnd {
            sync_frameless_window_style(h, self.settings.custom_titlebar);
        }
        self.backdrop_ok = match self.hwnd {
            Some(h) => set_window_backdrop(h, self.settings.liquid_glass, dark),
            None => false,
        };
        set_backdrop_ok(self.settings.liquid_glass && self.backdrop_ok);
        set_glass_strength(self.settings.glass_strength);
        apply_theme(ctx, self.settings.theme, self.settings.liquid_glass);
        logger::log_action(
            "UI",
            &format!(
                "Оформление: тема={:?}, акцент={:?}, custom_titlebar={}, liquid_glass={}, размытие={}",
                self.settings.theme,
                self.settings.accent,
                self.settings.custom_titlebar,
                self.settings.liquid_glass,
                self.backdrop_ok
            ),
        );
    }

    fn render_custom_titlebar(&mut self, ctx: &egui::Context) {
        if !self.settings.custom_titlebar {
            return;
        }
        let p = palette();
        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

        if !is_max {
            let screen = ctx.input(|i| i.viewport_rect());
            let b = 5.0_f32;
            let zones = [
                (egui::Rect::from_min_max(screen.min, egui::pos2(screen.min.x + b, screen.min.y + b)), egui::ResizeDirection::NorthWest),
                (egui::Rect::from_min_max(egui::pos2(screen.max.x - b, screen.min.y), egui::pos2(screen.max.x, screen.min.y + b)), egui::ResizeDirection::NorthEast),
                (egui::Rect::from_min_max(egui::pos2(screen.min.x, screen.max.y - b), egui::pos2(screen.min.x + b, screen.max.y)), egui::ResizeDirection::SouthWest),
                (egui::Rect::from_min_max(egui::pos2(screen.max.x - b, screen.max.y - b), screen.max), egui::ResizeDirection::SouthEast),
                (egui::Rect::from_min_max(egui::pos2(screen.min.x + b, screen.min.y), egui::pos2(screen.max.x - b, screen.min.y + b)), egui::ResizeDirection::North),
                (egui::Rect::from_min_max(egui::pos2(screen.min.x + b, screen.max.y - b), egui::pos2(screen.max.x - b, screen.max.y)), egui::ResizeDirection::South),
                (egui::Rect::from_min_max(egui::pos2(screen.min.x, screen.min.y + b), egui::pos2(screen.min.x + b, screen.max.y - b)), egui::ResizeDirection::West),
                (egui::Rect::from_min_max(egui::pos2(screen.max.x - b, screen.min.y + b), egui::pos2(screen.max.x, screen.max.y - b)), egui::ResizeDirection::East),
            ];
            let ptr = ctx.input(|i| i.pointer.hover_pos());
            let pressed = ctx.input(|i| i.pointer.primary_pressed());
            if let Some(pos) = ptr {
                for (zr, dir) in zones {
                    if zr.contains(pos) {
                        let cur = match dir {
                            egui::ResizeDirection::North | egui::ResizeDirection::South => egui::CursorIcon::ResizeVertical,
                            egui::ResizeDirection::East | egui::ResizeDirection::West => egui::CursorIcon::ResizeHorizontal,
                            egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => egui::CursorIcon::ResizeNwSe,
                            egui::ResizeDirection::NorthEast | egui::ResizeDirection::SouthWest => egui::CursorIcon::ResizeNeSw,
                        };
                        ctx.set_cursor_icon(cur);
                        if pressed {
                            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
                        }
                        break;
                    }
                }
            }
        }

        egui::TopBottomPanel::top("custom_window_bar")
            .exact_height(34.0)
            .show_separator_line(false)
            .frame(Frame::NONE.fill(p.sidebar).inner_margin(Margin { left: 14, right: 6, top: 0, bottom: 0 }))
            .show(ctx, |ui| {
                let bar_rect = ui.max_rect();
                let drag_rect = egui::Rect::from_min_max(bar_rect.min, egui::pos2(bar_rect.max.x - 138.0, bar_rect.max.y));
                let drag_resp = ui.interact(drag_rect, ui.id().with("win_drag_zone"), egui::Sense::click_and_drag());
                if drag_resp.double_clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
                } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                ui.horizontal(|ui| {
                    ui.set_height(34.0);

                    let (ir, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                    let ip = ui.painter();
                    ip.rect_filled(ir, CornerRadius::same(5), p.accent);
                    let cy = ir.center().y;
                    let lx = ir.left() + 2.5;
                    let w = ir.width() - 5.0;
                    ip.add(egui::Shape::line(
                        vec![
                            egui::pos2(lx, cy),
                            egui::pos2(lx + w * 0.28, cy),
                            egui::pos2(lx + w * 0.44, cy - 4.5),
                            egui::pos2(lx + w * 0.60, cy + 4.0),
                            egui::pos2(lx + w * 0.76, cy),
                            egui::pos2(lx + w, cy),
                        ],
                        Stroke::new(1.5_f32, Color32::WHITE),
                    ));
                    ui.label(RichText::new("SysPulse").size(12.5).strong().color(p.text));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;

                        let close_glyph = ic(icons::CHROME_CLOSE);
                        let close_lbl = if close_glyph.is_empty() { "✕".to_string() } else { close_glyph };
                        let (c_rect, c_resp) = ui.allocate_exact_size(egui::vec2(40.0, 28.0), egui::Sense::click());
                        if c_resp.hovered() {
                            ui.painter().rect_filled(c_rect, CornerRadius::same(7), Color32::from_rgb(239, 68, 68));
                        }
                        ui.painter().text(
                            c_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            close_lbl,
                            FontId::proportional(12.0),
                            if c_resp.hovered() { Color32::WHITE } else { p.text_dim },
                        );
                        if c_resp.clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }

                        let max_glyph = ic(if is_max { icons::CHROME_RESTORE } else { icons::CHROME_MAX });
                        let max_lbl = if max_glyph.is_empty() { "□".to_string() } else { max_glyph };
                        let (m_rect, m_resp) = ui.allocate_exact_size(egui::vec2(40.0, 28.0), egui::Sense::click());
                        if m_resp.hovered() {
                            ui.painter().rect_filled(m_rect, CornerRadius::same(7), p.surface_hi);
                        }
                        ui.painter().text(
                            m_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            max_lbl,
                            FontId::proportional(11.5),
                            if m_resp.hovered() { p.text } else { p.text_dim },
                        );
                        if m_resp.clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
                        }

                        let min_glyph = ic(icons::CHROME_MIN);
                        let min_lbl = if min_glyph.is_empty() { "—".to_string() } else { min_glyph };
                        let (n_rect, n_resp) = ui.allocate_exact_size(egui::vec2(40.0, 28.0), egui::Sense::click());
                        if n_resp.hovered() {
                            ui.painter().rect_filled(n_rect, CornerRadius::same(7), p.surface_hi);
                        }
                        ui.painter().text(
                            n_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            min_lbl,
                            FontId::proportional(11.5),
                            if n_resp.hovered() { p.text } else { p.text_dim },
                        );
                        if n_resp.clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                    });
                });
            });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        let lang = self.settings.lang;
        let p = palette();
        let panel_resp = egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(244.0)
            .show_separator_line(false)
            .frame(
                Frame::NONE
                    .fill(p.sidebar)
                    .inner_margin(Margin { left: 16, right: 16, top: 18, bottom: 14 }),
            )
            .show(ctx, |ui| {

                draw_brand_header(
                    ui,
                    self.settings_svc.is_portable,
                    tr(lang, "Системный центр Windows", "Windows System Suite"),
                );

                ui.add_space(12.0);
                self.render_health_card(ui);
                ui.add_space(12.0);

                ui.label(RichText::new(tr(lang, "РАЗДЕЛЫ", "SECTIONS")).size(11.0).strong().color(p.text_dim));
                ui.add_space(4.0);

                let bottom_reserved = 88.0_f32;
                let sections_max_h = (ui.available_height() - bottom_reserved).max(80.0);

                ScrollArea::vertical()
                    .id_salt("sidebar_sections_scroll")
                    .max_height(sections_max_h)
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .show(ui, |ui| {
                        let content_top_y = ui.cursor().min.y;

                        let pill_bg_idx = ui.painter().add(egui::Shape::Noop);
                        let pill_bar_idx = ui.painter().add(egui::Shape::Noop);
                        let mut active_rect: Option<egui::Rect> = None;

                        let mut draw_tab = |app: &mut Self, ui: &mut egui::Ui, tab: MainTab| {
                            let (glyph, title, _) = app.tab_meta(tab);
                            let is_active = app.active_tab == tab;
                            let resp = nav_item_animated(ui, glyph, title, is_active, false);
                            if is_active {
                                active_rect = Some(resp.rect);
                            }
                            if resp.clicked() && !is_active {
                                app.tab_fade_from = Some(app.active_tab);
                                app.active_tab = tab;
                                app.tab_switch_at = Some(Instant::now());
                                logger::log_action("NAV", &format!("Переход на вкладку {:?}", tab));
                                if tab == MainTab::Network {
                                    app.refresh_network_now();
                                } else if tab == MainTab::Processes {
                                    app.refresh_processes_now();
                                }
                            }
                        };

                        for tab in [
                            MainTab::Diagnostics,
                            MainTab::Processes,
                            MainTab::Cleaner,
                            MainTab::Recovery,
                            MainTab::LogsCrash,
                            MainTab::Security,
                            MainTab::Network,
                        ] {
                            draw_tab(self, ui, tab);
                        }

                        ui.add_space(6.0);
                        let desired = egui::vec2(ui.available_width(), 30.0);
                        let (g_rect, g_resp) = ui.allocate_exact_size(desired, egui::Sense::click());
                        let mut just_opened_other = false;
                        if g_resp.clicked() {
                            self.sidebar_grp_other = !self.sidebar_grp_other;
                            if self.sidebar_grp_other {
                                just_opened_other = true;
                            }
                        }
                        let t_raw = if animations_enabled() {
                            ui.ctx().animate_bool_with_time(
                                egui::Id::new("sidebar_grp_other"),
                                self.sidebar_grp_other,
                                0.26,
                            )
                        } else if self.sidebar_grp_other {
                            1.0
                        } else {
                            0.0
                        };
                        let t = 1.0 - (1.0 - t_raw).powi(3);

                        if ui.is_rect_visible(g_rect) {
                            let bg = if self.sidebar_grp_other {
                                Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 38)
                            } else if g_resp.hovered() {
                                p.surface_hi
                            } else {
                                Color32::TRANSPARENT
                            };
                            if bg != Color32::TRANSPARENT {
                                ui.painter().rect_filled(g_rect, CornerRadius::same(9), bg);
                            }
                            let arrow = if self.sidebar_grp_other { "▾" } else { "▸" };
                            let title = format!("{}  {}", arrow, tr(lang, "ПРОЧЕЕ", "MORE"));
                            let fg = if self.sidebar_grp_other || g_resp.hovered() { p.text } else { p.text_dim };
                            ui.painter().text(
                                egui::pos2(g_rect.left() + 11.0, g_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                title,
                                FontId::proportional(11.5),
                                fg,
                            );
                        }

                        if t > 0.01 {
                            let full_h = 72.0_f32;
                            let cur_h = full_h * t;
                            let start_pos = ui.cursor().min;
                            let clip = egui::Rect::from_min_size(
                                start_pos,
                                egui::vec2(ui.available_width(), cur_h),
                            );
                            ui.scope_builder(egui::UiBuilder::new().max_rect(clip), |ui| {
                                ui.set_clip_rect(clip.intersect(ui.clip_rect()));
                                ui.multiply_opacity(t);
                                ui.add_space(4.0);
                                let was_priv = self.active_tab == MainTab::PrivateHardware;
                                draw_tab(self, ui, MainTab::PrivateHardware);
                                if !was_priv && self.active_tab == MainTab::PrivateHardware && self.priv_hw.is_none() && !self.priv_hw_busy {
                                    self.trigger_private_hw_scan();
                                }
                                ui.add_space(2.0);
                                ui.indent(egui::Id::new("sidebar_other_indent"), |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(tr(
                                                lang,
                                                "Плагины и твики (скоро)",
                                                "Plugins & tweaks (soon)",
                                            ))
                                            .size(11.0)
                                            .color(p.text_dim),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                            ui.advance_cursor_after_rect(clip);
                            if just_opened_other || (self.sidebar_grp_other && t_raw < 0.999) {
                                ui.scroll_to_rect(clip, Some(egui::Align::BOTTOM));
                            }
                        } else if just_opened_other {
                            ui.scroll_to_rect(g_rect, Some(egui::Align::BOTTOM));
                        }

                        if let Some(target) = active_rect {
                            let rel_target_y = target.min.y - content_top_y;
                            let anim_rel_y = if animations_enabled() {
                                ctx.animate_value_with_time(
                                    egui::Id::new("syspulse_sidebar_pill_y"),
                                    rel_target_y,
                                    0.30,
                                )
                            } else {
                                rel_target_y
                            };
                            let pill_rect = egui::Rect::from_min_size(
                                egui::pos2(target.min.x, content_top_y + anim_rel_y),
                                target.size(),
                            );
                            let bar_rect = egui::Rect::from_min_size(
                                egui::pos2(pill_rect.left() + 3.0, pill_rect.center().y - 9.0),
                                egui::vec2(3.5, 18.0),
                            );
                            ui.painter().set(
                                pill_bg_idx,
                                egui::epaint::RectShape::filled(pill_rect, CornerRadius::same(10), p.accent_soft),
                            );
                            ui.painter().set(
                                pill_bar_idx,
                                egui::epaint::RectShape::filled(bar_rect, CornerRadius::same(2), p.accent),
                            );
                        }
                    });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    if nav_item(ui, icons::LINK, "GitHub ↗", false).clicked() {
                        logger::log_action("UI", &format!("Открыт GitHub: {}", self.settings.github_repo_url));
                        open_shell_target(&self.settings.github_repo_url);
                    }
                    if nav_item(ui, icons::SETTINGS, tr(lang, "Настройки", "Settings"), self.show_settings).clicked() {
                        self.show_settings = !self.show_settings;
                    }
                    ui.add_space(4.0);
                    ui.separator();
                });
            });

        let r = panel_resp.response.rect;
        ctx.layer_painter(egui::LayerId::background()).line_segment(
            [egui::pos2(r.right(), r.top() + 10.0), egui::pos2(r.right(), r.bottom() - 10.0)],
            Stroke::new(1.0_f32, p.border),
        );
    }

    fn render_health_card(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let p = palette();
        let (col_start, col_end, dot_col, word) = if self.health_score >= 85 {
            (
                p.accent,
                Color32::from_rgb(56, 232, 214),
                p.success,
                tr(lang, "Отлично • Система в норме", "Optimal • Systems Nominal"),
            )
        } else if self.health_score >= 60 {
            (
                p.warning,
                Color32::from_rgb(251, 146, 60),
                p.warning,
                tr(lang, "Внимание • Есть замечания", "Warning • Check Issues"),
            )
        } else {
            (
                p.danger,
                Color32::from_rgb(244, 63, 94),
                p.danger,
                tr(lang, "Критично • Нужна проверка", "Critical • Action Needed"),
            )
        };

        let resp = Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::symmetric(10, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(92.0, 92.0), egui::Sense::hover());
                    draw_gradient_ring(
                        ui.painter(),
                        rect.center(),
                        38.0,
                        7.5,
                        self.health_score as f32 / 100.0,
                        col_start,
                        col_end,
                        p.surface_hi,
                    );
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.center().y - 5.0),
                        egui::Align2::CENTER_CENTER,
                        format!("{}%", self.health_score),
                        FontId::proportional(22.0),
                        p.text,
                    );
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.center().y + 13.0),
                        egui::Align2::CENTER_CENTER,
                        tr(lang, "Здоровье", "PC Health"),
                        FontId::proportional(10.0),
                        p.text_dim,
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let (dr, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.2, dot_col);
                        let sub = if self.busy_refresh {
                            tr(lang, "Обновление...", "Refreshing...").to_string()
                        } else if self.health_reasons.is_empty() {
                            word.to_string()
                        } else {
                            format!("{}: {}", tr(lang, "Замечаний", "Issues"), self.health_reasons.len())
                        };
                        ui.label(RichText::new(sub).size(11.5).strong().color(dot_col));
                    });
                });
            })
            .response;

        resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
            ui.label(
                RichText::new(tr(lang, "Состояние системы (Светофор здоровья)", "System Health Breakdown"))
                    .strong()
                    .color(p.text),
            );
            ui.separator();
            if self.health_reasons.is_empty() {
                ui.colored_label(p.success, tr(lang, "Проблем не обнаружено — все показатели в норме!", "No issues detected!"));
            } else {
                for reason in &self.health_reasons {
                    ui.label(RichText::new(format!("• {}", reason)).color(p.text));
                }
            }
        });
    }

    fn render_top_nav_bar(&mut self, ctx: &egui::Context) {
        let lang = self.settings.lang;
        let p = palette();
        let (col_start, col_end, status_col, word) = if self.health_score >= 85 {
            (p.accent, Color32::from_rgb(56, 232, 214), p.success, tr(lang, "Отлично", "Healthy"))
        } else if self.health_score >= 60 {
            (p.warning, Color32::from_rgb(251, 146, 60), p.warning, tr(lang, "Внимание", "Warning"))
        } else {
            (p.danger, Color32::from_rgb(244, 63, 94), p.danger, tr(lang, "Критично", "Critical"))
        };

        egui::TopBottomPanel::top("top_nav_bar")
            .show_separator_line(true)
            .frame(
                Frame::NONE
                    .fill(p.sidebar)
                    .inner_margin(Margin { left: 22, right: 22, top: 10, bottom: 8 }),
            )
            .show(ctx, |ui| {

                ui.horizontal(|ui| {
                    draw_brand_header(
                        ui,
                        self.settings_svc.is_portable,
                        tr(lang, "Системный центр Windows", "Windows System Suite"),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let health_resp = Frame::NONE
                            .fill(p.surface)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(12, 6))
                            .show(ui, |ui| {

                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    let (rr, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::hover());
                                    draw_gradient_ring(
                                        ui.painter(),
                                        rr.center(),
                                        10.5,
                                        3.2,
                                        self.health_score as f32 / 100.0,
                                        col_start,
                                        col_end,
                                        p.surface_hi,
                                    );
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        ui.label(RichText::new(tr(lang, "Здоровье ПК", "PC Health")).size(10.5).color(p.text_dim));
                                        ui.label(
                                            RichText::new(format!("{}% • {}", self.health_score, word))
                                                .size(12.5)
                                                .strong()
                                                .color(status_col),
                                        );
                                    });
                                });
                            })
                            .response;
                        health_resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
                            ui.label(
                                RichText::new(tr(lang, "Состояние системы", "System Health Breakdown"))
                                    .strong()
                                    .color(p.text),
                            );
                            ui.separator();
                            if self.health_reasons.is_empty() {
                                ui.colored_label(p.success, tr(lang, "Проблем не обнаружено!", "No issues detected!"));
                            } else {
                                for reason in &self.health_reasons {
                                    ui.label(RichText::new(format!("• {}", reason)).color(p.text));
                                }
                            }
                        });
                    });
                });

                ui.add_space(8.0);

                let under_idx = ui.painter().add(egui::Shape::Noop);
                let mut active_tab_rect: Option<egui::Rect> = None;

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    for tab in [
                        MainTab::Diagnostics,
                        MainTab::Processes,
                        MainTab::Cleaner,
                        MainTab::Recovery,
                        MainTab::LogsCrash,
                        MainTab::Security,
                        MainTab::Network,
                    ] {
                        let (glyph, title, _) = self.tab_meta(tab);
                        let is_active = self.active_tab == tab;
                        let fill = if is_active { p.accent_soft } else { Color32::TRANSPARENT };
                        let fg = if is_active { p.text } else { p.text_dim };
                        let resp = ui.add(
                            egui::Button::new(
                                RichText::new(with_icon(glyph, title)).size(13.5).strong().color(fg),
                            )
                            .fill(fill)
                            .stroke(Stroke::new(
                                1.0_f32,
                                if is_active {
                                    Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 120)
                                } else {
                                    Color32::TRANSPARENT
                                },
                            ))
                            .corner_radius(CornerRadius::same(10)),
                        );
                        if is_active {
                            active_tab_rect = Some(resp.rect);
                        }
                        if resp.clicked() && !is_active {
                            self.tab_fade_from = Some(self.active_tab);
                            self.active_tab = tab;
                            self.tab_switch_at = Some(Instant::now());
                            logger::log_action("NAV", &format!("Переход на вкладку {:?}", tab));
                            if tab == MainTab::Network {
                                self.refresh_network_now();
                            } else if tab == MainTab::Processes {
                                self.refresh_processes_now();
                            }
                        }
                    }

                    ui.menu_button(
                        RichText::new(tr(lang, "Прочее ▾", "More ▾"))
                            .size(13.5)
                            .strong()
                            .color(if self.active_tab == MainTab::PrivateHardware { p.accent } else { p.text_dim }),
                        |ui| {
                            if ui
                                .button(with_icon(icons::SHIELD, tr(lang, "Железо (Private)", "Hardware (Private)")))
                                .clicked()
                            {
                                if self.active_tab != MainTab::PrivateHardware {
                                    self.tab_fade_from = Some(self.active_tab);
                                    self.active_tab = MainTab::PrivateHardware;
                                    self.tab_switch_at = Some(Instant::now());
                                }
                                if self.priv_hw.is_none() && !self.priv_hw_busy {
                                    self.trigger_private_hw_scan();
                                }
                                ui.close();
                            }
                        },
                    );

                    ui.separator();

                    let set_fill = if self.show_settings { p.accent_soft } else { Color32::TRANSPARENT };
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(with_icon(icons::SETTINGS, tr(lang, "Настройки", "Settings")))
                                    .size(13.5)
                                    .color(if self.show_settings { p.text } else { p.text_dim }),
                            )
                            .fill(set_fill)
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(10)),
                        )
                        .clicked()
                    {
                        self.show_settings = !self.show_settings;
                    }

                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(with_icon(icons::LINK, "GitHub ↗"))
                                    .size(13.5)
                                    .color(p.text_dim),
                            )
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(10)),
                        )
                        .clicked()
                    {
                        logger::log_action("UI", &format!("Открыт GitHub: {}", self.settings.github_repo_url));
                        open_shell_target(&self.settings.github_repo_url);
                    }
                });

                if let Some(target) = active_tab_rect {
                    let anim_x = if animations_enabled() {
                        ctx.animate_value_with_time(egui::Id::new("syspulse_topbar_x"), target.min.x, 0.28)
                    } else {
                        target.min.x
                    };
                    let anim_w = if animations_enabled() {
                        ctx.animate_value_with_time(egui::Id::new("syspulse_topbar_w"), target.width(), 0.28)
                    } else {
                        target.width()
                    };
                    let bar = egui::Rect::from_min_size(
                        egui::pos2(anim_x + 8.0, target.bottom() + 1.0),
                        egui::vec2((anim_w - 16.0).max(16.0), 2.5),
                    );
                    ui.painter().set(
                        under_idx,
                        egui::epaint::RectShape::filled(bar, CornerRadius::same(2), p.accent),
                    );
                }
            });
    }

    fn render_header(&mut self, ctx: &egui::Context) {
        let lang = self.settings.lang;
        let p = palette();
        let (_, title, subtitle) = self.tab_meta(self.active_tab);

        egui::TopBottomPanel::top("page_header")
            .show_separator_line(false)
            .frame(
                Frame::NONE
                    .fill(p.bg)
                    .inner_margin(Margin { left: 26, right: 26, top: 14, bottom: 10 }),
            )
            .show(ctx, |ui| {

                let wide = ui.available_width() >= 1020.0;
                let is_diag = self.active_tab == MainTab::Diagnostics;
                let live_on = self.live_graphs_enabled;

                let mut render_actions = |ui: &mut egui::Ui, rtl: bool| {
                    let draw_btns = |ui: &mut egui::Ui| {
                        if gradient_accent_button(ui, &with_icon(icons::ROBOT, tr(lang, "Отчёт для ИИ", "AI Report"))).clicked() {
                            logger::log_action("AI_EXPORT", "Открыто окно подготовки отчёта для ИИ");

                            if self.win_events.is_empty() && !self.win_events_busy {
                                self.win_events_busy = true;
                                let tx = self.bg_tx.clone();
                                thread::spawn(move || {
                                    let _ = tx.send(BgMsg::WinEventsDone(scan_windows_events(7)));
                                });
                            }
                            self.refresh_ai_preview();
                            self.show_ai_modal = true;
                        }

                        if ui
                            .button(with_icon(icons::HTML, tr(lang, "HTML-паспорт", "HTML Passport")))
                            .on_hover_text(tr(
                                lang,
                                "Сгенерировать автономный инженерный HTML-паспорт с SVG-инфографикой и открыть в браузере",
                                "Generate offline HTML engineering passport with SVG charts",
                            ))
                            .clicked()
                        {
                            let snap = self.build_current_snapshot();
                            if let Some(path) = save_html_passport(&self.settings_svc.snapshots_dir(), &snap, false) {
                                logger::log_action("HTML_REPORT", &format!("Сформирован HTML-паспорт: {}", path.display()));
                                open_shell_target(&path.display().to_string());
                                self.set_toast(format!("HTML-паспорт открыт: {}", path.display()));
                            }
                        }

                        if ui
                            .button(with_icon(icons::COPY, tr(lang, "Характеристики ПК", "PC Specs")))
                            .on_hover_text(tr(lang, "Скопировать характеристики ПК в буфер обмена", "Copy PC specs to clipboard"))
                            .clicked()
                        {
                            ctx.copy_text(format_pc_passport(&self.diag));
                            logger::log_action("UI", "Скопированы характеристики ПК в буфер обмена");
                            self.set_toast(tr(lang, "Характеристики ПК скопированы в буфер обмена!", "PC Specs copied!"));
                        }

                        let refresh_label = if self.busy_refresh {
                            tr(lang, "Обновление...", "Refreshing...").to_string()
                        } else {
                            with_icon(icons::REFRESH, tr(lang, "Обновить всё", "Refresh All"))
                        };
                        if ui.add_enabled(!self.busy_refresh, egui::Button::new(refresh_label)).clicked() {
                            self.trigger_global_refresh();
                        }

                        if self.is_admin {
                            ui.label(
                                RichText::new(with_icon(icons::ADMIN, tr(lang, "Администратор", "Administrator")))
                                    .size(13.0)
                                    .strong()
                                    .color(p.success),
                            );
                        } else if ui
                            .button(with_icon(icons::ADMIN, tr(lang, "От админа (UAC)", "Run as Admin")))
                            .on_hover_text(tr(lang, "Перезапустить с правами администратора (UAC)", "Restart elevated (UAC)"))
                            .clicked()
                        {
                            logger::log_action("UAC", "Запрошен перезапуск с правами администратора");
                            match restart_as_admin() {
                                Ok(_) => std::process::exit(0),
                                Err(e) => {
                                    logger::log_error("UAC", &e.to_string());
                                    self.set_toast(format!("UAC: {}", e));
                                }
                            }
                        }
                    };

                    if rtl {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), draw_btns);
                    } else {
                        ui.horizontal_wrapped(draw_btns);
                    }
                };

                if wide {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.label(RichText::new(title).size(24.0).strong().color(p.text));
                            ui.label(RichText::new(subtitle).size(13.0).color(p.text_dim));
                            if is_diag {
                                ui.add_space(2.0);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    status_pill(ui, "LIVE TELEMETRY", p.success, live_on);
                                    status_pill(ui, "RUST NATIVE", p.accent, false);
                                    status_pill(ui, "v1.1.0", p.text_dim, false);
                                });
                            }
                        });
                        render_actions(ui, true);
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.label(RichText::new(title).size(24.0).strong().color(p.text));
                        ui.label(RichText::new(subtitle).size(13.0).color(p.text_dim));
                        if is_diag {
                            ui.add_space(2.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                status_pill(ui, "LIVE TELEMETRY", p.success, live_on);
                                status_pill(ui, "RUST NATIVE", p.accent, false);
                                status_pill(ui, "v1.1.0", p.text_dim, false);
                            });
                        }
                        ui.add_space(6.0);
                        render_actions(ui, false);
                    });
                }
            });
    }

    fn toggle_demo_stand(&mut self, enable: bool) {
        if enable {
            match activate_demo_stand(&self.settings_svc.base_dir, &self.diag, &self.sec) {
                Ok(bundle) => {
                    self.demo_mode_active = true;
                    self.file_check = Some(bundle.file_check);
                    self.file_check_err = None;
                    self.log_summary = Some(bundle.crash_summary);
                    self.diff_lines = bundle.diff_lines;
                    if !self
                        .sec
                        .masquerade_alerts
                        .iter()
                        .any(|a| a.pid == bundle.demo_masquerade.pid)
                    {
                        self.sec.masquerade_alerts.push(bundle.demo_masquerade);
                    }
                    self.recalculate_health();
                    logger::log_action(
                        "DEMO_STAND",
                        &format!("Учебный демо-стенд активирован в {}", bundle.demo_dir.display()),
                    );
                    self.set_toast("Учебный демо-стенд активирован! Переключайтесь кнопками сверху для демонстрации.");
                }
                Err(e) => {
                    logger::log_error("DEMO_STAND", &e.to_string());
                    self.set_toast(format!("Ошибка запуска демо-стенда: {}", e));
                }
            }
        } else {
            self.demo_mode_active = false;
            cleanup_demo_stand(&self.settings_svc.base_dir);
            self.file_check = None;
            self.log_summary = None;
            self.diff_lines.clear();
            self.sec.masquerade_alerts.retain(|a| a.pid != 9420);
            self.trigger_global_refresh();
            logger::log_action("DEMO_STAND", "Учебный демо-стенд выключен, тестовые файлы удалены");
            self.set_toast("Демо-стенд выключен — возвращены реальные показатели ПК.");
        }
    }

    fn render_demo_banner(&mut self, ctx: &egui::Context) {
        if !self.demo_mode_active {
            return;
        }
        let lang = self.settings.lang;
        let p = palette();
        egui::TopBottomPanel::top("demo_stand_banner")
            .show_separator_line(false)
            .frame(Frame::NONE.fill(p.bg).inner_margin(Margin { left: 26, right: 26, top: 8, bottom: 2 }))
            .show(ctx, |ui| {
                Frame::NONE
                    .fill(p.accent_soft)
                    .stroke(Stroke::new(1.0_f32, p.accent))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(
                                RichText::new(tr(
                                    lang,
                                    "УЧЕБНЫЙ ДЕМО-СТЕНД АКТИВЕН:",
                                    "DEMO STAND ACTIVE:",
                                ))
                                .color(p.accent),
                            );
                            if ui.small_button(tr(lang, "1. Diff До / После", "1. Snapshot Diff")).clicked() {
                                self.active_tab = MainTab::Diagnostics;
                            }
                            if ui.small_button(tr(lang, "2. Краш WER (UTF-16)", "2. WER Crash")).clicked() {
                                self.active_tab = MainTab::LogsCrash;
                            }
                            if ui.small_button(tr(lang, "3. Энтропия Шеннона и Мимикрия", "3. Shannon PE & Masquerade")).clicked() {
                                self.active_tab = MainTab::Security;
                                self.sec_subtab = SecuritySubTab::ThreatsTools;
                            }
                            if ui.small_button(tr(lang, "Выключить стенд ✕", "Exit Demo ✕")).clicked() {
                                self.toggle_demo_stand(false);
                            }
                        });
                    });
            });
    }

    fn render_settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let lang = self.settings.lang;
        let p = palette();
        let mut open = true;
        let mut visuals_changed = false;

        let vp = ctx.content_rect();
        let max_win_w = (vp.width() - 40.0).max(320.0);
        let max_win_h = (vp.height() - 60.0).max(260.0);
        let target_w = max_win_w.min(540.0);
        let scroll_max_h = (max_win_h - 68.0).max(180.0);

        egui::Window::new(
            RichText::new(with_icon(icons::SETTINGS, tr(lang, "Настройки", "Settings")))
                .size(17.0)
                .strong()
                .color(p.text),
        )
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_width(target_w)
            .max_width(max_win_w)
            .max_height(max_win_h)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width((target_w - 28.0).max(280.0));
                ScrollArea::vertical()
                    .id_salt("settings_modal_scroll")
                    .max_height(scroll_max_h)
                    .auto_shrink([false, true])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| {

                ui.label(RichText::new(tr(lang, "ОФОРМЛЕНИЕ", "APPEARANCE")).size(11.0).strong().color(p.text_dim));
                ui.add_space(2.0);
                settings_row(ui, tr(lang, "Тема", "Theme"), None, |ui| {
                    if chip(ui, tr(lang, "Светлая", "Light"), self.settings.custom_theme.is_empty() && self.settings.theme == ThemeMode::Light).clicked() {
                        self.settings.theme = ThemeMode::Light;
                        self.settings.custom_theme.clear();
                        set_custom_theme(None);
                        visuals_changed = true;
                    }
                    if chip(ui, tr(lang, "Тёмная", "Dark"), self.settings.custom_theme.is_empty() && self.settings.theme == ThemeMode::Dark).clicked() {
                        self.settings.theme = ThemeMode::Dark;
                        self.settings.custom_theme.clear();
                        set_custom_theme(None);
                        visuals_changed = true;
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new(tr(lang, "Пресеты и пользовательские темы (themes/*.json)", "Presets & custom themes (themes/*.json)")).size(12.5).color(p.text_dim));
                ui.horizontal_wrapped(|ui| {
                    for (id, def) in builtin_theme_presets() {
                        let active = self.settings.custom_theme == id;
                        if chip(ui, &def.name, active).clicked() {
                            self.settings.custom_theme = id.to_string();
                            self.settings.theme = if def.is_dark { ThemeMode::Dark } else { ThemeMode::Light };
                            set_custom_theme(Some(def));
                            visuals_changed = true;
                        }
                    }
                    let custom_snapshot = self.custom_themes_list.clone();
                    for (fname, def) in custom_snapshot {
                        let active = self.settings.custom_theme == fname;
                        if chip(ui, &def.name, active).clicked() {
                            self.settings.custom_theme = fname;
                            self.settings.theme = if def.is_dark { ThemeMode::Dark } else { ThemeMode::Light };
                            set_custom_theme(Some(def));
                            visuals_changed = true;
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(tr(lang, "Создать шаблон темы (.json)", "Create theme template (.json)")).clicked() {
                        let dir = self.settings_svc.themes_dir();
                        if let Some(path) = write_example_theme(&dir) {
                            self.custom_themes_list = load_custom_themes(&dir);
                            self.set_toast(format!("Шаблон темы создан: {}", path.display()));
                        }
                    }
                    if ui.small_button(tr(lang, "Открыть папку тем", "Open themes folder")).clicked() {
                        let dir = self.settings_svc.themes_dir();
                        open_shell_target(&dir.display().to_string());
                    }
                    if ui.small_button(tr(lang, "↻ Обновить темы", "↻ Reload themes")).clicked() {
                        let dir = self.settings_svc.themes_dir();
                        self.custom_themes_list = load_custom_themes(&dir);
                        let active = resolve_custom_theme(&self.settings.custom_theme, &dir);
                        set_custom_theme(active);
                        visuals_changed = true;
                    }
                });
                settings_row(
                    ui,
                    tr(lang, "Акцентный цвет", "Accent color"),
                    Some(tr(lang, "Цвет кнопок, индикаторов и логотипа", "Buttons, gauges and brand accent")),
                    |ui| {
                        for (preset, name_ru, name_en) in [
                            (AccentPreset::Crimson, "Алый", "Crimson"),
                            (AccentPreset::Amber, "Янтарь", "Amber"),
                            (AccentPreset::Cyan, "Кибер-голубой", "Cyber Cyan"),
                            (AccentPreset::Emerald, "Изумруд", "Emerald"),
                            (AccentPreset::Indigo, "Индиго", "Indigo"),
                        ] {
                            let lbl = tr(lang, name_ru, name_en);
                            if accent_swatch(ui, preset, lbl, self.settings.accent == preset).clicked() {
                                self.settings.accent = preset;
                                visuals_changed = true;
                            }
                        }
                    },
                );
                settings_row(
                    ui,
                    "Liquid Glass",
                    Some(tr(
                        lang,
                        "Полупрозрачные стеклянные панели с системным размытием фона Windows 11",
                        "Translucent glass panels with Windows 11 Acrylic backdrop blur",
                    )),
                    |ui| {
                        if toggle_switch(ui, &mut self.settings.liquid_glass).changed() {
                            visuals_changed = true;
                        }
                    },
                );
                if self.settings.liquid_glass {
                    let mut pct = (self.settings.glass_strength * 100.0).round() as i32;
                    settings_row(
                        ui,
                        tr(lang, "Сила Liquid Glass", "Liquid Glass Strength"),
                        Some(tr(
                            lang,
                            "Степень прозрачности стеклянных панелей (от плотного матового до лёгкого стекла)",
                            "Glass panel translucency intensity (from frosted to ultra-clear)",
                        )),
                        |ui| {
                            if ui
                                .add(egui::Slider::new(&mut pct, 15..=100).suffix("%"))
                                .changed()
                            {
                                self.settings.glass_strength = pct as f32 / 100.0;
                                set_glass_strength(self.settings.glass_strength);
                                visuals_changed = true;
                            }
                        },
                    );
                }
                settings_row(
                    ui,
                    tr(lang, "Кастомная шапка окна", "Custom window bar"),
                    Some(tr(
                        lang,
                        "Скрыть стандартную рамку Windows и включить встроенную стеклянную шапку",
                        "Hide native OS frame and use integrated custom window bar",
                    )),
                    |ui| {
                        if toggle_switch(ui, &mut self.settings.custom_titlebar).changed() {
                            visuals_changed = true;
                        }
                    },
                );
                settings_row(
                    ui,
                    tr(lang, "Компоновка меню", "Navigation layout"),
                    Some(tr(
                        lang,
                        "Классическое боковое меню (Bento) или верхняя панель + 3-колоночный дашборд",
                        "Classic sidebar (Bento) or top navigation bar + 3-column dashboard",
                    )),
                    |ui| {
                        if chip(ui, tr(lang, "Верхняя панель", "Top bar"), self.settings.nav_layout == NavLayout::TopBar).clicked() {
                            self.settings.nav_layout = NavLayout::TopBar;
                            self.settings_svc.save(&self.settings);
                        }
                        if chip(ui, tr(lang, "Боковое меню", "Sidebar"), self.settings.nav_layout == NavLayout::Sidebar).clicked() {
                            self.settings.nav_layout = NavLayout::Sidebar;
                            self.settings_svc.save(&self.settings);
                        }
                    },
                );
                settings_row(
                    ui,
                    tr(lang, "Фоновая сетка", "Background grid"),
                    Some(tr(
                        lang,
                        "Тонкая инженерная сетка на фоне рабочей области",
                        "Subtle engineering grid on the main workspace background",
                    )),
                    |ui| {
                        if toggle_switch(ui, &mut self.settings.bg_grid).changed() {
                            self.settings_svc.save(&self.settings);
                        }
                    },
                );
                settings_row(
                    ui,
                    tr(lang, "Плавные анимации", "Smooth animations"),
                    Some(tr(
                        lang,
                        "Перетекающий индикатор, плавная смена вкладок, окон и кнопок (отключите на слабом ПК)",
                        "Smooth tab fades, sliding indicator, and modal transitions (disable on low-end PCs)",
                    )),
                    |ui| {
                        if toggle_switch(ui, &mut self.settings.animations_enabled).changed() {
                            set_animations_enabled(self.settings.animations_enabled);
                            self.settings.animations_prompted = true;
                            self.settings_svc.save(&self.settings);
                        }
                    },
                );
                if self.settings.liquid_glass && self.hwnd.is_some() && !self.backdrop_ok {
                    ui.label(
                        RichText::new(with_icon(
                            icons::WARN,
                            tr(
                                lang,
                                "Системное размытие недоступно в этой сборке Windows — включено матовое стекло.",
                                "System blur is unavailable on this Windows build — using frosted glass fallback.",
                            ),
                        ))
                        .size(12.0)
                        .color(p.warning),
                    );
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);

                settings_row(ui, tr(lang, "Язык интерфейса", "Language"), None, |ui| {
                    if chip(ui, "English", self.settings.lang == Lang::En).clicked() {
                        self.settings.lang = Lang::En;
                        self.settings_svc.save(&self.settings);
                    }
                    if chip(ui, "Русский", self.settings.lang == Lang::Ru).clicked() {
                        self.settings.lang = Lang::Ru;
                        self.settings_svc.save(&self.settings);
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);

                ui.label(RichText::new(tr(lang, "МАСШТАБ ИНТЕРФЕЙСА", "INTERFACE SCALE")).size(11.0).strong().color(p.text_dim));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for preset_pct in [50_i32, 75, 100, 125, 150, 175, 200] {
                        let scale_val = preset_pct as f32 / 100.0;
                        let is_cur = (self.settings.ui_scale - scale_val).abs() < 0.01;
                        if chip(ui, &format!("{}%", preset_pct), is_cur).clicked() {
                            self.settings.ui_scale = scale_val;
                            ctx.set_zoom_factor(scale_val);
                            self.settings_svc.save(&self.settings);
                            logger::log_action("UI", &format!("Установлен масштаб {}%", preset_pct));
                        }
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);

                let mut demo_flag = self.demo_mode_active;
                settings_row(
                    ui,
                    tr(lang, "Учебный демо-стенд (для защиты)", "Commission Demo Stand"),
                    Some(tr(
                        lang,
                        "Создаёт безвредные тестовые PE/WER/JSON образцы для живой демонстрации алгоритмов жюри",
                        "Loads safe synthetic PE/WER/JSON artifacts to showcase algorithms live",
                    )),
                    |ui| {
                        if toggle_switch(ui, &mut demo_flag).changed() {
                            self.toggle_demo_stand(demo_flag);
                        }
                    },
                );
                    });
            });

        if visuals_changed {
            self.settings_svc.save(&self.settings);
            self.apply_visual_settings(ctx);
        }
        self.show_settings = open;
    }

    fn render_cleaner_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Очистка системного и прикладного кэша", "System & App Cache Cleaner"));
                help_badge(ui, lang, "Dry Run");
            });
            ui.add_space(6.0);

            for preset in &self.presets {
                let mut checked = self.settings.selected_preset_ids.iter().any(|id| id == preset.id);
                let label = if lang == Lang::Ru { preset.name_ru } else { preset.name_en };
                let suffix = if preset.requires_admin { " [Admin]" } else { "" };
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut checked, format!("{} — {}{}", preset.category_ru, label, suffix)).changed() {
                        if checked {
                            self.settings.selected_preset_ids.push(preset.id.to_string());
                        } else {
                            self.settings.selected_preset_ids.retain(|id| id != preset.id);
                        }
                        self.settings_svc.save(&self.settings);
                    }
                    if let Some(st) = self.preset_stats.get(preset.id) {
                        let p = palette();
                        let (txt, col) = if st.bytes > 0 {
                            (format!("{} ({} файлов)", format_bytes(st.bytes), st.files), p.accent)
                        } else {
                            ("0 Б (чисто)".into(), p.text_dim)
                        };
                        ui.label(RichText::new(txt).size(13.5).strong().color(col));
                    }
                });
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(tr(lang, "Игнорировать файлы новее (часов):", "Ignore files newer than (hours):"));
                if ui.add(egui::DragValue::new(&mut self.settings.min_age_hours).range(0..=720)).changed() {
                    self.settings_svc.save(&self.settings);
                }
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(!self.clean_busy, egui::Button::new(tr(lang, "Анализ (Dry Run)", "Analyze (Dry Run)"))).clicked() {
                    self.start_clean(CleanMode::DryRun);
                }
                if ui.add_enabled(!self.clean_busy, accent_button(tr(lang, "Очистить выбранное", "Clean Selected"))).clicked() {
                    self.start_clean(CleanMode::Clean);
                }
                if self.clean_busy && ui.button(tr(lang, "Отмена", "Cancel")).clicked() {
                    self.clean_cancel.store(true, Ordering::Relaxed);
                }
            });

            if !self.last_clean_msg.is_empty() {
                ui.add_space(6.0);
                ui.colored_label(palette().accent, &self.last_clean_msg);
            }
        });

        ui.add_space(10.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Топ-20 самых тяжёлых файлов профиля", "Top-20 Heaviest User Files"));
                if ui
                    .add_enabled(
                        !self.heavy_busy,
                        egui::Button::new(if self.heavy_busy {
                            tr(lang, "Сканирование...", "Scanning...")
                        } else {
                            tr(lang, "Найти Топ-20 файлов", "Scan Top-20 Files")
                        }),
                    )
                    .clicked()
                {
                    self.heavy_busy = true;
                    let tx = self.bg_tx.clone();
                    let root = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(r"C:\Users"));
                    thread::spawn(move || {
                        let items = scan_top_heavy_files(&root, 20);
                        let _ = tx.send(BgMsg::HeavyScanDone(items));
                    });
                }
            });

            if !self.heavy_items.is_empty() {
                ui.add_space(6.0);
                for item in &self.heavy_items {
                    ui.horizontal(|ui| {
                        ui.strong(format_bytes(item.bytes));
                        ui.label(item.path.display().to_string());
                        if ui.small_button(tr(lang, "Показать", "Reveal")).clicked() {
                            reveal_in_explorer(&item.path);
                        }
                    });
                }
            }
        });

        ui.add_space(10.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(tr(lang, "Кто блокирует файл? (Restart Manager)", "Who Locks This File?"));
                if ui.button(tr(lang, "Выбрать файл", "Pick File")).clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.check_file_lock(&path);
                    }
                }
                let ctx_btn = if self.ctx_menu_installed {
                    tr(lang, "Убрать из меню ПКМ Windows", "Remove from Right-Click Menu")
                } else {
                    tr(lang, "Добавить в меню ПКМ Windows", "Add to Right-Click Menu")
                };
                if ui.button(ctx_btn).clicked() {
                    match set_context_menu_installed(!self.ctx_menu_installed) {
                        Ok(msg) => {
                            self.ctx_menu_installed = is_context_menu_installed();
                            self.set_toast(msg);
                        }
                        Err(e) => self.set_toast(format!("Ошибка меню ПКМ: {}", e)),
                    }
                }
            });
            ui.small(tr(
                lang,
                "Совет: можно просто перетащить любой файл мышкой из Проводника прямо в это окно.",
                "Tip: drag and drop any file from Explorer directly into this window.",
            ));
            if !self.lock_check_result.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(Color32::from_rgb(56, 189, 248), &self.lock_check_result);
            }
        });
    }

    fn start_clean(&mut self, mode: CleanMode) {
        self.clean_busy = true;
        self.clean_cancel.store(false, Ordering::Relaxed);
        let selected: Vec<CleanPreset> = self
            .presets
            .iter()
            .filter(|p| self.settings.selected_preset_ids.iter().any(|id| id == p.id))
            .cloned()
            .collect();
        logger::log_action(
            "CLEANER",
            &format!(
                "Запуск {:?} | пресетов: {} | min_age_hours={}",
                mode,
                selected.len(),
                self.settings.min_age_hours
            ),
        );
        let min_age = self.settings.min_age_hours;
        let cancel = self.clean_cancel.clone();
        let tx = self.bg_tx.clone();

        thread::spawn(move || {
            let mut total = CleanStats::default();
            let mut per_preset = HashMap::new();
            for p in &selected {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let st = process_preset(p, mode, min_age, &cancel);
                total.files += st.files;
                total.bytes += st.bytes;
                total.skipped += st.skipped;
                per_preset.insert(p.id.to_string(), st);
            }
            let _ = tx.send(BgMsg::CleanDone { mode, stats: total, per_preset });
        });
    }

    fn compute_gaming_readiness_pct(&self) -> u8 {
        let mut score: i32 = 55;
        if self.diag.gaming.game_mode_enabled {
            score += 15;
        }
        if self.diag.gaming.hags_enabled {
            score += 12;
        }
        let plan_low = self.diag.gaming.power_plan.to_lowercase();
        if plan_low.contains("высок") || plan_low.contains("high") || plan_low.contains("ultimate") || plan_low.contains("максим") {
            score += 10;
        } else {
            score += 5;
        }
        if !self.diag.microcode.is_outdated {
            score += 8;
        }
        score.clamp(0, 100) as u8
    }

    fn is_smart_healthy(&self) -> bool {
        let s = self.diag.smart_summary.to_lowercase();
        !(s.contains("fail") || s.contains("ошиб") || s.contains("крит") || s.contains("degrad") || s.contains("bad"))
    }

    fn collect_system_insights(&self) -> Vec<String> {
        let lang = self.settings.lang;
        let mut out = Vec::new();
        if self.diag.microcode.is_outdated {
            out.push(tr(lang, "Требуется обновление микрокода BIOS", "BIOS microcode update recommended").to_string());
        } else {
            out.push(tr(lang, "Микрокод CPU актуален и защищён", "CPU microcode patched & up to date").to_string());
        }
        if self.diag.ram_total_gb > 0.0 {
            let pct = (self.diag.ram_used_gb / self.diag.ram_total_gb) * 100.0;
            out.push(format!(
                "{}: {:.1}% ({:.1} / {:.1} ГБ)",
                tr(lang, "Загрузка RAM", "Memory overhead"),
                pct,
                self.diag.ram_used_gb,
                self.diag.ram_total_gb
            ));
        }
        if self.diag.c_total_gb > 0.0 {
            out.push(format!(
                "{}: {:.1} ГБ {}",
                tr(lang, "Диск C", "Drive C"),
                self.diag.c_free_gb,
                tr(lang, "свободно", "free")
            ));
        }
        if self.diag.energy.ssd_trim_enabled {
            out.push(tr(lang, "SSD TRIM активен (защита NAND)", "SSD TRIM active (NAND protected)").to_string());
        } else {
            out.push(tr(lang, "Внимание: SSD TRIM отключён", "Warning: SSD TRIM disabled").to_string());
        }
        out
    }

    fn render_diag_hardware_bento(&mut self, ui: &mut egui::Ui, show_side_chip: bool, compact_vertical: bool) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();

        let ram_frac = if self.diag.ram_total_gb > 0.0 {
            (self.diag.ram_used_gb / self.diag.ram_total_gb) as f32
        } else {
            0.0
        };
        let c_used = (self.diag.c_total_gb - self.diag.c_free_gb).max(0.0);
        let c_frac = if self.diag.c_total_gb > 0.0 {
            (c_used / self.diag.c_total_gb) as f32
        } else {
            0.0
        };
        let c_col = if self.diag.c_total_gb > 0.0 && self.diag.c_free_gb < 15.0 { p.danger } else { p.success };
        let mc_color = if self.diag.microcode.is_outdated { p.danger } else { p.success };

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Архитектура железа и микрокод", "Hardware Architecture & Microcode"));
                help_badge(ui, lang, "Vmin Shift");
                if compact_vertical {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(72.0, 56.0), egui::Sense::hover());
                        draw_vector_chip_art(ui.painter(), r);
                    });
                }
            });
            ui.add_space(6.0);

            if compact_vertical {

                let rows: [(&str, String, Color32); 5] = [
                    (tr(lang, "Система (OS)", "OS"), self.diag.os_version.clone(), p.text),
                    ("CPU", self.diag.microcode.cpu_name.clone(), p.text),
                    (tr(lang, "Микрокод", "Microcode"), self.diag.microcode.message.clone(), mc_color),
                    (
                        tr(lang, "Материнская плата", "Motherboard"),
                        format!("{} (BIOS: {})", self.diag.motherboard, self.diag.bios_version),
                        p.text,
                    ),
                    (
                        "GPU",
                        format!("{} ({})", self.diag.gpu_name, self.diag.gpu_driver),
                        p.text,
                    ),
                ];
                for (k, v, vc) in rows {
                    bento_subcard_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(k).size(11.5).strong().color(p.text_dim));
                        ui.add(egui::Label::new(RichText::new(v).size(13.0).strong().color(vc)).wrap());
                    });
                    ui.add_space(4.0);
                }
                ui.add_space(4.0);
                metric_bar(
                    ui,
                    tr(lang, "Оперативная память (RAM)", "Memory (RAM)"),
                    &format!("{:.1} / {:.1} ГБ", self.diag.ram_used_gb, self.diag.ram_total_gb),
                    ram_frac,
                    p.accent,
                );
                ui.add_space(6.0);
                metric_bar(
                    ui,
                    tr(lang, "Системный диск C:", "System Drive C:"),
                    &format!(
                        "{}: {:.1} / {:.1} ГБ",
                        tr(lang, "свободно", "free"),
                        self.diag.c_free_gb,
                        self.diag.c_total_gb
                    ),
                    c_frac,
                    c_col,
                );
                return;
            }

            let total_w = ui.available_width();
            let chip_w = if show_side_chip { 205.0_f32 } else { 0.0 };
            let left_w = (total_w - chip_w - if show_side_chip { 14.0 } else { 0.0 }).max(320.0);

            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(left_w);

                        let cols_r1 = if left_w >= 620.0 { 3 } else { 1 };
                        if cols_r1 == 3 {
                            ui.columns(3, |cols| {
                                bento_subcard_frame().show(&mut cols[0], |ui| {
                                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(RichText::new(tr(lang, "ОС", "OS")).size(11.5).strong().color(p.accent));
                                        ui.add(egui::Label::new(RichText::new(&self.diag.os_version).size(13.0).strong().color(p.text)).wrap());
                                    });
                                });
                                bento_subcard_frame().show(&mut cols[1], |ui| {
                                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(RichText::new("CPU").size(11.5).strong().color(Color32::from_rgb(56, 189, 248)));
                                        ui.add(egui::Label::new(RichText::new(&self.diag.microcode.cpu_name).size(13.0).strong().color(p.text)).wrap());
                                    });
                                });
                                bento_subcard_frame().show(&mut cols[2], |ui| {
                                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(RichText::new(tr(lang, "Микрокод", "Microcode")).size(11.5).strong().color(mc_color));
                                        ui.add(egui::Label::new(RichText::new(&self.diag.microcode.message).size(12.5).strong().color(mc_color)).wrap());
                                    });
                                });
                            });
                        } else {
                            bento_subcard_frame().show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(RichText::new(format!("{}: {}", tr(lang, "ОС", "OS"), self.diag.os_version)).strong().color(p.text));
                                    ui.label(RichText::new(format!("CPU: {}", self.diag.microcode.cpu_name)).strong().color(p.text));
                                    ui.colored_label(mc_color, &self.diag.microcode.message);
                                });
                            });
                        }

                        ui.add_space(8.0);

                        ui.columns(2, |cols| {
                            bento_subcard_frame().show(&mut cols[0], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(RichText::new(tr(lang, "Материнская плата", "Motherboard")).size(11.5).strong().color(Color32::from_rgb(168, 85, 247)));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{}  (BIOS: {})", self.diag.motherboard, self.diag.bios_version))
                                                .size(13.0)
                                                .strong()
                                                .color(p.text),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                            bento_subcard_frame().show(&mut cols[1], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(RichText::new("GPU").size(11.5).strong().color(p.success));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{}  (драйвер: {})", self.diag.gpu_name, self.diag.gpu_driver))
                                                .size(13.0)
                                                .strong()
                                                .color(p.text),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                        });

                        ui.add_space(8.0);

                        ui.columns(2, |cols| {
                            bento_subcard_frame().show(&mut cols[0], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    metric_bar(
                                        ui,
                                        tr(lang, "Оперативная память (RAM)", "Memory (RAM)"),
                                        &format!("{:.1} / {:.1} ГБ", self.diag.ram_used_gb, self.diag.ram_total_gb),
                                        ram_frac,
                                        p.accent,
                                    );
                                });
                            });
                            bento_subcard_frame().show(&mut cols[1], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    metric_bar(
                                        ui,
                                        tr(lang, "Системный диск C:", "System Drive C:"),
                                        &format!(
                                            "{}: {:.1} / {:.1} ГБ",
                                            tr(lang, "свободно", "free"),
                                            self.diag.c_free_gb,
                                            self.diag.c_total_gb
                                        ),
                                        c_frac,
                                        c_col,
                                    );
                                });
                            });
                        });
                    },
                );

                if show_side_chip {
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| {
                        ui.set_width(chip_w);
                        let (art_rect, _) = ui.allocate_exact_size(egui::vec2(chip_w, 178.0), egui::Sense::hover());
                        draw_vector_chip_art(ui.painter(), art_rect);
                        let freq_lbl = if self.live_cpu_mhz > 0 {
                            format!("{} МГц • {:.1}%", self.live_cpu_mhz, self.live_cpu_pct)
                        } else {
                            tr(lang, "Телеметрия активна", "Telemetry Active").to_string()
                        };
                        ui.label(RichText::new(freq_lbl).size(11.5).strong().color(p.text_dim));
                    });
                }
            });
        });
    }

    fn render_diag_live_charts(&mut self, ui: &mut egui::Ui, single_column: bool) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Мониторинг нагрузки и температур (60с)", "Live Hardware & Thermal Monitor (60s)"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let pill_col = if self.live_graphs_enabled { p.success } else { p.text_dim };
                    let pill_txt = if self.live_graphs_enabled {
                        tr(lang, "Live (1с)", "Live (1s)")
                    } else {
                        tr(lang, "Пауза", "Paused")
                    };
                    if chip(ui, pill_txt, self.live_graphs_enabled).clicked() {
                        self.live_graphs_enabled = !self.live_graphs_enabled;
                    }
                    let _ = pill_col;
                });
            });
            ui.add_space(6.0);

            let cpu_extra = match (self.live_cpu_mhz > 0, self.live_cpu_temp_c) {
                (true, Some(t)) => format!("{:.1}% | {} МГц | {:.1}°C", self.live_cpu_pct, self.live_cpu_mhz, t),
                (true, None) => format!("{:.1}% | {} МГц", self.live_cpu_pct, self.live_cpu_mhz),
                (false, Some(t)) => format!("{:.1}% | {:.1}°C", self.live_cpu_pct, t),
                (false, None) => format!("{:.1}%", self.live_cpu_pct),
            };
            let ram_pct = self.live_ram_hist.back().copied().unwrap_or(0.0);
            let ram_txt = format!("{:.1}% ({:.1} ГБ)", ram_pct, self.diag.ram_used_gb);

            let gpu_load_txt = match (self.live_gpu_sample.gpu_load_pct, self.live_gpu_sample.gpu_clock_mhz) {
                (Some(l), Some(clk)) => format!("{:.0}% | {} МГц", l, clk),
                (Some(l), None) => format!("{:.0}%", l),
                _ => "н/д".into(),
            };
            let (gpu_temp_txt, gpu_temp_col) = match self.live_gpu_sample.gpu_temp_c {
                Some(t) => {
                    let col = if t >= 80.0 { p.danger } else if t >= 68.0 { p.warning } else { p.success };
                    (format!("{:.1}°C", t), col)
                }
                None => ("н/д".into(), p.text_dim),
            };
            let vram_txt = match (self.live_gpu_sample.vram_used_mb, self.live_gpu_sample.vram_total_mb) {
                (Some(u), Some(t)) => format!("{:.1}/{:.1} ГБ ({:.0}%)", u / 1024.0, t / 1024.0, (u / t) * 100.0),
                _ => "н/д".into(),
            };
            let net_txt = if self.live_net_kbps >= 1024.0 {
                format!("{:.2} МБ/с", self.live_net_kbps / 1024.0)
            } else {
                format!("{:.0} КБ/с", self.live_net_kbps)
            };

            if single_column {
                sparkline_chart(ui, tr(lang, "Процессор (CPU)", "CPU Load"), &cpu_extra, &self.live_cpu_hist, p.accent);
                ui.add_space(8.0);
                sparkline_chart(ui, tr(lang, "Оперативная память (RAM)", "Memory Usage"), &ram_txt, &self.live_ram_hist, Color32::from_rgb(56, 232, 214));
                ui.add_space(8.0);
                sparkline_chart(ui, tr(lang, "Видеокарта (GPU)", "GPU Load"), &gpu_load_txt, &self.live_gpu_load_hist, Color32::from_rgb(56, 189, 248));
                ui.add_space(8.0);
                sparkline_chart(ui, tr(lang, "Температура GPU (°C)", "GPU Temp"), &gpu_temp_txt, &self.live_gpu_temp_hist, gpu_temp_col);
                ui.add_space(8.0);
                sparkline_chart(ui, tr(lang, "Видеопамять (VRAM)", "VRAM"), &vram_txt, &self.live_vram_hist, p.warning);
                ui.add_space(8.0);
                sparkline_chart(ui, tr(lang, "Сеть (RX + TX)", "Network"), &net_txt, &self.live_net_hist, Color32::from_rgb(168, 85, 247));
            } else {
                ui.columns(2, |cols| {
                    sparkline_chart(&mut cols[0], tr(lang, "Процессор (CPU)", "CPU Load"), &cpu_extra, &self.live_cpu_hist, p.accent);
                    sparkline_chart(&mut cols[1], tr(lang, "Оперативная память (RAM)", "Memory Usage"), &ram_txt, &self.live_ram_hist, Color32::from_rgb(56, 232, 214));
                });
                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    sparkline_chart(&mut cols[0], tr(lang, "Видеокарта (GPU)", "GPU Load"), &gpu_load_txt, &self.live_gpu_load_hist, Color32::from_rgb(56, 189, 248));
                    sparkline_chart(&mut cols[1], tr(lang, "Температура GPU (°C)", "GPU Temperature"), &gpu_temp_txt, &self.live_gpu_temp_hist, gpu_temp_col);
                });
                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    sparkline_chart(&mut cols[0], tr(lang, "Видеопамять (VRAM)", "GPU Memory (VRAM)"), &vram_txt, &self.live_vram_hist, p.warning);
                    sparkline_chart(&mut cols[1], tr(lang, "Сетевой трафик (RX + TX)", "Network Traffic (RX + TX)"), &net_txt, &self.live_net_hist, Color32::from_rgb(168, 85, 247));
                });
            }

            if self.live_cpu_temp_c.is_none() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Совет: температура CPU подхватится автоматически при запущенном LibreHardwareMonitor.",
                        "Tip: CPU die temp is picked up automatically if LibreHardwareMonitor is running.",
                    ))
                    .size(11.0)
                    .color(p.text_dim),
                );
            }
        });
    }

    fn render_gaming_readiness_tooltip(&self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let p = palette();
        let gaming_pct = self.compute_gaming_readiness_pct();
        let plan_low = self.diag.gaming.power_plan.to_lowercase();
        let high_power = plan_low.contains("высок")
            || plan_low.contains("high")
            || plan_low.contains("ultimate")
            || plan_low.contains("максим");

        ui.label(
            RichText::new(format!(
                "{}: {}%",
                tr(lang, "Игровая готовность — расшифровка", "Gaming Readiness Breakdown"),
                gaming_pct
            ))
            .strong()
            .color(p.text),
        );
        ui.separator();
        ui.label(
            RichText::new(format!(
                "• {}: +55%",
                tr(lang, "Базовая готовность системы", "Base system readiness")
            ))
            .color(p.text_dim),
        );
        ui.label(
            RichText::new(if self.diag.gaming.game_mode_enabled {
                tr(lang, "✓ Игровой режим (Game Mode): Вкл (+15%)", "✓ Windows Game Mode: On (+15%)")
            } else {
                tr(lang, "✕ Игровой режим (Game Mode): Выкл (0% из +15%)", "✕ Windows Game Mode: Off (0% of +15%)")
            })
            .color(if self.diag.gaming.game_mode_enabled { p.success } else { p.warning }),
        );
        ui.label(
            RichText::new(if self.diag.gaming.hags_enabled {
                tr(lang, "✓ Аппаратное планирование GPU (HAGS): Вкл (+12%)", "✓ Hardware-Accelerated GPU Scheduling (HAGS): On (+12%)")
            } else {
                tr(lang, "✕ Аппаратное планирование GPU (HAGS): Выкл (0% из +12%)", "✕ Hardware-Accelerated GPU Scheduling (HAGS): Off (0% of +12%)")
            })
            .color(if self.diag.gaming.hags_enabled { p.success } else { p.warning }),
        );
        ui.label(
            RichText::new(format!(
                "{} {}: {} ({})",
                if high_power { "✓" } else { "•" },
                tr(lang, "Схема питания", "Power plan"),
                self.diag.gaming.power_plan,
                if high_power { "+10%" } else { "+5% из +10%" }
            ))
            .color(if high_power { p.success } else { p.text }),
        );
        ui.label(
            RichText::new(if !self.diag.microcode.is_outdated {
                tr(lang, "✓ Микрокод CPU актуален (+8%)", "✓ CPU microcode up to date (+8%)")
            } else {
                tr(lang, "✕ Микрокод CPU устарел (0% из +8%)", "✕ CPU microcode outdated (0% of +8%)")
            })
            .color(if !self.diag.microcode.is_outdated { p.success } else { p.danger }),
        );
        ui.separator();
        ui.label(
            RichText::new(format!(
                "{}: {}",
                tr(lang, "Частота монитора", "Display refresh rate"),
                self.diag.gaming.refresh_rate_hz
            ))
            .size(12.0)
            .color(p.text_dim),
        );
    }

    fn render_smart_tooltip(&self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let p = palette();
        ui.label(
            RichText::new(tr(lang, "Состояние накопителей (S.M.A.R.T.)", "Storage Health (S.M.A.R.T.)"))
                .strong()
                .color(p.text),
        );
        ui.separator();
        ui.label(RichText::new(&self.diag.smart_summary).color(p.text));
        ui.label(
            RichText::new(if self.diag.energy.ssd_trim_enabled {
                tr(lang, "✓ SSD TRIM: Активен", "✓ SSD TRIM: Enabled")
            } else {
                tr(lang, "✕ SSD TRIM: Отключён", "✕ SSD TRIM: Disabled")
            })
            .color(if self.diag.energy.ssd_trim_enabled { p.success } else { p.danger }),
        );
    }

    fn render_diag_readiness_hub(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();
        let gaming_pct = self.compute_gaming_readiness_pct();
        let smart_ok = self.is_smart_healthy();
        let insights = self.collect_system_insights();

        card_frame(mode).show(ui, |ui| {
            ui.heading(tr(lang, "Готовность и сводка", "System Readiness Hub"));
            ui.add_space(8.0);

            ui.columns(2, |cols| {
                let g_resp = bento_subcard_frame().show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(tr(lang, "Игровая готовность", "Gaming Ready")).size(11.5).strong().color(p.text_dim));
                        ui.add_space(4.0);
                        let (r, _) = ui.allocate_exact_size(egui::vec2(72.0, 72.0), egui::Sense::hover());
                        draw_gradient_ring(
                            ui.painter(),
                            r.center(),
                            29.0,
                            5.5,
                            gaming_pct as f32 / 100.0,
                            p.accent,
                            Color32::from_rgb(168, 85, 247),
                            p.surface,
                        );
                        ui.painter().text(
                            egui::pos2(r.center().x, r.center().y - 3.0),
                            egui::Align2::CENTER_CENTER,
                            format!("{}%", gaming_pct),
                            FontId::proportional(15.5),
                            p.text,
                        );
                        ui.painter().text(
                            egui::pos2(r.center().x, r.center().y + 12.0),
                            egui::Align2::CENTER_CENTER,
                            if gaming_pct >= 80 { tr(lang, "Оптим.", "Optimal") } else { tr(lang, "Норма", "Good") },
                            FontId::proportional(9.5),
                            p.text_dim,
                        );
                    });
                }).response;
                g_resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
                    self.render_gaming_readiness_tooltip(ui);
                });

                let s_resp = bento_subcard_frame().show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("S.M.A.R.T.").size(11.5).strong().color(p.text_dim));
                        ui.add_space(4.0);
                        let (r, _) = ui.allocate_exact_size(egui::vec2(72.0, 72.0), egui::Sense::hover());
                        let (c1, c2) = if smart_ok {
                            (Color32::from_rgb(56, 232, 214), p.success)
                        } else {
                            (p.warning, p.danger)
                        };
                        draw_gradient_ring(
                            ui.painter(),
                            r.center(),
                            29.0,
                            5.5,
                            if smart_ok { 1.0 } else { 0.45 },
                            c1,
                            c2,
                            p.surface,
                        );
                        ui.painter().text(
                            egui::pos2(r.center().x, r.center().y - 3.0),
                            egui::Align2::CENTER_CENTER,
                            if smart_ok { "OK" } else { "WARN" },
                            FontId::proportional(15.0),
                            if smart_ok { p.success } else { p.warning },
                        );
                        ui.painter().text(
                            egui::pos2(r.center().x, r.center().y + 12.0),
                            egui::Align2::CENTER_CENTER,
                            if smart_ok { tr(lang, "0 ошибок", "0 Errors") } else { tr(lang, "Проверить", "Check") },
                            FontId::proportional(9.5),
                            p.text_dim,
                        );
                    });
                }).response;
                s_resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
                    self.render_smart_tooltip(ui);
                });
            });

            ui.add_space(10.0);
            ui.label(RichText::new(tr(lang, "Автоматические выводы", "System Insight Summary")).size(12.5).strong().color(p.text));
            ui.add_space(4.0);
            bento_subcard_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                for line in insights {
                    ui.add(egui::Label::new(RichText::new(format!("• {}", line)).size(12.0).color(p.text_dim)).wrap());
                }
            });
        });
    }

    fn render_diag_health_column(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();
        let (col_start, col_end, status_col, word) = if self.health_score >= 85 {
            (p.accent, Color32::from_rgb(56, 232, 214), p.success, tr(lang, "Отлично", "Optimal"))
        } else if self.health_score >= 60 {
            (p.warning, Color32::from_rgb(251, 146, 60), p.warning, tr(lang, "Внимание", "Warning"))
        } else {
            (p.danger, Color32::from_rgb(244, 63, 94), p.danger, tr(lang, "Критично", "Critical"))
        };
        let gaming_pct = self.compute_gaming_readiness_pct();
        let smart_ok = self.is_smart_healthy();
        let insights = self.collect_system_insights();

        card_frame(mode).show(ui, |ui| {
            ui.heading(tr(lang, "Здоровье и сводка", "System Health & Insights"));
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(124.0, 124.0), egui::Sense::hover());
                draw_gradient_ring(
                    ui.painter(),
                    rect.center(),
                    50.0,
                    9.0,
                    self.health_score as f32 / 100.0,
                    col_start,
                    col_end,
                    p.surface_hi,
                );
                ui.painter().text(
                    egui::pos2(rect.center().x, rect.center().y - 6.0),
                    egui::Align2::CENTER_CENTER,
                    format!("{}%", self.health_score),
                    FontId::proportional(26.0),
                    p.text,
                );
                ui.painter().text(
                    egui::pos2(rect.center().x, rect.center().y + 16.0),
                    egui::Align2::CENTER_CENTER,
                    tr(lang, "Здоровье ПК", "PC Health"),
                    FontId::proportional(11.0),
                    p.text_dim,
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{} • {}: {}",
                        word,
                        tr(lang, "Замечаний", "Warnings"),
                        self.health_reasons.len()
                    ))
                    .size(12.5)
                    .strong()
                    .color(status_col),
                );
            });

            ui.add_space(10.0);
            bento_subcard_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(tr(lang, "Сводка системы", "System Insights")).size(12.5).strong().color(p.text));
                ui.add_space(3.0);
                for line in insights {
                    ui.add(egui::Label::new(RichText::new(format!("• {}", line)).size(12.0).color(p.text_dim)).wrap());
                }
            });

            ui.add_space(8.0);
            let g3_resp = bento_subcard_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(tr(lang, "Игровая готовность", "Gaming Readiness")).size(12.5).strong().color(p.text));
                        ui.label(
                            RichText::new(format!("{}% • {}", gaming_pct, self.diag.gaming.refresh_rate_hz))
                                .size(12.0)
                                .color(p.success),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(32.0, 32.0), egui::Sense::hover());
                        draw_gradient_ring(
                            ui.painter(),
                            r.center(),
                            13.0,
                            3.5,
                            gaming_pct as f32 / 100.0,
                            p.accent,
                            Color32::from_rgb(168, 85, 247),
                            p.surface,
                        );
                    });
                });
            }).response;
            g3_resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
                self.render_gaming_readiness_tooltip(ui);
            });

            ui.add_space(6.0);
            let s3_resp = bento_subcard_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(tr(lang, "Статус S.M.A.R.T.", "S.M.A.R.T. Status")).size(12.5).strong().color(p.text));
                ui.label(
                    RichText::new(if smart_ok {
                        tr(lang, "Все диски в норме (0 ошибок)", "All Pass (0 Errors)")
                    } else {
                        tr(lang, "Обнаружены предупреждения!", "Warnings detected!")
                    })
                    .size(12.0)
                    .color(if smart_ok { p.success } else { p.warning }),
                );
            }).response;
            s3_resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
                self.render_smart_tooltip(ui);
            });
        });
    }

    fn render_diagnostics_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        ui.horizontal_wrapped(|ui| {
            if ui.button(tr(lang, "↻ Обновить диагностику", "↻ Refresh Diagnostics")).clicked() {
                let tx = self.bg_tx.clone();
                thread::spawn(move || {
                    let _ = tx.send(BgMsg::DiagDone(collect_quick_diagnostics()));
                });
            }
            if ui.button(tr(lang, "Сохранить снимок (JSON)", "Save Snapshot (JSON)")).clicked() {
                let snap = self.build_current_snapshot();
                if let Some(p) = save_snapshot(&self.settings_svc.snapshots_dir(), &snap) {
                    self.set_toast(format!("Снимок сохранён: {}", p));
                }
            }
            if ui.button(tr(lang, "Сравнить 2 снимка (Diff)", "Compare 2 Snapshots")).clicked() {
                let dir = self.settings_svc.snapshots_dir();
                if let Some(p1) = rfd::FileDialog::new().set_directory(&dir).add_filter("JSON", &["json"]).pick_file() {
                    if let Some(p2) = rfd::FileDialog::new().set_directory(&dir).add_filter("JSON", &["json"]).pick_file() {
                        if let (Ok(s1), Ok(s2)) = (fs::read_to_string(p1), fs::read_to_string(p2)) {
                            if let (Ok(snap1), Ok(snap2)) = (
                                serde_json::from_str::<SystemSnapshot>(&s1),
                                serde_json::from_str::<SystemSnapshot>(&s2),
                            ) {
                                self.diff_lines = diff_snapshots(&snap1, &snap2);
                            }
                        }
                    }
                }
            }
            let demo_lbl = if self.demo_mode_active {
                tr(lang, "Выключить демо-стенд", "Disable Demo Stand")
            } else {
                tr(lang, "Учебный демо-стенд (для защиты)", "Commission Demo Stand")
            };
            if chip(ui, demo_lbl, self.demo_mode_active).clicked() {
                self.toggle_demo_stand(!self.demo_mode_active);
            }
        });

        ui.add_space(8.0);

        let avail_w = ui.available_width();
        if self.settings.nav_layout == NavLayout::TopBar && avail_w >= 1080.0 {
            let col_gap = 12.0_f32;
            let left_w = (avail_w * 0.25).clamp(240.0, 310.0);
            let right_w = (avail_w * 0.34).clamp(320.0, 440.0);
            let mid_w = (avail_w - left_w - right_w - col_gap * 2.0).max(320.0);

            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = col_gap;
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(left_w);
                        self.render_diag_health_column(ui);
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(mid_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(mid_w);
                        self.render_diag_hardware_bento(ui, false, true);
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(right_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(right_w);
                        self.render_diag_live_charts(ui, true);
                    },
                );
            });
        } else {

            self.render_diag_hardware_bento(ui, avail_w >= 860.0, false);
            ui.add_space(8.0);

            if avail_w >= 960.0 {
                let gap = 12.0_f32;
                let hub_w = (avail_w * 0.32).clamp(280.0, 360.0);
                let charts_w = (avail_w - hub_w - gap).max(420.0);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.allocate_ui_with_layout(
                        egui::vec2(charts_w, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(charts_w);
                            self.render_diag_live_charts(ui, false);
                        },
                    );
                    ui.allocate_ui_with_layout(
                        egui::vec2(hub_w, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(hub_w);
                            self.render_diag_readiness_hub(ui);
                        },
                    );
                });
            } else {
                self.render_diag_live_charts(ui, false);
                ui.add_space(8.0);
                self.render_diag_readiness_hub(ui);
            }
        }

        ui.add_space(8.0);

        let p = palette();

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong("S.M.A.R.T.: ");
                ui.label(&self.diag.smart_summary);
                help_badge(ui, lang, "S.M.A.R.T.");
            });
            ui.horizontal(|ui| {
                let boot = self
                    .diag
                    .boot_time_sec
                    .map(|s| format!("{:.1} сек", s))
                    .unwrap_or_else(|| "н/д".into());
                ui.label(format!("Время загрузки Windows (Event ID 100): {}", boot));
                help_badge(ui, lang, "Event ID 100");
            });
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Игровая готовность: {} | Питание: {} | Game Mode: {} | HAGS: {}",
                    self.diag.gaming.refresh_rate_hz,
                    self.diag.gaming.power_plan,
                    if self.diag.gaming.game_mode_enabled { "Вкл" } else { "Выкл" },
                    if self.diag.gaming.hags_enabled { "Вкл" } else { "Выкл" },
                ));
                help_badge(ui, lang, "HAGS");
            });
            if !self.diag.problem_devices.is_empty() {
                ui.colored_label(
                    Color32::from_rgb(245, 158, 11),
                    format!("Проблемные устройства ({}):", self.diag.problem_devices.len()),
                );
                for dev in &self.diag.problem_devices {
                    ui.label(format!("  • {}", dev));
                }
            }
        });

        ui.add_space(8.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(
                    lang,
                    "Ресурсосбережение: износ АКБ и защита ячеек SSD",
                    "Hardware Lifespan: Battery Health & SSD TRIM",
                ));
                help_badge(ui, lang, "Battery & TRIM");
            });
            if self.diag.energy.has_battery {
                if let (Some(wear), Some(full), Some(des)) = (
                    self.diag.energy.wear_pct,
                    self.diag.energy.full_charge_capacity_mwh,
                    self.diag.energy.design_capacity_mwh,
                ) {
                    let health_rem = (100.0 - wear).clamp(0.0, 100.0);
                    let bcol = if wear >= 30.0 { p.danger } else if wear >= 15.0 { p.warning } else { p.success };
                    metric_bar(
                        ui,
                        tr(lang, "Остаточный ресурс аккумулятора", "Remaining Battery Health"),
                        &format!(
                            "износ {:.1}%  ({} / {} мВт·ч)",
                            wear, full, des
                        ),
                        (health_rem / 100.0) as f32,
                        bcol,
                    );
                } else {
                    ui.label(format!(
                        "Аккумулятор обнаружен (текущий заряд: {:?}%)",
                        self.diag.energy.charge_pct
                    ));
                }
            } else {
                ui.label(tr(
                    lang,
                    "Источник питания: Стационарный ПК (питание от сети переменного тока AC)",
                    "Power source: Desktop PC (AC Mains)",
                ));
            }
            let trim_col = if self.diag.energy.ssd_trim_enabled { p.success } else { p.danger };
            ui.colored_label(
                trim_col,
                format!(
                    "Команда SSD TRIM (выравнивание износа NAND): {}",
                    if self.diag.energy.ssd_trim_enabled { "Активна (DisableDeleteNotify = 0)" } else { "Отключена!" }
                ),
            );
            ui.label(RichText::new(&self.diag.energy.recommendation).color(p.text_dim));
        });

        ui.add_space(8.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(tr(
                    lang,
                    "Системный таймер ядра (ntdll.dll) и джиттер планировщика",
                    "Kernel Timer Resolution (ntdll.dll) & Scheduler Jitter",
                ));
                help_badge(ui, lang, "Timer Resolution");
                if ui
                    .add_enabled(
                        !self.bench_busy,
                        egui::Button::new(tr(
                            lang,
                            "Замерить джиттер планировщика (40×1 мс)",
                            "Measure Scheduler Jitter (40×1 ms)",
                        )),
                    )
                    .clicked()
                {
                    self.bench_busy = true;
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let _ = tx.send(BgMsg::BenchJitterDone(run_scheduler_jitter_benchmark()));
                    });
                }
            });
            if self.diag.kernel_timer.current_ms > 0.0 {
                let tcol = if self.diag.kernel_timer.current_ms <= 1.05 { p.success } else { p.accent };
                ui.colored_label(
                    tcol,
                    format!(
                        "NtQueryTimerResolution: текущий шаг = {:.3} мс  (диапазон ядра: {:.3} .. {:.3} мс)",
                        self.diag.kernel_timer.current_ms,
                        self.diag.kernel_timer.finest_ms,
                        self.diag.kernel_timer.coarsest_ms
                    ),
                );
                ui.label(RichText::new(&self.diag.kernel_timer.status_note).color(p.text_dim));
            }
            if let Some(jit) = &self.benchmarks.scheduler_jitter {
                ui.add_space(4.0);
                let jcol = if jit.p95_overshoot_us <= 1500.0 {
                    p.success
                } else if jit.p95_overshoot_us <= 8000.0 {
                    p.warning
                } else {
                    p.danger
                };
                ui.colored_label(
                    jcol,
                    format!(
                        "Отклонение планировщика ({} выборок): среднее = {:.1} мкс | P95 = {:.1} мкс | пик = {:.1} мкс",
                        jit.samples, jit.avg_overshoot_us, jit.p95_overshoot_us, jit.max_overshoot_us
                    ),
                );
                ui.label(&jit.verdict);
            }
        });

        ui.add_space(8.0);

        card_frame(mode).show(ui, |ui| {
            ui.heading(tr(lang, "Тесты производительности (ручной запуск)", "Quick Hardware Benchmarks"));
            ui.horizontal(|ui| {
                if ui.add_enabled(!self.bench_busy, egui::Button::new("CPU Benchmark")).clicked() {
                    self.bench_busy = true;
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let (single, multi, speedup) = run_cpu_benchmark();
                        let _ = tx.send(BgMsg::BenchCpuDone { single, multi, speedup });
                    });
                }
                if ui.add_enabled(!self.bench_busy, egui::Button::new("RAM Test (128 МБ)")).clicked() {
                    self.bench_busy = true;
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let (mb_s, ok) = run_ram_benchmark();
                        let _ = tx.send(BgMsg::BenchRamDone { mb_s, ok });
                    });
                }
                if ui.add_enabled(!self.bench_busy, egui::Button::new("SSD Test (64 МБ)")).clicked() {
                    self.bench_busy = true;
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let (write_mb_s, read_mb_s) = run_ssd_benchmark();
                        let _ = tx.send(BgMsg::BenchSsdDone { write_mb_s, read_mb_s });
                    });
                }
            });

            if let (Some(s), Some(m), Some(sp)) = (
                self.benchmarks.cpu_single_ms,
                self.benchmarks.cpu_multi_ms,
                self.benchmarks.cpu_speedup,
            ) {
                ui.label(format!("CPU: Single = {} мс | Multi = {} мс | Ускорение = {:.2}x", s, m, sp));
            }
            if let (Some(mb), Some(ok)) = (self.benchmarks.ram_mb_s, self.benchmarks.ram_integrity_ok) {
                ui.label(format!("RAM: {:.1} МБ/с | Целостность буфера: {}", mb, if ok { "OK" } else { "ОШИБКА" }));
            }
            if let (Some(w), Some(r)) = (self.benchmarks.ssd_write_mb_s, self.benchmarks.ssd_read_mb_s) {
                ui.label(format!("SSD: Запись = {:.1} МБ/с | Чтение = {:.1} МБ/с", w, r));
            }
        });

        if !self.diff_lines.is_empty() {
            ui.add_space(8.0);
            card_frame(mode).show(ui, |ui| {
                ui.heading(tr(lang, "Результат сравнения снимков (До / После)", "Snapshot Diff Result"));
                for line in &self.diff_lines {
                    ui.label(format!("• {}", line));
                }
            });
        }
    }

    fn render_recovery_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        if !self.is_admin {
            card_frame(mode).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        Color32::from_rgb(245, 158, 11),
                        tr(
                            lang,
                            "Для запуска SFC, DISM, CHKDSK и создания точки восстановления нужны права администратора.",
                            "Administrator rights (UAC) are required for SFC, DISM, CHKDSK and Restore Points.",
                        ),
                    );
                    help_badge(ui, lang, "UAC");
                });
            });
            ui.add_space(8.0);
        }

        card_frame(mode).show(ui, |ui| {
            ui.heading(tr(lang, "Штатные инструменты восстановления Windows", "Windows System Recovery"));
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr(lang, "Создать точку восстановления", "Create Restore Point")).clicked() {
                    self.launch_recovery(RecoveryAction::RestorePoint);
                }
                if ui.button("sfc /scannow").clicked() {
                    self.launch_recovery(RecoveryAction::SfcScannow);
                }
                help_badge(ui, lang, "SFC");

                if ui.button("DISM /CheckHealth").clicked() {
                    self.launch_recovery(RecoveryAction::DismCheckHealth);
                }
                if ui.button("DISM /RestoreHealth").clicked() {
                    self.launch_recovery(RecoveryAction::DismRestoreHealth);
                }
                help_badge(ui, lang, "DISM");

                if ui.button("chkdsk C: /f /r").clicked() {
                    self.confirm_dialog = Some(ConfirmDialog::Chkdsk);
                }
                help_badge(ui, lang, "CHKDSK");
            });

            ui.add_space(8.0);
            ui.separator();
            ui.strong(tr(lang, "Журнал выполнения:", "Live Output Log:"));
            ScrollArea::vertical().max_height(300.0).stick_to_bottom(true).show(ui, |ui| {
                if self.recovery_log.is_empty() {
                    ui.label(tr(lang, "Нажмите любую кнопку выше, чтобы начать.", "Click any action above to start."));
                } else {
                    for line in &self.recovery_log {
                        ui.monospace(line);
                    }
                }
            });
        });
    }

    fn launch_recovery(&mut self, action: RecoveryAction) {
        logger::log_action("RECOVERY", &format!("Запуск системного действия: {:?}", action));
        let tx = self.rec_tx.clone();
        thread::spawn(move || {
            run_recovery_action(action, tx);
        });
    }

    fn render_logs_crash_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        card_frame(mode).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(tr(lang, "Быстрый парсер логов (.log / .txt)", "Fast Log File Parser"));
                if ui.button(tr(lang, "Открыть лог-файл", "Open Log File")).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("Logs", &["log", "txt"]).pick_file() {
                        logger::log_action("LOGS", &format!("Открыт лог-файл для анализа: {}", path.display()));
                        self.log_summary = Some(analyze_log_file(&path));
                    }
                }
                if ui.button(tr(lang, "Открыть debug-лог SysPulse", "Open SysPulse Debug Log")).clicked() {
                    if let Some(p) = logger::log_path() {
                        logger::log_action("LOGS", &format!("Открытие собственного debug-лога: {}", p.display()));
                        open_shell_target(&p.display().to_string());
                    }
                }
            });
            if let Some(p) = logger::log_path() {
                ui.label(
                    RichText::new(format!("Файл дебаг-лога действий: {}", p.display()))
                        .size(13.0)
                        .color(Color32::from_rgb(148, 163, 184)),
                );
            }

            if let Some(sum) = self.log_summary.clone() {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!(
                        "Файл: {} | Строк: {} | Краши/Fatal: {} | Ошибки: {} | Предупреждения: {}",
                        sum.file_name, sum.total_lines, sum.crashes, sum.errors, sum.warnings
                    ));
                    if !sum.file_path.is_empty() {
                        if ui.small_button(tr(lang, "Открыть файл", "Open File")).clicked() {
                            open_shell_target(&sum.file_path);
                        }
                        if ui.small_button(tr(lang, "Показать в папке", "Reveal")).clicked() {
                            reveal_in_explorer(&PathBuf::from(&sum.file_path));
                        }
                        if !sum.sample_errors.is_empty()
                            && ui.small_button(tr(lang, "Копировать разбор", "Copy Details")).clicked()
                        {
                            ui.ctx().copy_text(sum.sample_errors.join("\n"));
                            self.set_toast(tr(lang, "Подробности разбора скопированы!", "Parsed details copied!"));
                        }
                        if !sum.sample_errors.is_empty()
                            && ui.small_button(tr(lang, "+ Добавить в отчёт для ИИ", "+ Add to AI Report")).clicked()
                        {
                            let already = self.ai_attached_crashes.iter().any(|x| x.file_path == sum.file_path);
                            if !already {
                                self.ai_attached_crashes.push(sum.clone());
                                logger::log_action("AI_EXPORT", &format!("Добавлен разбор '{}' в отчёт для ИИ (всего: {})", sum.file_name, self.ai_attached_crashes.len()));
                                self.set_toast(format!(
                                    "Добавлено в отчёт для ИИ (всего прикреплено: {})",
                                    self.ai_attached_crashes.len()
                                ));
                            } else {
                                self.set_toast("Этот разбор уже добавлен в отчёт для ИИ.");
                            }
                        }
                    }
                });
                if !self.ai_attached_crashes.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            Color32::from_rgb(56, 189, 248),
                            format!(
                                "Прикреплено к «Отчёту для ИИ»: {} шт.",
                                self.ai_attached_crashes.len()
                            ),
                        );
                        if ui.small_button(tr(lang, "Открыть отчёт для ИИ", "Open AI Report")).clicked() {
                            self.refresh_ai_preview();
                            self.show_ai_modal = true;
                        }
                        if ui.small_button(tr(lang, "Очистить прикреплённые", "Clear Attached")).clicked() {
                            self.ai_attached_crashes.clear();
                            self.set_toast("Список прикреплённых краш-репортов очищен.");
                        }
                    });
                }
                if !sum.sample_errors.is_empty() {
                    ui.add_space(6.0);
                    let p = palette();

                    Frame::new()
                        .fill(p.surface_hi)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ScrollArea::both()
                                .id_salt("parsed_crash_details_scroll")
                                .max_height(340.0)
                                .auto_shrink([false, true])
                                .scroll_bar_visibility(
                                    egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                                )
                                .show(ui, |ui| {
                                    for line in &sum.sample_errors {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(line).monospace().size(13.5),
                                            )
                                            .selectable(true),
                                        );
                                    }
                                });
                        });
                }
            }
        });

        ui.add_space(10.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Краш-репорты Windows (BSOD Minidump и WER)", "Windows Crash Reports (Minidump & WER)"));
                if ui.button(tr(lang, "↻ Обновить список", "↻ Refresh")).clicked() {
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let _ = tx.send(BgMsg::CrashesDone(scan_crash_reports()));
                    });
                }
            });

            if self.crashes.is_empty() {
                ui.colored_label(
                    Color32::from_rgb(34, 197, 94),
                    tr(lang, "Дампов синих экранов и свежих сбоев WER не обнаружено.", "No BSOD minidumps or recent WER crashes found."),
                );
            } else {
                ScrollArea::vertical()
                    .id_salt("windows_crashes_list_scroll")
                    .max_height(260.0)
                    .auto_shrink([false, true])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                    )
                    .show(ui, |ui| {
                    let crashes_snapshot = self.crashes.clone();
                    for c in &crashes_snapshot {
                        ui.horizontal(|ui| {
                            ui.strong(format!("[{}]", c.source));
                            ui.label(format!("{} — {} ({})", c.app_or_module, c.event_type, c.timestamp));
                            if ui.small_button(tr(lang, "Разобрать", "Parse")).clicked() {
                                logger::log_action("LOGS", &format!("Разбор краш-репорта: {}", c.path));
                                self.log_summary = Some(inspect_crash_report(&PathBuf::from(&c.path)));
                            }
                            if ui.small_button(tr(lang, "Файл", "Reveal")).clicked() {
                                reveal_in_explorer(&PathBuf::from(&c.path));
                            }
                        });
                    }
                });
            }
        });

        ui.add_space(10.0);

        card_frame(mode).show(ui, |ui| {
            let p = palette();
            ui.horizontal_wrapped(|ui| {
                ui.heading(tr(
                    lang,
                    "Журнал событий Windows (Event Viewer и LiveKernelEvent)",
                    "Windows Event Viewer & LiveKernelEvent",
                ));
                if ui
                    .add_enabled(
                        !self.win_events_busy,
                        egui::Button::new(if self.win_events_busy {
                            tr(lang, "Загрузка событий...", "Loading events...")
                        } else {
                            tr(lang, "Загрузить события (7 дней)", "Load Events (7 days)")
                        }),
                    )
                    .clicked()
                {
                    self.win_events_busy = true;
                    logger::log_action("LOGS", "Запрошена загрузка журнала событий Windows и LiveKernelReports");
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        let _ = tx.send(BgMsg::WinEventsDone(scan_windows_events(60)));
                    });
                }
            });

            if !self.win_events.is_empty() {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Фильтр:", "Filter:"));
                    ui.text_edit_singleline(&mut self.win_events_filter);
                    ui.checkbox(
                        &mut self.win_events_only_critical,
                        tr(lang, "Только Critical / LiveKernel", "Critical / LiveKernel only"),
                    );
                });

                let needle = self.win_events_filter.to_lowercase();
                let filtered: Vec<WinEventEntry> = self
                    .win_events
                    .iter()
                    .filter(|ev| {
                        if self.win_events_only_critical
                            && ev.level != "Critical"
                            && ev.log_name != "LiveKernel"
                        {
                            return false;
                        }
                        if !needle.is_empty()
                            && !ev.provider.to_lowercase().contains(&needle)
                            && !ev.message.to_lowercase().contains(&needle)
                            && !ev.event_id.to_string().contains(&needle)
                            && !ev.log_name.to_lowercase().contains(&needle)
                        {
                            return false;
                        }
                        true
                    })
                    .cloned()
                    .collect();

                ui.horizontal_wrapped(|ui| {
                    ui.small(format!(
                        "{}: {} / {}",
                        tr(lang, "Показано событий", "Showing events"),
                        filtered.len(),
                        self.win_events.len()
                    ));
                    if !filtered.is_empty()
                        && ui.small_button(tr(lang, "+ Добавить в отчёт для ИИ", "+ Add to AI Report")).clicked()
                    {
                        let sum = win_events_to_log_summary(&filtered);
                        self.ai_attached_crashes.retain(|x| x.file_path != sum.file_path);
                        self.ai_attached_crashes.push(sum);
                        self.set_toast(tr(
                            lang,
                            "События журнала Windows добавлены в «Отчёт для ИИ»!",
                            "Windows events added to AI Report!",
                        ));
                    }
                });

                ui.add_space(4.0);
                Frame::new()
                    .fill(p.surface_hi)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ScrollArea::vertical()
                            .id_salt("win_events_scroll")
                            .max_height(320.0)
                            .auto_shrink([false, true])
                            .scroll_bar_visibility(
                                egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                            )
                            .show(ui, |ui| {
                                for ev in &filtered {
                                    let lvl_color = if ev.log_name == "LiveKernel" || ev.level == "Critical" {
                                        p.danger
                                    } else if ev.level == "Error" {
                                        Color32::from_rgb(249, 115, 22)
                                    } else {
                                        p.warning
                                    };
                                    ui.horizontal_wrapped(|ui| {
                                        ui.colored_label(lvl_color, format!("[{} | {}]", ev.log_name, ev.level));
                                        ui.label(RichText::new(format!("{} — {} (ID {})", ev.time_created, ev.provider, ev.event_id)).strong().color(p.text));
                                    });
                                    ui.add(egui::Label::new(RichText::new(&ev.message).size(12.5).color(p.text_dim)).wrap());
                                    if !ev.hint.is_empty() {
                                        ui.colored_label(p.accent, format!("↳ {}", ev.hint));
                                    }
                                    ui.separator();
                                }
                            });
                    });
            } else if !self.win_events_busy {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Нажмите «Загрузить события (7 дней)» для чтения System, Application и LiveKernelReports (WHEA, Kernel-Power 41, TDR GPU и др.).",
                        "Click 'Load Events (7 days)' to inspect System, Application and LiveKernelReports.",
                    ))
                    .size(13.0)
                    .color(p.text_dim),
                );
            }
        });
    }

    fn render_security_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        ui.horizontal_wrapped(|ui| {
            if chip(ui, tr(lang, "Защита ОС", "OS Protection"), self.sec_subtab == SecuritySubTab::Shield).clicked() {
                self.sec_subtab = SecuritySubTab::Shield;
            }
            if chip(ui, tr(lang, "Автозагрузка", "Startup"), self.sec_subtab == SecuritySubTab::Startup).clicked() {
                self.sec_subtab = SecuritySubTab::Startup;
            }
            if chip(ui, tr(lang, "Сеть / hosts / RDP", "Hosts & RDP"), self.sec_subtab == SecuritySubTab::NetworkHosts).clicked() {
                self.sec_subtab = SecuritySubTab::NetworkHosts;
            }
            if chip(ui, tr(lang, "Угрозы и файлы", "Threats & Files"), self.sec_subtab == SecuritySubTab::ThreatsTools).clicked() {
                self.sec_subtab = SecuritySubTab::ThreatsTools;
            }
            if ui.button(with_icon(icons::REFRESH, tr(lang, "Обновить аудит", "Refresh Audit"))).clicked() {
                let tx = self.bg_tx.clone();
                thread::spawn(move || {
                    let _ = tx.send(BgMsg::SecDone(collect_security_audit()));
                });
            }
        });

        ui.add_space(8.0);

        match self.sec_subtab {
            SecuritySubTab::Shield => {
                card_frame(mode).show(ui, |ui| {
                    ui.label(format!("Последнее обновление Windows: {}", self.sec.last_windows_update));
                    ui.separator();
                    for item in self.sec.shield_items.clone() {
                        ui.horizontal_wrapped(|ui| {
                            let color = if item.is_ok { Color32::from_rgb(34, 197, 94) } else { Color32::from_rgb(239, 68, 68) };
                            ui.colored_label(color, if item.is_ok { "●" } else { "▲" });
                            ui.strong(&item.title);
                            ui.label(format!("— {}", item.status));
                            if item.id == "rdp" {
                                help_badge(ui, lang, "RDP");
                            }
                            if let Some(uri) = &item.settings_uri {
                                if ui.small_button(tr(lang, "Настройки Windows", "Windows Settings")).clicked() {
                                    open_shell_target(uri);
                                }
                            }
                            if !item.is_ok {
                                if let Some(warn) = item.auto_fix_warning.clone() {
                                    if ui.small_button(tr(lang, "Исправить", "Auto-Fix")).clicked() {
                                        self.confirm_dialog = Some(ConfirmDialog::AutoFix {
                                            id: item.id.clone(),
                                            title: item.title.clone(),
                                            warning: warn,
                                        });
                                    }
                                }
                            }
                        });
                        ui.collapsing(format!("Инструкция: {}", item.title), |ui| {
                            ui.label(&item.manual_guide);
                        });
                    }
                });
            }
            SecuritySubTab::Startup => {
                card_frame(mode).show(ui, |ui| {
                    ui.heading(tr(lang, "Программы в автозагрузке Windows", "Windows Startup Programs"));
                    ui.small(tr(
                        lang,
                        "Показаны имя приложения, исполняемый файл (.exe) и путь запуска.",
                        "Displays app name, executable (.exe), and launch path.",
                    ));
                    ui.add_space(6.0);
                    for entry in &self.sec.startup_entries {
                            let scope_label = if entry.scope == "HKCU" {
                                tr(lang, "Пользователь", "Current User")
                            } else {
                                tr(lang, "Система", "All Users")
                            };
                            let (dot, dot_color) = if entry.suspicious {
                                ("▲", Color32::from_rgb(245, 158, 11))
                            } else {
                                ("●", Color32::from_rgb(34, 197, 94))
                            };

                            egui::Frame::NONE
                                .fill(ui.style().visuals.faint_bg_color)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.colored_label(dot_color, dot);
                                        ui.strong(&entry.name);
                                        ui.label(
                                            RichText::new(format!("[{}]", scope_label))
                                                .small()
                                                .color(Color32::from_rgb(148, 163, 184)),
                                        )
                                        .on_hover_text(format!("Ветка реестра: {}\\...\\Run", entry.scope));
                                        ui.label(
                                            RichText::new(&entry.exe_name)
                                                .monospace()
                                                .strong()
                                                .color(Color32::from_rgb(56, 189, 248)),
                                        );
                                        if entry.suspicious {
                                            ui.colored_label(
                                                Color32::from_rgb(245, 158, 11),
                                                tr(lang, "Подозрительно", "Suspicious"),
                                            );
                                        }
                                        let exe_pb = PathBuf::from(&entry.exe_path);
                                        if exe_pb.exists() {
                                            if ui.small_button(tr(lang, "Открыть папку", "Reveal")).clicked() {
                                                reveal_in_explorer(&exe_pb);
                                            }
                                            if ui.small_button(tr(lang, "На VirusTotal", "Check on VT")).clicked() {
                                                let tx = self.bg_tx.clone();
                                                let api_key = self.settings.vt_api_key.clone();
                                                let path_clone = exe_pb.clone();
                                                self.sec_subtab = SecuritySubTab::ThreatsTools;
                                                logger::log_action("SECURITY", &format!("Проверка файла автозагрузки на VirusTotal: {}", path_clone.display()));
                                                thread::spawn(move || {
                                                    let res = inspect_file_hashes_and_signature(&path_clone)
                                                        .map(|mut fc| {
                                                            if !api_key.trim().is_empty() {
                                                                fc.vt_api_summary = Some(query_or_upload_virustotal(&fc.sha256, Some(&path_clone), &api_key));
                                                            }
                                                            fc
                                                        })
                                                        .map_err(|e| e.to_string());
                                                    let _ = tx.send(BgMsg::FileCheckDone(res));
                                                });
                                            }
                                        }
                                    });
                                    ui.label(
                                        RichText::new(&entry.exe_path)
                                            .small()
                                            .monospace()
                                            .color(Color32::from_rgb(148, 163, 184)),
                                    );
                                    if !entry.args.is_empty() {
                                        ui.label(
                                            RichText::new(format!("Аргументы: {}", entry.args))
                                                .small()
                                                .color(Color32::from_rgb(148, 163, 184)),
                                        );
                                    }
                                });
                            ui.add_space(4.0);
                        }
                });
            }
            SecuritySubTab::NetworkHosts => {
                card_frame(mode).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(format!(
                            "Удалённый рабочий стол (RDP): {}",
                            if self.sec.rdp_enabled { "Включён" } else { "Отключён" }
                        ));
                        help_badge(ui, lang, "RDP");
                    });
                    ui.separator();
                    ui.strong(tr(lang, "Нестандартные записи в файле hosts:", "Custom hosts file entries:"));
                    if self.sec.hosts_custom_lines.is_empty() {
                        ui.colored_label(Color32::from_rgb(34, 197, 94), "Файл hosts чист.");
                    } else {
                        for line in &self.sec.hosts_custom_lines {
                            ui.monospace(line);
                        }
                    }
                });
            }
            SecuritySubTab::ThreatsTools => {

                card_frame(mode).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.heading(tr(lang, "Проверка файла и VirusTotal", "File Check & VirusTotal"));
                        help_badge(ui, lang, "Authenticode");
                        if ui.button(tr(lang, "Проверить файл (Хэш + VT)", "Inspect File (Hash + VT)")).clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                let tx = self.bg_tx.clone();
                                let api_key = self.settings.vt_api_key.clone();
                                thread::spawn(move || {
                                    let res = inspect_file_hashes_and_signature(&path)
                                        .map(|mut fc| {
                                            if !api_key.trim().is_empty() {
                                                fc.vt_api_summary = Some(query_or_upload_virustotal(&fc.sha256, Some(&path), &api_key));
                                            }
                                            fc
                                        })
                                        .map_err(|e| e.to_string());
                                    let _ = tx.send(BgMsg::FileCheckDone(res));
                                });
                            }
                        }
                    });

                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "VirusTotal API-ключ (опционально, для проверки прямо в окне):", "VirusTotal API key (optional, inline result):"));
                        if ui
                            .add(egui::TextEdit::singleline(&mut self.settings.vt_api_key).password(true).desired_width(220.0))
                            .changed()
                        {
                            self.settings_svc.save(&self.settings);
                        }
                        if ui.small_button(tr(lang, "Получить ключ ↗", "Get free key ↗")).clicked() {
                            open_shell_target("https://www.virustotal.com/gui/my-apikey");
                        }
                    });

                    if let Some(err) = &self.file_check_err {
                        ui.colored_label(Color32::from_rgb(239, 68, 68), err);
                    }
                    if let Some(fc) = &self.file_check {
                        let p = palette();
                        ui.add_space(6.0);
                        ui.label(format!("Файл: {}", fc.file_name));
                        ui.monospace(format!("SHA-256: {}", fc.sha256));
                        ui.monospace(format!("BLAKE3:  {}", fc.blake3_hash));
                        ui.label(format!("Цифровая подпись: {}", fc.signature_status));

                        if let Some(pe) = &fc.pe_entropy {
                            ui.add_space(6.0);
                            Frame::NONE
                                .fill(p.surface_hi)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.strong(tr(
                                            lang,
                                            "Энтропийный анализ Шеннона и структура PE",
                                            "Shannon Entropy & PE Header Analysis",
                                        ));
                                        help_badge(ui, lang, "Shannon Entropy");
                                        ui.label(RichText::new(format!("[{}]", pe.arch)).small().color(p.accent));
                                    });
                                    let bar_col = if pe.packed_suspect {
                                        p.danger
                                    } else if pe.max_section_entropy >= 6.65 {
                                        p.warning
                                    } else {
                                        p.success
                                    };
                                    metric_bar(
                                        ui,
                                        tr(lang, "Пиковая энтропия кода", "Peak section entropy"),
                                        &format!("{:.3} / 8.000 бит/байт (файл: {:.3})", pe.max_section_entropy, pe.file_entropy),
                                        (pe.max_section_entropy / 8.0) as f32,
                                        bar_col,
                                    );
                                    ui.colored_label(bar_col, &pe.verdict);
                                    if !pe.sections.is_empty() {
                                        ui.horizontal_wrapped(|ui| {
                                            for s in &pe.sections {
                                                let scol = if s.entropy >= 7.20 && s.name != ".rsrc" {
                                                    p.danger
                                                } else {
                                                    p.text_dim
                                                };
                                                ui.label(
                                                    RichText::new(format!("{}: {:.2}", s.name, s.entropy))
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(scol),
                                                );
                                            }
                                        });
                                    }
                                });
                        }

                        if let Some(vt) = &fc.vt_api_summary {
                            let col = if vt.starts_with("УГРОЗЫ") {
                                p.danger
                            } else if vt.starts_with("Чисто") {
                                p.success
                            } else {
                                p.warning
                            };
                            ui.colored_label(col, format!("VirusTotal API: {}", vt));
                        }
                        if ui.button(tr(lang, "Открыть / отправить на VirusTotal ↗", "Open / Upload on VirusTotal ↗")).clicked() {
                            open_shell_target(&fc.vt_url);
                        }
                    }
                });

                ui.add_space(8.0);

                card_frame(mode).show(ui, |ui| {
                    let p = palette();
                    ui.horizontal(|ui| {
                        ui.heading(tr(
                            lang,
                            "Контроль подмены системных процессов (Masquerading)",
                            "System Process Masquerading Detector",
                        ));
                        help_badge(ui, lang, "Masquerading");
                    });
                    if self.sec.masquerade_alerts.is_empty() {
                        ui.colored_label(
                            p.success,
                            tr(
                                lang,
                                "Все системные службы Windows (svchost, lsass, explorer и др.) запущены из эталонных каталогов, мимикрии не обнаружено.",
                                "All critical Windows processes match canonical System32/Windows paths; zero typosquatting detected.",
                            ),
                        );
                    } else {
                        let alerts = self.sec.masquerade_alerts.clone();
                        for a in &alerts {
                            ui.horizontal_wrapped(|ui| {
                                ui.colored_label(
                                    p.danger,
                                    format!("▲ {} (PID {}) — {}", a.process_name, a.pid, a.reason),
                                );
                                if !a.exe_path.is_empty() {
                                    let pb = PathBuf::from(&a.exe_path);
                                    if pb.exists() {
                                        if ui.small_button(tr(lang, "Показать файл", "Reveal")).clicked() {
                                            reveal_in_explorer(&pb);
                                        }
                                        if ui.small_button(tr(lang, "Проверить (Хэш + Энтропия + VT)", "Inspect + VT")).clicked() {
                                            let tx = self.bg_tx.clone();
                                            let api_key = self.settings.vt_api_key.clone();
                                            thread::spawn(move || {
                                                let res = inspect_file_hashes_and_signature(&pb)
                                                    .map(|mut fc| {
                                                        if !api_key.trim().is_empty() {
                                                            fc.vt_api_summary = Some(query_or_upload_virustotal(&fc.sha256, Some(&pb), &api_key));
                                                        }
                                                        fc
                                                    })
                                                    .map_err(|e| e.to_string());
                                                let _ = tx.send(BgMsg::FileCheckDone(res));
                                            });
                                        }
                                    }
                                }
                            });
                            if !a.exe_path.is_empty() {
                                ui.label(RichText::new(&a.exe_path).monospace().small().color(p.text_dim));
                            }
                        }
                    }
                });

                ui.add_space(8.0);

                card_frame(mode).show(ui, |ui| {
                    ui.heading(tr(lang, "Антивирусные проверки и поиск майнеров", "Malware & Miner Checks"));
                    if self.sec.miner_warnings.is_empty() {
                        ui.colored_label(Color32::from_rgb(34, 197, 94), "Встроенный детектор майнеров: подозрений не найдено.");
                    } else {
                        let warnings = self.sec.miner_warnings.clone();
                        for (idx, w) in warnings.iter().enumerate() {
                            ui.horizontal_wrapped(|ui| {
                                ui.colored_label(Color32::from_rgb(239, 68, 68), format!("▲ {}", w.message));
                                if let Some(exe_path) = &w.exe_path {
                                    if ui.small_button(tr(lang, "Отправить на VirusTotal (API)", "Check on VirusTotal (API)")).clicked() {
                                        let tx = self.bg_tx.clone();
                                        let api_key = self.settings.vt_api_key.clone();
                                        let p = PathBuf::from(exe_path);
                                        self.warning_vt_results.insert(idx, "Отправка и проверка через VirusTotal API...".into());
                                        logger::log_action("VIRUSTOTAL", &format!("Отправка подозрительного процесса на VT API: {}", p.display()));
                                        thread::spawn(move || {
                                            let verdict = match inspect_file_hashes_and_signature(&p) {
                                                Ok(fc) => query_or_upload_virustotal(&fc.sha256, Some(&p), &api_key),
                                                Err(e) => format!("Не удалось прочитать файл процесса: {}", e),
                                            };
                                            let _ = tx.send(BgMsg::WarningVtDone { idx, verdict });
                                        });
                                    }
                                }
                            });
                            if let Some(vt_res) = self.warning_vt_results.get(&idx) {
                                let col = if vt_res.starts_with("УГРОЗЫ") {
                                    Color32::from_rgb(239, 68, 68)
                                } else if vt_res.starts_with("Чисто") {
                                    Color32::from_rgb(34, 197, 94)
                                } else {
                                    Color32::from_rgb(56, 189, 248)
                                };
                                ui.colored_label(col, format!("   VirusTotal: {}", vt_res));
                            }
                        }
                    }

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(tr(lang, "Быстрая проверка Microsoft Defender", "Defender Quick Scan")).clicked() {
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let _ = tx.send(BgMsg::Toast(run_defender_quick_scan()));
                            });
                        }
                        if ui.button(tr(lang, "Загрузить и запустить KVRT (Kaspersky)", "Download & Run KVRT")).clicked() {
                            self.confirm_dialog = Some(ConfirmDialog::DownloadKvrt);
                        }
                        if ui.button(tr(lang, "Загрузить MinerSearch (GitHub)", "Download MinerSearch")).clicked() {
                            self.confirm_dialog = Some(ConfirmDialog::DownloadMinerSearch);
                        }
                        if ui.button(tr(lang, "Отправить файл на VirusTotal (API)", "Upload File to VirusTotal (API)")).clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                let tx = self.bg_tx.clone();
                                let api_key = self.settings.vt_api_key.clone();
                                self.set_toast("Проверка и отправка файла через VirusTotal API...");
                                thread::spawn(move || {
                                    let res = inspect_file_hashes_and_signature(&path)
                                        .map(|mut fc| {
                                            fc.vt_api_summary = Some(query_or_upload_virustotal(&fc.sha256, Some(&path), &api_key));
                                            fc
                                        })
                                        .map_err(|e| e.to_string());
                                    let _ = tx.send(BgMsg::FileCheckDone(res));
                                });
                            }
                        }
                    });
                    if !self.tool_status_msg.is_empty() {
                        ui.label(&self.tool_status_msg);
                    }
                });

                ui.add_space(8.0);

                let p = palette();
                card_frame(mode).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.heading(tr(
                            lang,
                            "Офлайн-анализатор скриптов и команд (Эвристика ИБ)",
                            "Offline Script & Command Heuristic Analyzer",
                        ));
                        status_pill(ui, "100% OFFLINE", p.success, false);
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(tr(
                                lang,
                                "Проверяет .ps1 / .bat / .cmd / .vbs / .js / .hta или любую командную строку на обфускацию PowerShell, LOLBins (certutil/mshta/bitsadmin), отключение Defender, удаление теневых копий и энтропию Шеннона.",
                                "Scans .ps1 / .bat / .cmd / .vbs / .js / .hta or raw commands for PowerShell obfuscation, LOLBins, Defender tampering, shadow-copy deletion, and Shannon entropy.",
                            ))
                            .size(12.0)
                            .color(p.text_dim),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut self.script_heur_input)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .code_editor()
                            .hint_text(tr(
                                lang,
                                "Вставьте подозрительную команду или выберите файл скрипта кнопкой ниже...",
                                "Paste a suspicious command/script or pick a file below...",
                            )),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add(accent_button(tr(lang, "Проанализировать офлайн", "Analyze Offline")))
                            .clicked()
                            && !self.script_heur_input.trim().is_empty()
                        {
                            self.script_heur_report = Some(analyze_script_or_command_heuristics(
                                &self.script_heur_input,
                                tr(lang, "Введённая команда", "Pasted command"),
                            ));
                        }
                        if ui
                            .button(tr(lang, "Выбрать скрипт (.ps1/.bat/.cmd/.vbs/.js)", "Pick Script File"))
                            .clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Scripts", &["ps1", "bat", "cmd", "vbs", "js", "hta", "txt"])
                                .pick_file()
                            {
                                match analyze_script_file_heuristics(&path) {
                                    Ok(rep) => self.script_heur_report = Some(rep),
                                    Err(e) => self.set_toast(e),
                                }
                            }
                        }
                        if self.script_heur_report.is_some()
                            && ui.small_button(tr(lang, "Очистить", "Clear")).clicked()
                        {
                            self.script_heur_report = None;
                            self.script_heur_input.clear();
                        }
                    });

                    if let Some(rep) = &self.script_heur_report {
                        ui.add_space(8.0);
                        let rcol = if rep.risk_score >= 60 {
                            p.danger
                        } else if rep.risk_score >= 25 {
                            p.warning
                        } else {
                            p.success
                        };
                        bento_subcard_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{} — Риск: {} / 100", rep.source_name, rep.risk_score))
                                        .strong()
                                        .color(rcol),
                                );
                                ui.label(
                                    RichText::new(format!("(Энтропия: {:.2} бит/байт)", rep.entropy))
                                        .size(12.0)
                                        .color(p.text_dim),
                                );
                            });
                            ui.label(RichText::new(&rep.verdict).color(rcol));
                            if !rep.hits.is_empty() {
                                ui.add_space(4.0);
                                for hit in &rep.hits {
                                    ui.label(
                                        RichText::new(format!("• [+{}] {} — {}", hit.weight, hit.rule, hit.detail))
                                            .size(12.5)
                                            .color(p.text),
                                    );
                                }
                            }
                        });
                    }
                });
            }
        }
    }

    fn render_network_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;

        ui.horizontal_wrapped(|ui| {
            if chip(ui, tr(lang, "Активные сокеты", "Active Sockets"), self.net_subtab == NetSubTab::Sockets).clicked() {
                self.net_subtab = NetSubTab::Sockets;
            }
            if chip(ui, tr(lang, "Журнал событий", "Event Log"), self.net_subtab == NetSubTab::Events).clicked() {
                self.net_subtab = NetSubTab::Events;
            }
            if chip(ui, tr(lang, "Пинг / Джиттер и DNS", "Ping / Jitter & DNS"), self.net_subtab == NetSubTab::PingDns).clicked() {
                self.net_subtab = NetSubTab::PingDns;
            }
            if chip(ui, tr(lang, "Дамп адаптеров (VPN)", "Adapter Dump (VPN)"), self.net_subtab == NetSubTab::AdapterDump).clicked() {
                self.net_subtab = NetSubTab::AdapterDump;
            }
            ui.checkbox(&mut self.net_auto_refresh, tr(lang, "Автообновление (0.5с)", "Auto-refresh (0.5s)"));
            if ui.button(with_icon(icons::REFRESH, tr(lang, "Обновить", "Refresh"))).clicked() {
                self.refresh_network_now();
            }
        });

        ui.add_space(8.0);

        match self.net_subtab {
            NetSubTab::Sockets => {
                card_frame(mode).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr(lang, "Поиск (процесс / IP / порт):", "Filter:"));
                        ui.text_edit_singleline(&mut self.net_filter);
                        ui.checkbox(&mut self.net_hide_loopback, tr(lang, "Скрыть Loopback", "Hide Loopback"));
                        if !self.net_selected_procs.is_empty()
                            && ui.small_button(tr(lang, "Сбросить процессы", "Clear Processes")).clicked()
                        {
                            self.net_selected_procs.clear();
                        }
                    });

                    if self.proc_list.is_empty() {
                        self.proc_list = collect_processes(&mut self.live_sys);
                    }
                    let mut exe_by_pid: HashMap<u32, String> = HashMap::with_capacity(self.proc_list.len());
                    let mut exe_by_name: HashMap<String, String> = HashMap::with_capacity(self.proc_list.len());
                    for pe in &self.proc_list {
                        if !pe.exe_path.is_empty() {
                            exe_by_pid.insert(pe.pid, pe.exe_path.clone());
                            exe_by_name.entry(pe.name.to_lowercase()).or_insert_with(|| pe.exe_path.clone());
                        }
                    }

                    let mut proc_counts: std::collections::BTreeMap<String, (usize, Option<String>)> = std::collections::BTreeMap::new();
                    for r in &self.net_sockets {
                        if self.net_hide_loopback && r.scope == "Loopback" {
                            continue;
                        }
                        let exe = exe_by_pid
                            .get(&r.pid)
                            .or_else(|| exe_by_name.get(&r.process_name.to_lowercase()))
                            .cloned();
                        let entry = proc_counts.entry(r.process_name.clone()).or_insert((0, None));
                        entry.0 += 1;
                        if entry.1.is_none() && exe.is_some() {
                            entry.1 = exe;
                        }
                    }
                    let ctx_net = ui.ctx().clone();
                    if !proc_counts.is_empty() {
                        ui.add_space(4.0);
                        ui.small(tr(
                            lang,
                            "Выберите один или несколько процессов для фильтрации:",
                            "Click one or more processes to filter:",
                        ));
                        ScrollArea::vertical().id_salt("net_proc_chips").max_height(96.0).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for (pname, (cnt, exe_opt)) in &proc_counts {
                                    let is_sel = self.net_selected_procs.contains(pname);
                                    let icon_tid = exe_opt
                                        .as_deref()
                                        .and_then(|ep| self.get_or_load_exe_icon(&ctx_net, ep));
                                    if chip_with_icon(ui, icon_tid, &format!("{} ({})", pname, cnt), is_sel).clicked() {
                                        if is_sel {
                                            self.net_selected_procs.remove(pname);
                                        } else {
                                            self.net_selected_procs.insert(pname.clone());
                                        }
                                    }
                                }
                            });
                        });
                    }

                    ui.separator();

                    let needle = self.net_filter.to_lowercase();
                    let mut filtered_sockets: Vec<SocketRow> = self
                        .net_sockets
                        .iter()
                        .filter(|r| {
                            if self.net_hide_loopback && r.scope == "Loopback" {
                                return false;
                            }
                            if !self.net_selected_procs.is_empty()
                                && !self.net_selected_procs.contains(&r.process_name)
                            {
                                return false;
                            }
                            if !needle.is_empty()
                                && !r.process_name.to_lowercase().contains(&needle)
                                && !r.remote_addr.to_lowercase().contains(&needle)
                                && !r.local_addr.to_lowercase().contains(&needle)
                            {
                                return false;
                            }
                            true
                        })
                        .cloned()
                        .collect();

                    let net_sort = self.net_sort;
                    let net_asc = self.net_sort_asc;
                    filtered_sockets.sort_by(|a, b| {
                        let ord = match net_sort {
                            NetSort::Name => a
                                .process_name
                                .to_lowercase()
                                .cmp(&b.process_name.to_lowercase())
                                .then_with(|| a.protocol.cmp(&b.protocol))
                                .then_with(|| a.remote_addr.cmp(&b.remote_addr)),
                            NetSort::Protocol => a
                                .protocol
                                .cmp(&b.protocol)
                                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase())),
                            NetSort::State => a
                                .state
                                .cmp(&b.state)
                                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase())),
                            NetSort::Scope => a
                                .scope
                                .cmp(&b.scope)
                                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase())),
                        };
                        if net_asc { ord } else { ord.reverse() }
                    });

                    ui.horizontal_wrapped(|ui| {
                        ui.small(tr(lang, "Сортировка:", "Sort by:"));
                        let arrow = if self.net_sort_asc { " ▲" } else { " ▼" };
                        for (kind, ru, en) in [
                            (NetSort::Name, "Имя процесса", "Process Name"),
                            (NetSort::Protocol, "Протокол", "Protocol"),
                            (NetSort::State, "Статус", "State"),
                            (NetSort::Scope, "Зона (WAN/LAN)", "Scope"),
                        ] {
                            let active = self.net_sort == kind;
                            let lbl = if active {
                                format!("{}{}", tr(lang, ru, en), arrow)
                            } else {
                                tr(lang, ru, en).to_string()
                            };
                            if chip(ui, &lbl, active).clicked() {
                                if active {
                                    self.net_sort_asc = !self.net_sort_asc;
                                } else {
                                    self.net_sort = kind;
                                    self.net_sort_asc = true;
                                }
                            }
                        }
                    });
                    ui.add_space(4.0);

                    ui.horizontal_wrapped(|ui| {
                        let has_rows = !filtered_sockets.is_empty();
                        ui.small(format!(
                            "{}: {}",
                            tr(lang, "К экспорту (строк)", "Rows to export"),
                            filtered_sockets.len()
                        ));
                        if ui
                            .add_enabled(
                                has_rows,
                                egui::Button::new(tr(lang, "Копировать таблицу", "Copy Table")).small(),
                            )
                            .clicked()
                        {
                            let txt = format_sockets_table_txt(&filtered_sockets);
                            ui.ctx().copy_text(txt);
                            logger::log_action(
                                "NET",
                                &format!("Скопирована таблица сокетов ({} строк)", filtered_sockets.len()),
                            );
                            self.set_toast(tr(
                                lang,
                                "Таблица процессов и IP скопирована в буфер!",
                                "Process & IP table copied!",
                            ));
                        }
                        if ui
                            .add_enabled(
                                has_rows,
                                egui::Button::new(tr(lang, "Экспорт CSV", "Export CSV")).small(),
                            )
                            .clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_file_name("syspulse_sockets.csv")
                                .add_filter("CSV", &["csv"])
                                .save_file()
                            {

                                let csv = format!("\u{FEFF}{}", format_sockets_table_csv(&filtered_sockets));
                                if fs::write(&path, csv).is_ok() {
                                    logger::log_action(
                                        "NET",
                                        &format!("Экспортированы сокеты в CSV: {}", path.display()),
                                    );
                                    self.set_toast(format!("CSV сохранён: {}", path.display()));
                                }
                            }
                        }
                        if ui
                            .add_enabled(
                                has_rows,
                                egui::Button::new(tr(lang, "Экспорт таблицы (.txt)", "Export Table (.txt)")).small(),
                            )
                            .clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_file_name("syspulse_sockets.txt")
                                .add_filter("Text", &["txt", "md"])
                                .save_file()
                            {
                                let txt = format_sockets_table_txt(&filtered_sockets);
                                if fs::write(&path, txt).is_ok() {
                                    logger::log_action(
                                        "NET",
                                        &format!("Экспортированы сокеты в TXT: {}", path.display()),
                                    );
                                    self.set_toast(format!("Таблица сохранена: {}", path.display()));
                                }
                            }
                        }
                    });

                    ui.add_space(4.0);

                    ScrollArea::vertical()
                        .id_salt("net_socket_rows")
                        .max_height(340.0)
                        .auto_shrink([false, false])
                        .show_rows(ui, 22.0, filtered_sockets.len(), |ui, row_range| {
                            for idx in row_range {
                                let r = &filtered_sockets[idx];
                                let exe_opt = exe_by_pid
                                    .get(&r.pid)
                                    .or_else(|| exe_by_name.get(&r.process_name.to_lowercase()))
                                    .cloned();
                                let icon_tid = exe_opt
                                    .as_deref()
                                    .and_then(|ep| self.get_or_load_exe_icon(&ctx_net, ep));
                                ui.horizontal(|ui| {
                                    ui.set_height(22.0);
                                    let (ir, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                                    if let Some(tid) = icon_tid {
                                        ui.painter().image(
                                            tid,
                                            ir,
                                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                            Color32::WHITE,
                                        );
                                    }
                                    ui.monospace(format!(
                                        "{:<3} {:<18} {:<21} -> {:<21} {:<11} [{}]",
                                        r.protocol, r.process_name, r.local_addr, r.remote_addr, r.state, r.scope
                                    ));
                                    if r.scope == "WAN" {
                                        let ip = crate::net_monitor::extract_remote_ip(&r.remote_addr);
                                        if !ip.is_empty() && ui.small_button("VT").clicked() {
                                            open_shell_target(&format!("https://www.virustotal.com/gui/ip-address/{}", ip));
                                        }
                                    }
                                });
                            }
                        });
                });
            }
            NetSubTab::Events => {
                card_frame(mode).show(ui, |ui| {
                    ui.heading(tr(lang, "Хронологический журнал сетевых соединений", "Connection Event Log"));
                    ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
                        if self.net_events.is_empty() {
                            ui.label(tr(lang, "Новых сетевых событий пока не зафиксировано.", "No new connection events yet."));
                        } else {
                            for ev in &self.net_events {
                                let color = if ev.kind.contains("НОВОЕ") {
                                    Color32::from_rgb(34, 197, 94)
                                } else {
                                    Color32::from_rgb(148, 163, 184)
                                };
                                ui.colored_label(color, format!("[{}] {} {}", ev.time, ev.kind, ev.summary));
                            }
                        }
                    });
                });
            }
            NetSubTab::PingDns => {
                card_frame(mode).show(ui, |ui| {
                    ui.heading(tr(lang, "Диагностика сети: Роутер vs Провайдер", "Network Diagnostics: Router vs ISP"));
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !self.net_ping_busy,
                                egui::Button::new(if self.net_ping_busy {
                                    tr(lang, "Измерение пинга...", "Testing Ping...")
                                } else {
                                    tr(lang, "Запустить тест Пинг / Джиттер", "Run Ping / Jitter Test")
                                }),
                            )
                            .clicked()
                        {
                            self.net_ping_busy = true;
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let _ = tx.send(BgMsg::PingDone(run_ping_diagnostics()));
                            });
                        }

                        if ui.button(tr(lang, "Сбросить DNS-кэш (flushdns)", "Flush DNS Cache")).clicked() {
                            self.net_dns_msg = flush_dns_cache();
                            logger::log_action("NET", &self.net_dns_msg);
                        }
                    });

                    if !self.net_dns_msg.is_empty() {
                        ui.colored_label(Color32::from_rgb(56, 189, 248), &self.net_dns_msg);
                    }

                    if let Some(p) = &self.net_ping {
                        ui.add_space(6.0);
                        ui.label(format!(
                            "Шлюз роутера ({}): средний = {:?} мс | джиттер = {:?} мс | потери = {}%",
                            p.gateway_ip, p.gateway_avg_ms, p.gateway_jitter_ms, p.gateway_loss_pct
                        ));
                        ui.label(format!(
                            "Внешний узел ({}): средний = {:?} мс | джиттер = {:?} мс | потери = {}%",
                            p.external_host, p.external_avg_ms, p.external_jitter_ms, p.external_loss_pct
                        ));
                        ui.strong(&p.verdict);
                    }
                });
            }
            NetSubTab::AdapterDump => {
                card_frame(mode).show(ui, |ui| {
                    ui.heading(tr(
                        lang,
                        "Полный дамп сетевых адаптеров и настроек (диагностика после VPN)",
                        "Full Network Adapter & Routing Dump (VPN Diagnostics)",
                    ));
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Собирает адаптеры, IP/DNS, правила NRPT, системный прокси WinINET/WinHTTP, таблицу маршрутизации, MTU и параметры TCP/IP (только чтение).",
                            "Collects adapters, IP/DNS, NRPT rules, WinINET/WinHTTP proxy, routing table, MTU and TCP/IP global settings (read-only).",
                        ))
                        .size(13.0)
                        .color(Color32::from_rgb(148, 163, 184)),
                    );
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                !self.net_dump_busy,
                                egui::Button::new(if self.net_dump_busy {
                                    tr(lang, "Сбор дампа сети...", "Collecting dump...")
                                } else {
                                    tr(lang, "Снять полный дамп сети", "Collect Full Network Dump")
                                }),
                            )
                            .clicked()
                        {
                            self.net_dump_busy = true;
                            logger::log_action("NET", "Запущен сбор полного дампа сетевых адаптеров");
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let _ = tx.send(BgMsg::NetDumpDone(collect_network_adapter_dump()));
                            });
                        }

                        if let Some(d) = self.net_dump.clone() {
                            if ui.button(tr(lang, "Копировать дамп", "Copy Dump")).clicked() {
                                ui.ctx().copy_text(d.full_text.clone());
                                self.set_toast(tr(lang, "Полный дамп сети скопирован в буфер!", "Network dump copied!"));
                            }
                            if ui.button(tr(lang, "Сохранить в файл (.txt)", "Save to File (.txt)")).clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .set_file_name("syspulse_network_dump.txt")
                                    .add_filter("Text", &["txt"])
                                    .save_file()
                                {
                                    if fs::write(&path, &d.full_text).is_ok() {
                                        self.set_toast(format!("Дамп сети сохранён: {}", path.display()));
                                    }
                                }
                            }
                        }
                    });

                    if let Some(d) = self.net_dump.clone() {
                        ui.add_space(8.0);
                        if d.warnings.is_empty() {
                            ui.colored_label(
                                Color32::from_rgb(34, 197, 94),
                                tr(
                                    lang,
                                    "Признаков зависшего прокси, правил NRPT или конфликта шлюзов не обнаружено.",
                                    "No lingering proxy, NRPT rules, or default gateway conflicts detected.",
                                ),
                            );
                        } else {
                            ui.colored_label(
                                Color32::from_rgb(251, 191, 36),
                                tr(lang, "Обнаружены возможные следы/конфликты VPN:", "Possible VPN leftovers/conflicts detected:"),
                            );
                            for w in &d.warnings {
                                ui.colored_label(Color32::from_rgb(251, 191, 36), format!("• {}", w));
                            }
                        }

                        ui.add_space(6.0);
                        let p = palette();
                        Frame::new()
                            .fill(p.surface_hi)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ScrollArea::both()
                                    .id_salt("net_adapter_dump_scroll")
                                    .max_height(360.0)
                                    .auto_shrink([false, false])
                                    .scroll_bar_visibility(
                                        egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                                    )
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&d.full_text).monospace().size(12.5),
                                            )
                                            .selectable(true),
                                        );
                                    });
                            });
                    }
                });
            }
        }
    }

    fn refresh_processes_now(&mut self) {
        self.proc_last_poll = Instant::now();
        self.proc_list = collect_processes(&mut self.live_sys);
        self.proc_cache_dirty = true;
    }

    fn toggle_proc_sort(&mut self, target: ProcessSort) {
        if self.proc_sort == target {
            self.proc_sort_asc = !self.proc_sort_asc;
        } else {
            self.proc_sort = target;

            self.proc_sort_asc = matches!(target, ProcessSort::Name | ProcessSort::Type);
        }
        self.proc_cache_dirty = true;
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();

        if self.proc_list.is_empty() {
            self.refresh_processes_now();
        }

        card_frame(mode).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(with_icon(icons::REFRESH, tr(lang, "Обновить", "Refresh")))
                    .clicked()
                {
                    self.refresh_processes_now();
                }
                ui.checkbox(
                    &mut self.proc_auto_refresh,
                    tr(lang, "Автообновление (2с)", "Auto-refresh (2s)"),
                );
                ui.label(tr(lang, "Поиск (имя / PID / путь):", "Filter:"));
                if ui.text_edit_singleline(&mut self.proc_filter).changed() {
                    self.proc_cache_dirty = true;
                }
                if ui
                    .checkbox(
                        &mut self.proc_hide_system,
                        tr(lang, "Скрыть системные", "Hide system"),
                    )
                    .changed()
                {
                    self.proc_cache_dirty = true;
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.small(tr(lang, "Сортировка:", "Sort by:"));
                let arrow = if self.proc_sort_asc { " ▲" } else { " ▼" };
                for (kind, ru, en) in [
                    (ProcessSort::Cpu, "CPU %", "CPU %"),
                    (ProcessSort::Ram, "RAM (МБ)", "RAM (MB)"),
                    (ProcessSort::Name, "Имя", "Name"),
                    (ProcessSort::Type, "Тип (USR/SYS)", "Type (USR/SYS)"),
                ] {
                    let active = self.proc_sort == kind;
                    let lbl = if active {
                        format!("{}{}", tr(lang, ru, en), arrow)
                    } else {
                        tr(lang, ru, en).to_string()
                    };
                    if chip(ui, &lbl, active).clicked() {
                        self.toggle_proc_sort(kind);
                    }
                }
                ui.add_space(6.0);
                if chip(ui, tr(lang, "Дерево (PID/PPID)", "Tree (PID/PPID)"), self.proc_tree_view).clicked() {
                    self.proc_tree_view = !self.proc_tree_view;
                    self.proc_cache_dirty = true;
                }
                ui.small(format!(
                    " | {}: {}",
                    tr(lang, "Всего процессов", "Total"),
                    self.proc_list.len()
                ));
            });

            if !self.proc_status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(p.accent, &self.proc_status_msg);
            }
        });

        ui.add_space(8.0);

        if self.proc_cache_dirty {
            let filtered = filter_and_sort_processes(
                &self.proc_list,
                &self.proc_filter,
                self.proc_hide_system,
                self.proc_sort,
                self.proc_sort_asc,
            );
            self.proc_display_cache = if self.proc_tree_view {
                build_process_tree(&filtered)
            } else {
                filtered.into_iter().map(|e| (e, 0)).collect()
            };
            self.proc_cache_dirty = false;
        }
        let display_rows = self.proc_display_cache.clone();

        let table_h = (ui.ctx().content_rect().height() - 250.0).clamp(320.0, 920.0);

        let mut pending_scan: Option<PathBuf> = None;
        let mut pending_sockets: Option<String> = None;

        card_frame(mode).show(ui, |ui| {
            let total_w = ui.available_width();
            let w_pid = 64.0_f32;
            let w_icon = 24.0_f32;
            let w_name = 210.0_f32;
            let w_cpu = 72.0_f32;
            let w_ram = 96.0_f32;
            let w_tag = 52.0_f32;
            let w_path = (total_w - (w_pid + w_icon + w_name + w_cpu + w_ram + w_tag + 48.0)).max(120.0);

            let (hdr_rect, _) = ui.allocate_exact_size(egui::vec2(total_w, 24.0), egui::Sense::hover());
            let hdr_font = FontId::proportional(12.5);
            let arrow = if self.proc_sort_asc { " ▲" } else { " ▼" };
            let mut hx = hdr_rect.min.x + 8.0;
            ui.painter().text(
                egui::pos2(hx + w_pid - 8.0, hdr_rect.center().y),
                egui::Align2::RIGHT_CENTER,
                "PID",
                hdr_font.clone(),
                p.text_dim,
            );
            hx += w_pid + w_icon;

            let mut clicked_sort: Option<ProcessSort> = None;
            let mut draw_sort_hdr = |ui: &mut egui::Ui, x0: f32, w: f32, right_align: bool, kind: ProcessSort, text: &str| {
                let r = egui::Rect::from_min_size(egui::pos2(x0, hdr_rect.min.y), egui::vec2(w, hdr_rect.height()));
                let resp = ui.interact(r, ui.id().with(("proc_hdr", kind as u8)), egui::Sense::click());
                let active = self.proc_sort == kind;
                if resp.hovered() {
                    ui.painter().rect_filled(r, CornerRadius::same(5), p.surface_hi);
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                let lbl = if active { format!("{}{}", text, arrow) } else { text.to_string() };
                let col = if active { p.accent } else if resp.hovered() { p.text } else { p.text_dim };
                let (pos, align) = if right_align {
                    (egui::pos2(r.max.x - 8.0, r.center().y), egui::Align2::RIGHT_CENTER)
                } else {
                    (egui::pos2(r.min.x, r.center().y), egui::Align2::LEFT_CENTER)
                };
                ui.painter().text(pos, align, lbl, hdr_font.clone(), col);
                if resp.clicked() {
                    clicked_sort = Some(kind);
                }
            };

            draw_sort_hdr(ui, hx, w_name, false, ProcessSort::Name, tr(lang, "Процесс", "Process"));
            hx += w_name;
            draw_sort_hdr(ui, hx, w_cpu, true, ProcessSort::Cpu, "CPU %");
            hx += w_cpu;
            draw_sort_hdr(ui, hx, w_ram, true, ProcessSort::Ram, tr(lang, "RAM (МБ)", "RAM (MB)"));
            hx += w_ram + 8.0;
            draw_sort_hdr(ui, hx, w_tag, false, ProcessSort::Type, tr(lang, "Тип", "Type"));
            hx += w_tag;
            ui.painter().text(
                egui::pos2(hx, hdr_rect.center().y),
                egui::Align2::LEFT_CENTER,
                tr(lang, "Путь к .exe", "Executable path"),
                hdr_font,
                p.text_dim,
            );
            if let Some(s) = clicked_sort {
                self.toggle_proc_sort(s);
            }
            ui.separator();

            let ctx = ui.ctx().clone();
            let mono_font = FontId::monospace(12.5);
            let body_font = FontId::proportional(13.5);
            let row_h = 26.0_f32;

            let vis_count = display_rows.len();
            ScrollArea::vertical()
                .id_salt("processes_table_scroll")
                .max_height(table_h)
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show_rows(ui, row_h, vis_count, |ui, row_range| {
                    let row_w = ui.available_width().max(total_w - 16.0);
                    let dyn_path_w = (row_w - (w_pid + w_icon + w_name + w_cpu + w_ram + w_tag + 28.0)).max(100.0);
                    let max_path_chars = ((dyn_path_w / 7.2) as usize).max(16);

                    for idx in row_range {
                        let (proc_item, depth) = &display_rows[idx];
                        let is_sel = self.proc_selected_pid == Some(proc_item.pid);
                        let (row_rect, resp) = ui.allocate_exact_size(egui::vec2(row_w, row_h), egui::Sense::click());

                        if resp.clicked() {
                            self.proc_selected_pid = Some(proc_item.pid);
                        }

                        let rp = ui.painter();
                        if is_sel {
                            rp.rect_filled(row_rect, CornerRadius::same(7), p.accent_soft);
                            rp.rect_stroke(row_rect, CornerRadius::same(7), Stroke::new(1.0_f32, p.accent), egui::StrokeKind::Inside);
                            let bar = egui::Rect::from_min_size(
                                egui::pos2(row_rect.min.x + 2.0, row_rect.min.y + 4.0),
                                egui::vec2(3.0, row_rect.height() - 8.0),
                            );
                            rp.rect_filled(bar, CornerRadius::same(2), p.accent);
                        } else if resp.hovered() {
                            rp.rect_filled(row_rect, CornerRadius::same(7), p.surface_hi);
                        }

                        let main_col = if proc_item.is_system && !is_sel { p.text_dim } else { p.text };
                        let mut x = row_rect.min.x + 8.0;
                        let cy = row_rect.center().y;

                        rp.text(
                            egui::pos2(x + w_pid - 8.0, cy),
                            egui::Align2::RIGHT_CENTER,
                            proc_item.pid.to_string(),
                            mono_font.clone(),
                            p.text_dim,
                        );
                        x += w_pid;

                        let icon_rect = egui::Rect::from_center_size(egui::pos2(x + w_icon * 0.5 - 2.0, cy), egui::vec2(16.0, 16.0));
                        if !proc_item.exe_path.is_empty() {
                            if !self.proc_icon_cache.contains_key(&proc_item.exe_path) && self.proc_icon_cache.len() < 400 {
                                let tex = extract_exe_icon_rgba(&proc_item.exe_path).map(|(w, h, rgba)| {
                                    let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
                                    ctx.load_texture(
                                        format!("proc_icon_{}", proc_item.exe_path),
                                        img,
                                        egui::TextureOptions::LINEAR,
                                    )
                                });
                                self.proc_icon_cache.insert(proc_item.exe_path.clone(), tex);
                            }
                            if let Some(Some(tex)) = self.proc_icon_cache.get(&proc_item.exe_path) {
                                rp.image(
                                    tex.id(),
                                    icon_rect,
                                    egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                    Color32::WHITE,
                                );
                            }
                        } else {
                            rp.rect_filled(icon_rect.shrink(3.0), CornerRadius::same(3), p.border);
                        }
                        x += w_icon;

                        let prefixed_name = if *depth > 0 {
                            format!("{}└─ {}", "  ".repeat(depth.saturating_sub(1)), proc_item.name)
                        } else {
                            proc_item.name.clone()
                        };
                        let short_name = truncate_middle(&prefixed_name, 26);
                        rp.text(
                            egui::pos2(x, cy),
                            egui::Align2::LEFT_CENTER,
                            short_name,
                            body_font.clone(),
                            main_col,
                        );
                        x += w_name;

                        let cpu_col = if proc_item.cpu_pct >= 15.0 { p.warning } else { main_col };
                        rp.text(
                            egui::pos2(x + w_cpu - 8.0, cy),
                            egui::Align2::RIGHT_CENTER,
                            format!("{:.1}%", proc_item.cpu_pct),
                            mono_font.clone(),
                            cpu_col,
                        );
                        x += w_cpu;

                        let ram_col = if proc_item.ram_mb >= 1024.0 { p.accent } else { main_col };
                        rp.text(
                            egui::pos2(x + w_ram - 8.0, cy),
                            egui::Align2::RIGHT_CENTER,
                            format!("{:.1}", proc_item.ram_mb),
                            mono_font.clone(),
                            ram_col,
                        );
                        x += w_ram + 8.0;

                        let is_paused = self.proc_suspended_pids.contains(&proc_item.pid);
                        let (tag, tag_col) = if is_paused {
                            ("PAUSE", p.warning)
                        } else if proc_item.is_system {
                            ("SYS", p.text_dim)
                        } else {
                            ("USR", p.success)
                        };
                        rp.text(
                            egui::pos2(x, cy),
                            egui::Align2::LEFT_CENTER,
                            tag,
                            mono_font.clone(),
                            tag_col,
                        );
                        x += w_tag;

                        let path_disp = if proc_item.exe_path.is_empty() {
                            "—".to_string()
                        } else {
                            truncate_middle(&proc_item.exe_path, max_path_chars)
                        };
                        rp.text(
                            egui::pos2(x, cy),
                            egui::Align2::LEFT_CENTER,
                            path_disp,
                            mono_font.clone(),
                            p.text_dim,
                        );

                        if !proc_item.exe_path.is_empty() {
                            let _ = w_path;
                            resp.clone().on_hover_text(&proc_item.exe_path);
                        }

                        let p_clone = proc_item.clone();
                        if resp.secondary_clicked() {
                            self.proc_selected_pid = Some(p_clone.pid);
                        }
                        resp.context_menu(|ui| {

                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 2.0);
                            ui.spacing_mut().button_padding = egui::vec2(8.0, 3.0);
                            ui.set_min_width(195.0);
                            ui.style_mut()
                                .text_styles
                                .insert(egui::TextStyle::Button, FontId::proportional(12.5));

                            ui.label(
                                RichText::new(format!("{} (PID {})", p_clone.name, p_clone.pid))
                                    .size(12.5)
                                    .strong()
                                    .color(p.text),
                            );
                            let ppid_txt = p_clone
                                .parent_pid
                                .map(|id| format!("PPID {} · ", id))
                                .unwrap_or_default();
                            ui.label(
                                RichText::new(format!(
                                    "{}{:.1}% CPU · {:.1} МБ · {}",
                                    ppid_txt,
                                    p_clone.cpu_pct,
                                    p_clone.ram_mb,
                                    if p_clone.is_system { "SYS" } else { "USR" }
                                ))
                                .size(11.0)
                                .color(p.text_dim),
                            );
                            ui.separator();

                            if ui.button(RichText::new(tr(lang, "Завершить процесс", "Kill Process")).color(p.danger)).clicked() {
                                self.proc_status_msg = match terminate_process(p_clone.pid, false) {
                                    Ok(m) | Err(m) => m,
                                };
                                self.proc_suspended_pids.remove(&p_clone.pid);
                                logger::log_action("PROCESS", &self.proc_status_msg);
                                ui.close();
                            }
                            if ui.button(RichText::new(tr(lang, "Завершить дерево", "Kill Process Tree")).color(p.danger)).clicked() {
                                self.proc_status_msg = match terminate_process(p_clone.pid, true) {
                                    Ok(m) | Err(m) => m,
                                };
                                self.proc_suspended_pids.remove(&p_clone.pid);
                                logger::log_action("PROCESS", &self.proc_status_msg);
                                ui.close();
                            }
                            ui.separator();
                            if ui.button(tr(lang, "Заморозить (Suspend)", "Suspend")).clicked() {
                                match set_process_suspended(p_clone.pid, true) {
                                    Ok(m) => {
                                        self.proc_suspended_pids.insert(p_clone.pid);
                                        self.proc_status_msg = m;
                                    }
                                    Err(m) => self.proc_status_msg = m,
                                }
                                logger::log_action("PROCESS", &self.proc_status_msg);
                                ui.close();
                            }
                            if ui.button(tr(lang, "Разморозить (Resume)", "Resume")).clicked() {
                                match set_process_suspended(p_clone.pid, false) {
                                    Ok(m) => {
                                        self.proc_suspended_pids.remove(&p_clone.pid);
                                        self.proc_status_msg = m;
                                    }
                                    Err(m) => self.proc_status_msg = m,
                                }
                                logger::log_action("PROCESS", &self.proc_status_msg);
                                ui.close();
                            }

                            ui.menu_button(tr(lang, "Приоритет CPU", "CPU Priority"), |ui| {
                                for (cls, label) in [
                                    (PRIORITY_IDLE, "Низкий"),
                                    (PRIORITY_BELOW_NORMAL, "Ниже норм."),
                                    (PRIORITY_NORMAL, "Обычный"),
                                    (PRIORITY_ABOVE_NORMAL, "Выше норм."),
                                    (PRIORITY_HIGH, "Высокий"),
                                ] {
                                    if ui.button(label).clicked() {
                                        self.proc_status_msg = match set_process_priority(p_clone.pid, cls, label) {
                                            Ok(m) | Err(m) => m,
                                        };
                                        logger::log_action("PROCESS", &self.proc_status_msg);
                                        ui.close();
                                    }
                                }
                            });

                            ui.menu_button(tr(lang, "Привязка ядер (Affinity)", "CPU Affinity"), |ui| {
                                let cpus = self.live_sys.cpus().len().clamp(1, 64);
                                let full_mask: usize = if cpus >= usize::BITS as usize {
                                    usize::MAX
                                } else {
                                    (1usize << cpus) - 1
                                };
                                let half = (cpus / 2).max(1);
                                let first_half: usize = (1usize << half) - 1;
                                let second_half: usize = full_mask ^ first_half;
                                let first_four: usize = if cpus >= 4 { 0b1111 } else { full_mask };

                                for (mask, label) in [
                                    (full_mask, "Все ядра"),
                                    (first_half, "Первая половина ядер"),
                                    (second_half, "Вторая половина ядер"),
                                    (first_four, "Только ядра 0–3"),
                                ] {
                                    if mask != 0 && ui.button(label).clicked() {
                                        self.proc_status_msg = match set_process_affinity(p_clone.pid, mask, label) {
                                            Ok(m) | Err(m) => m,
                                        };
                                        logger::log_action("PROCESS", &self.proc_status_msg);
                                        ui.close();
                                    }
                                }
                            });

                            ui.menu_button(tr(lang, "Эко-режим (EcoQoS)", "Efficiency Mode (EcoQoS)"), |ui| {
                                if ui.button(tr(lang, "Включить EcoQoS", "Enable EcoQoS")).clicked() {
                                    self.proc_status_msg = match set_process_ecoqos(p_clone.pid, true) {
                                        Ok(m) | Err(m) => m,
                                    };
                                    logger::log_action("PROCESS", &self.proc_status_msg);
                                    ui.close();
                                }
                                if ui.button(tr(lang, "Выключить EcoQoS", "Disable EcoQoS")).clicked() {
                                    self.proc_status_msg = match set_process_ecoqos(p_clone.pid, false) {
                                        Ok(m) | Err(m) => m,
                                    };
                                    logger::log_action("PROCESS", &self.proc_status_msg);
                                    ui.close();
                                }
                            });

                            ui.separator();
                            if !p_clone.exe_path.is_empty() {
                                if ui.button(tr(lang, "Открыть папку (.exe)", "Reveal in Explorer")).clicked() {
                                    reveal_in_explorer(&PathBuf::from(&p_clone.exe_path));
                                    ui.close();
                                }
                                if ui
                                    .button(tr(lang, "Проверить (.exe + VirusTotal)", "Scan (.exe + VT)"))
                                    .clicked()
                                {
                                    pending_scan = Some(PathBuf::from(&p_clone.exe_path));
                                    ui.close();
                                }
                            }
                            if ui.button(tr(lang, "Показать сокеты процесса", "View Process Sockets")).clicked() {
                                pending_sockets = Some(p_clone.name.clone());
                                ui.close();
                            }

                            ui.separator();
                            if ui.button(tr(lang, "Копировать PID", "Copy PID")).clicked() {
                                ui.ctx().copy_text(p_clone.pid.to_string());
                                ui.close();
                            }
                            if !p_clone.exe_path.is_empty()
                                && ui.button(tr(lang, "Копировать путь", "Copy Path")).clicked()
                            {
                                ui.ctx().copy_text(p_clone.exe_path.clone());
                                ui.close();
                            }
                            if !p_clone.cmd_line.is_empty()
                                && ui.button(tr(lang, "Копировать командную строку", "Copy Command Line")).clicked()
                            {
                                ui.ctx().copy_text(p_clone.cmd_line.clone());
                                ui.close();
                            }

                            ui.separator();
                            if ui.button(tr(lang, "Свойства…", "Properties…")).clicked() {
                                self.open_process_properties(p_clone.pid);
                                ui.close();
                            }
                        });
                    }
                });
        });

        if let Some(path) = pending_scan {
            let api_key = self.settings.vt_api_key.trim().to_string();
            self.tab_fade_from = Some(self.active_tab);
            self.active_tab = MainTab::Security;
            self.tab_switch_at = Some(Instant::now());
            self.sec_subtab = SecuritySubTab::ThreatsTools;
            self.file_check_err = None;
            logger::log_action("PROCESS", &format!("Отправка на проверку (хэш + VT): {}", path.display()));
            let tx = self.bg_tx.clone();
            thread::spawn(move || {
                let res = inspect_file_hashes_and_signature(&path)
                    .map(|mut fc| {
                        if !api_key.is_empty() {
                            fc.vt_api_summary = Some(query_or_upload_virustotal(&fc.sha256, Some(&path), &api_key));
                        }
                        fc
                    })
                    .map_err(|e| e.to_string());
                let _ = tx.send(BgMsg::FileCheckDone(res));
            });
        }
        if let Some(pname) = pending_sockets {
            self.tab_fade_from = Some(self.active_tab);
            self.active_tab = MainTab::Network;
            self.tab_switch_at = Some(Instant::now());
            self.net_subtab = NetSubTab::Sockets;
            self.net_selected_procs.clear();
            self.net_selected_procs.insert(pname);
            self.refresh_network_now();
        }
    }

    fn get_or_load_exe_icon(&mut self, ctx: &egui::Context, exe_path: &str) -> Option<egui::TextureId> {
        if exe_path.is_empty() {
            return None;
        }
        if !self.proc_icon_cache.contains_key(exe_path) && self.proc_icon_cache.len() < 400 {
            let tex = extract_exe_icon_rgba(exe_path).map(|(w, h, rgba)| {
                let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
                ctx.load_texture(
                    format!("proc_icon_{}", exe_path),
                    img,
                    egui::TextureOptions::LINEAR,
                )
            });
            self.proc_icon_cache.insert(exe_path.to_string(), tex);
        }
        self.proc_icon_cache
            .get(exe_path)
            .and_then(|opt| opt.as_ref().map(|t| t.id()))
    }

    fn open_process_properties(&mut self, pid: u32) {
        self.proc_props_pid = Some(pid);
        self.proc_props_opened_at = Some(Instant::now());
        self.proc_prop_tab = ProcPropTab::General;
        self.proc_prop_tab_from = None;
        self.proc_prop_tab_switch_at = None;
        self.proc_prop_details = query_process_details(pid);
        self.proc_prop_modules = list_process_modules(pid);
        self.proc_prop_modules_filter.clear();
        self.proc_prop_threads = list_process_threads(pid);
        self.proc_prop_services.clear();
        self.proc_prop_cmd_heur = None;

        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let services = list_services_for_pid(pid);
            let _ = tx.send(BgMsg::ProcServicesDone { pid, services });
        });

        if let Some(p) = self.proc_list.iter().find(|x| x.pid == pid) {

            if !p.cmd_line.is_empty() {
                let rep = analyze_script_or_command_heuristics(&p.cmd_line, &p.name);
                if rep.risk_score >= 25 {
                    self.proc_prop_cmd_heur = Some(rep);
                }
            }
            if !p.exe_path.is_empty() && !self.proc_hash_cache.contains_key(&p.exe_path) {
                let exe_path = p.exe_path.clone();
                let path = PathBuf::from(&exe_path);
                let tx2 = self.bg_tx.clone();
                thread::spawn(move || {
                    if let Ok(info) = inspect_file_hashes_and_signature(&path) {
                        let _ = tx2.send(BgMsg::ProcHashDone { exe_path, info });
                    }
                });
            }
        }
    }

    fn trigger_private_hw_scan(&mut self) {
        if self.priv_hw_busy {
            return;
        }
        self.priv_hw_busy = true;
        let tx = self.bg_tx.clone();
        thread::spawn(move || {
            let inv = collect_private_hardware_inventory();
            let _ = tx.send(BgMsg::PrivateHwDone(inv));
        });
    }

    fn render_private_hardware_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.settings.lang;
        let mode = self.settings.theme;
        let p = palette();

        if self.priv_hw.is_none() && !self.priv_hw_busy {
            self.trigger_private_hw_scan();
        }

        card_frame(mode).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                status_pill(ui, "LOCAL-ONLY", p.warning, true);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Приватная вкладка: серийные номера, UUID и MAC-адреса НИКОГДА не попадают в «Отчёт для ИИ», HTML-паспорт, JSON-снимки или логи.",
                        "Private Local-Only view: serial numbers, UUIDs and MAC addresses are NEVER exported to AI Report, HTML Passport, JSON snapshots or logs.",
                    ))
                    .size(12.5)
                    .color(p.text_dim),
                );
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let btn_lbl = if self.priv_hw_busy {
                    tr(lang, "Сканирование SMBIOS / WMI...", "Scanning SMBIOS / WMI...").to_string()
                } else {
                    with_icon(icons::REFRESH, tr(lang, "Обновить инвентаризацию", "Refresh Inventory"))
                };
                if ui.add_enabled(!self.priv_hw_busy, egui::Button::new(btn_lbl)).clicked() {
                    self.trigger_private_hw_scan();
                }
                if chip(
                    ui,
                    tr(lang, "Скрыть серийники (для демо)", "Mask Serials (Demo)"),
                    self.priv_hw_mask,
                )
                .clicked()
                {
                    self.priv_hw_mask = !self.priv_hw_mask;
                }
                let mut copied_toast = false;
                if let Some(inv) = &self.priv_hw {
                    if ui.button(with_icon(icons::COPY, tr(lang, "Копировать локально", "Copy Locally"))).clicked() {
                        let txt = format_private_inventory_text(inv, self.priv_hw_mask);
                        ui.ctx().copy_text(txt);
                        copied_toast = true;
                    }
                    ui.small(format!(" | {}: {}", tr(lang, "Снимок", "Captured"), inv.collected_at));
                }
                if copied_toast {
                    self.set_toast(tr(
                        lang,
                        "Приватная спецификация скопирована в буфер обмена.",
                        "Private hardware inventory copied to clipboard.",
                    ));
                }
            });
        });

        ui.add_space(8.0);

        let Some(inv) = self.priv_hw.as_ref() else {
            card_frame(mode).show(ui, |ui| {
                ui.label(RichText::new(tr(lang, "Сбор полных сведений SMBIOS / WMI / EDID...", "Collecting SMBIOS / WMI / EDID data...")).color(p.text_dim));
            });
            return;
        };

        let hide = self.priv_hw_mask;

        card_frame(mode).show(ui, |ui| {
            ui.heading(tr(lang, "Система, SMBIOS, Материнская плата и BIOS", "System, SMBIOS, Motherboard & BIOS"));
            ui.add_space(4.0);
            egui::Grid::new("priv_hw_sys_grid")
                .num_columns(2)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(tr(lang, "Система", "System")).color(p.text_dim));
                    ui.label(RichText::new(format!("{} {}", inv.system_vendor, inv.system_product)).strong().color(p.text));
                    ui.end_row();

                    ui.label(RichText::new("SMBIOS UUID").color(p.text_dim));
                    ui.add(egui::Label::new(RichText::new(mask_sensitive(&inv.smbios_uuid, hide)).monospace().color(p.accent)).selectable(true));
                    ui.end_row();

                    ui.label(RichText::new(tr(lang, "Материнская плата", "Motherboard")).color(p.text_dim));
                    ui.label(RichText::new(format!("{} {}", inv.board_vendor, inv.board_product)).strong().color(p.text));
                    ui.end_row();

                    ui.label(RichText::new(tr(lang, "Серийный номер платы", "Board S/N")).color(p.text_dim));
                    ui.add(egui::Label::new(RichText::new(mask_sensitive(&inv.board_serial, hide)).monospace().color(p.text)).selectable(true));
                    ui.end_row();

                    ui.label(RichText::new("BIOS").color(p.text_dim));
                    ui.label(RichText::new(format!("{} {} ({})", inv.bios_vendor, inv.bios_version, inv.bios_date)).color(p.text));
                    ui.end_row();

                    ui.label(RichText::new("BIOS S/N").color(p.text_dim));
                    ui.add(egui::Label::new(RichText::new(mask_sensitive(&inv.bios_serial, hide)).monospace().color(p.text)).selectable(true));
                    ui.end_row();

                    ui.label(RichText::new("CPU").color(p.text_dim));
                    ui.label(RichText::new(format!("{}  ({} | {})", inv.cpu_name, inv.cpu_cores_threads, inv.cpu_l2_l3)).strong().color(p.text));
                    ui.end_row();

                    ui.label(RichText::new(tr(lang, "Сокет / ProcessorId", "Socket / ProcessorId")).color(p.text_dim));
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{}  |  {}", inv.cpu_socket, mask_sensitive(&inv.cpu_id, hide)))
                                .monospace()
                                .color(p.text),
                        )
                        .selectable(true),
                    );
                    ui.end_row();
                });
        });

        ui.add_space(8.0);

        card_frame(mode).show(ui, |ui| {
            ui.heading(format!(
                "{} ({})",
                tr(lang, "Модули оперативной памяти (RAM)", "Memory Modules (RAM)"),
                inv.ram_sticks.len()
            ));
            ui.add_space(4.0);
            if inv.ram_sticks.is_empty() {
                ui.label(RichText::new("Нет данных WMI по планкам ОЗУ.").color(p.text_dim));
            } else {
                for pair in inv.ram_sticks.chunks(2) {
                    let cols_n = pair.len().max(1);
                    ui.columns(cols_n, |cols| {
                        for (idx, r) in pair.iter().enumerate() {
                            bento_subcard_frame().show(&mut cols[idx], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.strong(format!("[{}] {:.0} ГБ", r.slot, r.capacity_gb));
                                        ui.label(RichText::new(format!("{} {}", r.manufacturer, r.part_number)).color(p.accent));
                                    });
                                    ui.label(
                                        RichText::new(format!(
                                            "{} МГц (раб. {} МГц, {} мВ)",
                                            r.speed_mhz, r.configured_mhz, r.voltage_mv
                                        ))
                                        .size(12.0)
                                        .color(p.text_dim),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("S/N: {}", mask_sensitive(&r.serial, hide)))
                                                .monospace()
                                                .size(12.0)
                                                .color(p.text),
                                        )
                                        .selectable(true),
                                    );
                                });
                            });
                        }
                    });
                    ui.add_space(4.0);
                }
            }
        });

        ui.add_space(8.0);

        ui.columns(2, |cols| {

            cols[0].with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame(mode).show(ui, |ui| {
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.set_width(ui.available_width());
                        ui.heading(format!("{} ({})", tr(lang, "Накопители", "Storage Drives"), inv.disks.len()));
                        ui.add_space(4.0);
                        for d in &inv.disks {
                            bento_subcard_frame().show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.strong(format!("{} ({:.0} ГБ)", d.model, d.size_gb));
                                    ui.label(RichText::new(format!("{} | FW: {}", d.interface_type, d.firmware)).size(12.0).color(p.text_dim));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("S/N: {}", mask_sensitive(&d.serial, hide)))
                                                .monospace()
                                                .size(12.0)
                                                .color(p.accent),
                                        )
                                        .selectable(true),
                                    );
                                });
                            });
                            ui.add_space(4.0);
                        }
                    });
                });

                ui.add_space(8.0);

                card_frame(mode).show(ui, |ui| {
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.set_width(ui.available_width());
                        ui.heading(format!(
                            "{} ({})",
                            tr(lang, "Сетевые адаптеры (MAC)", "Physical Network Adapters (MAC)"),
                            inv.nics.len()
                        ));
                        ui.add_space(4.0);
                        for n in &inv.nics {
                            bento_subcard_frame().show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.strong(&n.name);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("MAC: {}", mask_sensitive(&n.mac, hide)))
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(p.accent),
                                            )
                                            .selectable(true),
                                        );
                                        if n.speed_mbps > 0 {
                                            ui.label(RichText::new(format!("({} Мбит/с)", n.speed_mbps)).size(12.0).color(p.text_dim));
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0);
                        }
                    });
                });
            });

            cols[1].with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame(mode).show(ui, |ui| {
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.set_width(ui.available_width());
                        ui.heading(format!("{} ({})", tr(lang, "Мониторы (EDID)", "Monitors (EDID)"), inv.monitors.len()));
                        ui.add_space(4.0);
                        if inv.monitors.is_empty() {
                            ui.label(RichText::new("EDID мониторов не обнаружен.").color(p.text_dim));
                        } else {
                            for m in &inv.monitors {
                                bento_subcard_frame().show(ui, |ui| {
                                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.strong(format!("{} {}", m.manufacturer, m.model));
                                        ui.label(RichText::new(format!("{}: {}", tr(lang, "Год выпуска", "Year"), m.year)).size(12.0).color(p.text_dim));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("S/N: {}", mask_sensitive(&m.serial, hide)))
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(p.accent),
                                            )
                                            .selectable(true),
                                        );
                                    });
                                });
                                ui.add_space(4.0);
                            }
                        }
                    });
                });
            });
        });
    }

    fn render_process_properties_modal(&mut self, ctx: &egui::Context) {
        let Some(pid) = self.proc_props_pid else {
            return;
        };
        let lang = self.settings.lang;
        let p = palette();
        let info = self.proc_list.iter().find(|x| x.pid == pid).cloned();
        let mut open = true;

        let alpha = if !animations_enabled() {
            self.proc_props_opened_at = None;
            1.0
        } else if let Some(at) = self.proc_props_opened_at {
            let elapsed = at.elapsed().as_secs_f32();
            let dur = 0.22_f32;
            if elapsed < dur {
                ctx.request_repaint();
                let t = (elapsed / dur).clamp(0.0, 1.0);
                1.0 - (1.0 - t).powi(3)
            } else {
                self.proc_props_opened_at = None;
                1.0
            }
        } else {
            1.0
        };

        let mut win_frame = Frame::window(&ctx.style());
        if alpha < 0.999 {
            win_frame.fill = win_frame.fill.gamma_multiply(alpha);
            win_frame.stroke.color = win_frame.stroke.color.gamma_multiply(alpha);
            win_frame.shadow.color = win_frame.shadow.color.gamma_multiply(alpha);
        }

        egui::Window::new(
            RichText::new(tr(lang, "Свойства процесса", "Process Properties"))
                .strong()
                .color(p.text),
        )
            .id(egui::Id::new("proc_properties_modal"))
            .frame(win_frame)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([620.0, 440.0])
            .show(ctx, |ui| {
                if alpha < 0.999 {
                    ui.multiply_opacity(alpha);
                }
                let Some(proc_info) = info else {
                    ui.colored_label(
                        p.warning,
                        tr(lang, "Процесс уже завершился.", "Process has exited."),
                    );
                    return;
                };

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&proc_info.name).size(17.0).strong().color(p.text));
                    ui.label(
                        RichText::new(format!("PID {}", proc_info.pid))
                            .monospace()
                            .color(p.accent),
                    );
                    ui.label(
                        RichText::new(if proc_info.is_system { "[Системный]" } else { "[Пользовательский]" })
                            .size(12.0)
                            .color(if proc_info.is_system { p.text_dim } else { p.success }),
                    );
                    if ui.small_button(tr(lang, "↻ Обновить", "↻ Refresh")).clicked() {
                        self.open_process_properties(pid);
                        self.net_sockets = snapshot_sockets();
                    }
                    let is_paused = self.proc_suspended_pids.contains(&pid);
                    let pause_lbl = if is_paused {
                        tr(lang, "▶ Разморозить", "▶ Resume")
                    } else {
                        tr(lang, "⏸ Заморозить", "⏸ Suspend")
                    };
                    if ui.small_button(pause_lbl).clicked() {
                        match set_process_suspended(pid, !is_paused) {
                            Ok(m) => {
                                if is_paused {
                                    self.proc_suspended_pids.remove(&pid);
                                } else {
                                    self.proc_suspended_pids.insert(pid);
                                }
                                self.proc_status_msg = m;
                            }
                            Err(m) => self.proc_status_msg = m,
                        }
                    }
                    if ui.small_button(RichText::new(tr(lang, "✕ Завершить", "✕ Kill")).color(p.danger)).clicked() {
                        self.proc_status_msg = match terminate_process(pid, false) {
                            Ok(m) | Err(m) => m,
                        };
                        self.proc_suspended_pids.remove(&pid);
                        self.refresh_processes_now();
                    }
                });

                let proc_sock_count = self.net_sockets.iter().filter(|s| s.pid == pid).count();
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let cur_tab = self.proc_prop_tab;
                    let mut next_tab: Option<ProcPropTab> = None;
                    if chip(ui, tr(lang, "Общее", "General"), cur_tab == ProcPropTab::General).clicked() {
                        next_tab = Some(ProcPropTab::General);
                    }
                    if chip(ui, &format!("DLL-модули ({})", self.proc_prop_modules.len()), cur_tab == ProcPropTab::Modules).clicked() {
                        next_tab = Some(ProcPropTab::Modules);
                    }
                    if chip(ui, &format!("Потоки ({})", self.proc_prop_threads.len()), cur_tab == ProcPropTab::Threads).clicked() {
                        next_tab = Some(ProcPropTab::Threads);
                    }
                    if chip(ui, &format!("Службы ({})", self.proc_prop_services.len()), cur_tab == ProcPropTab::Services).clicked() {
                        next_tab = Some(ProcPropTab::Services);
                    }
                    if chip(ui, &format!("{} ({})", tr(lang, "Сокеты", "Sockets"), proc_sock_count), cur_tab == ProcPropTab::Sockets).clicked() {
                        self.net_sockets = snapshot_sockets();
                        next_tab = Some(ProcPropTab::Sockets);
                    }
                    if let Some(target) = next_tab {
                        if target != cur_tab {
                            self.proc_prop_tab_from = Some(cur_tab);
                            self.proc_prop_tab = target;
                            self.proc_prop_tab_switch_at = Some(Instant::now());
                        }
                    }
                });
                ui.separator();

                let fade_out_dur = 0.14_f32;
                let fade_in_dur = 0.26_f32;
                let (disp_prop_tab, prop_opacity) = if !animations_enabled() {
                    self.proc_prop_tab_switch_at = None;
                    self.proc_prop_tab_from = None;
                    (self.proc_prop_tab, 1.0)
                } else if let Some(started) = self.proc_prop_tab_switch_at {
                    let elapsed = started.elapsed().as_secs_f32();
                    if elapsed < fade_out_dur {
                        ctx.request_repaint();
                        let t = (elapsed / fade_out_dur).clamp(0.0, 1.0);
                        (self.proc_prop_tab_from.unwrap_or(self.proc_prop_tab), 1.0 - t * t)
                    } else if elapsed < fade_out_dur + fade_in_dur {
                        ctx.request_repaint();
                        let t = ((elapsed - fade_out_dur) / fade_in_dur).clamp(0.0, 1.0);
                        (self.proc_prop_tab, 1.0 - (1.0 - t).powi(3))
                    } else {
                        self.proc_prop_tab_switch_at = None;
                        self.proc_prop_tab_from = None;
                        (self.proc_prop_tab, 1.0)
                    }
                } else {
                    (self.proc_prop_tab, 1.0)
                };
                if prop_opacity < 0.999 {
                    ui.multiply_opacity(prop_opacity);
                }

                match disp_prop_tab {
                    ProcPropTab::General => {
                        let d = &self.proc_prop_details;
                        egui::Grid::new("proc_props_grid")
                            .num_columns(2)
                            .spacing([16.0, 6.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("PID / PPID").color(p.text_dim));
                                ui.label(
                                    RichText::new(format!(
                                        "{} / {}",
                                        proc_info.pid,
                                        proc_info.parent_pid.map(|x| x.to_string()).unwrap_or_else(|| "—".into())
                                    ))
                                    .monospace()
                                    .color(p.text),
                                );
                                ui.end_row();

                                ui.label(RichText::new("CPU / RAM").color(p.text_dim));
                                ui.label(
                                    RichText::new(format!("{:.1}%  |  {:.1} МБ", proc_info.cpu_pct, proc_info.ram_mb))
                                        .monospace()
                                        .color(p.text),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Disk I/O (Read / Write)").color(p.text_dim));
                                ui.label(
                                    RichText::new(format!("{:.2} МБ / {:.2} МБ  (прочих оп.: {})", d.read_mb, d.write_mb, d.other_ops))
                                        .monospace()
                                        .color(p.text),
                                );
                                ui.end_row();

                                ui.label(RichText::new(tr(lang, "Дескрипторы (Handles)", "Handles")).color(p.text_dim));
                                ui.label(RichText::new(d.handle_count.to_string()).monospace().color(p.text));
                                ui.end_row();

                                if let (Some(pm), Some(sm)) = (d.affinity_mask, d.system_mask) {
                                    ui.label(RichText::new("CPU Affinity").color(p.text_dim));
                                    ui.label(RichText::new(format!("0x{:X} / 0x{:X}", pm, sm)).monospace().color(p.text));
                                    ui.end_row();
                                }

                                ui.label(RichText::new(tr(lang, "Путь к .exe", "Executable")).color(p.text_dim));
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(if proc_info.exe_path.is_empty() { "—" } else { &proc_info.exe_path })
                                            .monospace()
                                            .size(12.0)
                                            .color(p.text),
                                    )
                                    .selectable(true)
                                    .wrap(),
                                );
                                ui.end_row();

                                ui.label(RichText::new(tr(lang, "Командная строка", "Command line")).color(p.text_dim));
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(if proc_info.cmd_line.is_empty() { "—" } else { &proc_info.cmd_line })
                                            .monospace()
                                            .size(12.0)
                                            .color(p.text),
                                    )
                                    .selectable(true)
                                    .wrap(),
                                );
                                ui.end_row();
                            });

                        if let Some(hc) = self.proc_hash_cache.get(&proc_info.exe_path) {
                            ui.add_space(6.0);
                            ui.separator();
                            ui.label(RichText::new(format!("Подпись Authenticode: {}", hc.signature_status)).color(p.text));
                            ui.add(egui::Label::new(RichText::new(format!("SHA-256: {}", hc.sha256)).monospace().size(11.5).color(p.text_dim)).selectable(true));
                            ui.add(egui::Label::new(RichText::new(format!("BLAKE3: {}", hc.blake3_hash)).monospace().size(11.5).color(p.text_dim)).selectable(true));
                            if let Some(pe) = &hc.pe_entropy {
                                ui.label(RichText::new(format!("PE-энтропия Шеннона: {:.2} бит/байт ({})", pe.file_entropy, pe.verdict)).size(12.5).color(p.accent));
                            }
                        }
                        if let Some(cmd_heur) = &self.proc_prop_cmd_heur {
                            ui.add_space(6.0);
                            let hcol = if cmd_heur.risk_score >= 60 { p.danger } else { p.warning };
                            bento_subcard_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(format!(
                                        "▲ Офлайн-эвристика командной строки: Риск {}/100",
                                        cmd_heur.risk_score
                                    ))
                                    .strong()
                                    .color(hcol),
                                );
                                for hit in &cmd_heur.hits {
                                    ui.label(RichText::new(format!("• {}", hit.rule)).size(12.0).color(p.text));
                                }
                            });
                        }
                    }
                    ProcPropTab::Modules => {
                        ui.horizontal(|ui| {
                            ui.label(tr(lang, "Фильтр:", "Filter:"));
                            ui.text_edit_singleline(&mut self.proc_prop_modules_filter);
                        });
                        let q = self.proc_prop_modules_filter.to_lowercase();
                        ScrollArea::vertical()
                            .id_salt("proc_modules_scroll")
                            .max_height(300.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if self.proc_prop_modules.is_empty() {
                                    ui.label(RichText::new("Нет доступа к модулям (запустите SysPulse от администратора).").color(p.text_dim));
                                } else {
                                    for m in &self.proc_prop_modules {
                                        if !q.is_empty() && !m.to_lowercase().contains(&q) {
                                            continue;
                                        }
                                        ui.add(egui::Label::new(RichText::new(m).monospace().size(11.5).color(p.text)).selectable(true));
                                    }
                                }
                            });
                    }
                    ProcPropTab::Threads => {
                        ScrollArea::vertical()
                            .id_salt("proc_threads_scroll")
                            .max_height(310.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for t in &self.proc_prop_threads {
                                    ui.monospace(format!("TID {:>6}   |   Base Priority: {:>3}", t.tid, t.base_priority));
                                }
                            });
                    }
                    ProcPropTab::Services => {
                        ScrollArea::vertical()
                            .id_salt("proc_services_scroll")
                            .max_height(310.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if self.proc_prop_services.is_empty() {
                                    ui.label(RichText::new("Службы Windows для этого PID не обнаружены.").color(p.text_dim));
                                } else {
                                    for s in &self.proc_prop_services {
                                        ui.horizontal(|ui| {
                                            ui.strong(&s.name);
                                            ui.colored_label(p.success, format!("[{}]", s.state));
                                            ui.label(RichText::new(&s.display_name).color(p.text_dim));
                                        });
                                    }
                                }
                            });
                    }
                    ProcPropTab::Sockets => {
                        let proc_socks: Vec<SocketRow> = self
                            .net_sockets
                            .iter()
                            .filter(|s| s.pid == pid)
                            .cloned()
                            .collect();
                        ScrollArea::vertical()
                            .id_salt("proc_sockets_scroll")
                            .max_height(310.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if proc_socks.is_empty() {
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Активных сетевых сокетов для этого процесса не найдено.",
                                            "No active network sockets for this process.",
                                        ))
                                        .color(p.text_dim),
                                    );
                                } else {
                                    for s in &proc_socks {
                                        ui.monospace(format!(
                                            "{:<3}  {:<22}  =>  {:<22}  {:<11}  [{}]",
                                            s.protocol, s.local_addr, s.remote_addr, s.state, s.scope
                                        ));
                                    }
                                }
                            });
                    }
                }
            });

        if !open {
            self.proc_props_pid = None;
        }
    }

    fn render_first_run_animations_prompt(&mut self, ctx: &egui::Context) {
        if self.settings.animations_prompted {
            return;
        }
        let lang = self.settings.lang;
        let p = palette();
        egui::Window::new(
            RichText::new(tr(lang, "Плавные анимации интерфейса", "Smooth Interface Animations"))
                .strong()
                .color(p.text),
        )
            .id(egui::Id::new("first_run_animations_prompt"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(440.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "В SysPulse есть плавные анимации переключения вкладок, окон и кнопок. На слабых компьютерах их можно отключить, чтобы снизить нагрузку на CPU и видеокарту.",
                        "SysPulse includes smooth tab, window, and button animations. On low-end PCs you can disable them to reduce CPU/GPU usage.",
                    ))
                    .color(p.text),
                );
                ui.add_space(4.0);
                ui.small(
                    RichText::new(tr(
                        lang,
                        "Выбор всегда можно поменять позже в разделе «Настройки → Оформление».",
                        "You can change this anytime in Settings → Appearance.",
                    ))
                    .color(p.text_dim),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(accent_button(tr(lang, "Включить анимации", "Enable Animations")))
                        .clicked()
                    {
                        self.settings.animations_enabled = true;
                        self.settings.animations_prompted = true;
                        set_animations_enabled(true);
                        self.settings_svc.save(&self.settings);
                    }
                    if ui
                        .button(tr(lang, "Отключить (макс. скорость)", "Disable (Max Speed)"))
                        .clicked()
                    {
                        self.settings.animations_enabled = false;
                        self.settings.animations_prompted = true;
                        set_animations_enabled(false);
                        self.settings_svc.save(&self.settings);
                    }
                });
            });
    }

    fn render_ai_modal(&mut self, ctx: &egui::Context) {
        if !self.show_ai_modal {
            return;
        }
        let lang = self.settings.lang;
        let mut open = self.show_ai_modal;
        let mut changed = false;

        let p = palette();
        egui::Window::new(
            RichText::new(tr(lang, "Подготовка отчёта для анализа нейросетью", "Export Report for AI Analysis"))
                .strong()
                .color(p.text),
        )
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([720.0, 520.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.selectable_value(&mut self.ai_format, AiExportFormat::MarkdownPrompt, "Markdown + Промпт").changed() {
                        changed = true;
                    }
                    if ui.selectable_value(&mut self.ai_format, AiExportFormat::CleanMarkdown, "Чистый Markdown").changed() {
                        changed = true;
                    }
                    if ui.selectable_value(&mut self.ai_format, AiExportFormat::Json, "JSON").changed() {
                        changed = true;
                    }
                });

                if ui
                    .checkbox(
                        &mut self.settings.anonymize_ai_export,
                        tr(lang, "Обезличить данные (скрыть имя пользователя, ПК и IP-адреса)", "Anonymize personal data (user, PC name, IPs)"),
                    )
                    .changed()
                {
                    self.settings_svc.save(&self.settings);
                    changed = true;
                }

                if changed {
                    self.refresh_ai_preview();
                }

                ui.add_space(6.0);
                ScrollArea::vertical()
                    .id_salt("ai_report_preview_scroll")
                    .max_height(360.0)
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                    )
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.ai_preview)
                                .desired_width(f32::INFINITY)
                                .desired_rows(16)
                                .code_editor(),
                        );
                    });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr(lang, "Копировать в буфер", "Copy to Clipboard")).clicked() {
                        ctx.copy_text(self.ai_preview.clone());
                        self.set_toast(tr(lang, "Отчёт для ИИ скопирован в буфер!", "AI Report copied!"));
                    }
                    if ui.button(tr(lang, "Сохранить в файл", "Save to File")).clicked() {
                        let ext = if self.ai_format == AiExportFormat::Json { "json" } else { "md" };
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(format!("syspulse_ai_report.{}", ext))
                            .save_file()
                        {
                            if fs::write(&path, &self.ai_preview).is_ok() {
                                self.set_toast(format!("Сохранено: {}", path.display()));
                            }
                        }
                    }
                });
            });

        self.show_ai_modal = open;
    }

    fn render_confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(dlg) = self.confirm_dialog.clone() else {
            return;
        };

        let mut close = false;
        let p = palette();
        egui::Window::new(RichText::new("Подтверждение действия").strong().color(p.text))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| match &dlg {
                ConfirmDialog::AutoFix { id, title, warning } => {
                    ui.strong(format!("Применить исправление: {}?", title));
                    ui.label(warning);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Подтвердить").clicked() {
                            logger::log_action("SECURITY", &format!("Подтверждён авто-фикс: {} ({})", id, title));
                            let res = apply_auto_fix(id);
                            self.set_toast(res);
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let _ = tx.send(BgMsg::SecDone(collect_security_audit()));
                            });
                            close = true;
                        }
                        if ui.button("Отмена").clicked() {
                            close = true;
                        }
                    });
                }
                ConfirmDialog::Chkdsk => {
                    ui.strong("Запланировать проверку диска C: (chkdsk /f /r)?");
                    ui.label("Проверка и восстановление секторов диска C: выполнится при следующей перезагрузке Windows и может занять продолжительное время.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Запланировать").clicked() {
                            self.launch_recovery(RecoveryAction::ChkdskSystem);
                            close = true;
                        }
                        if ui.button("Отмена").clicked() {
                            close = true;
                        }
                    });
                }
                ConfirmDialog::DownloadKvrt => {
                    ui.strong("Скачать и запустить Kaspersky Virus Removal Tool (KVRT)?");
                    ui.label("Источник: официальный сервер AO Kaspersky Lab (kaspersky-labs.com). Перед запуском SysPulse проверит цифровую подпись Authenticode.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Скачать и запустить").clicked() {
                            logger::log_action("SECURITY", "Подтверждена загрузка и запуск KVRT (Kaspersky)");
                            self.tool_status_msg = "Скачивание KVRT (~140 МБ) с официального сервера Kaspersky и проверка подписи...".into();
                            self.set_toast("Начата загрузка KVRT (~140 МБ)...");
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let msg = match download_and_launch_kvrt() {
                                    Ok(s) => s,
                                    Err(e) => {
                                        logger::log_error("KVRT", &e.to_string());
                                        format!("Ошибка KVRT: {}", e)
                                    }
                                };
                                let _ = tx.send(BgMsg::Toast(msg));
                            });
                            close = true;
                        }
                        if ui.button("Отмена").clicked() {
                            close = true;
                        }
                    });
                }
                ConfirmDialog::DownloadMinerSearch => {
                    ui.strong("Скачать и запустить MinerSearch с GitHub?");
                    ui.label("Источник: официальный репозиторий https://github.com/BlendLog/MinerSearch (GitHub Releases). SysPulse не содержит бинарник утилиты внутри себя.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Скачать и запустить").clicked() {
                            logger::log_action("SECURITY", "Подтверждена загрузка и запуск MinerSearch (GitHub)");
                            self.tool_status_msg = "Скачивание и распаковка MinerSearch с GitHub Releases...".into();
                            self.set_toast("Начата загрузка MinerSearch...");
                            let tx = self.bg_tx.clone();
                            thread::spawn(move || {
                                let msg = match download_and_launch_minersearch() {
                                    Ok(s) => s,
                                    Err(e) => {
                                        logger::log_error("MINERSEARCH", &e.to_string());
                                        format!("Ошибка MinerSearch: {}", e)
                                    }
                                };
                                let _ = tx.send(BgMsg::Toast(msg));
                            });
                            close = true;
                        }
                        if ui.button("Отмена").clicked() {
                            close = true;
                        }
                    });
                }
            });

        if close {
            self.confirm_dialog = None;
        }
    }
}

impl eframe::App for SysPulseApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {

        if self.settings.liquid_glass {
            [0.0, 0.0, 0.0, 0.0]
        } else {
            egui::Rgba::from(palette().bg).to_array()
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {

        if self.settings.custom_titlebar {
            if let Some(h) = self.hwnd {
                if ensure_frameless_style_clean(h) {
                    set_window_backdrop(h, self.settings.liquid_glass, self.settings.theme == ThemeMode::Dark);
                }
            }
            let cur_rect = ctx.input(|i| i.viewport().inner_rect);
            if cur_rect.is_some() && cur_rect != self.last_window_rect {
                let had_prev = self.last_window_rect.is_some();
                self.last_window_rect = cur_rect;
                if had_prev && self.pending_frame_sync == 0 {
                    self.pending_frame_sync = 2;
                }
            }
        }
        if let Some(at) = self.startup_frame_sync_at {
            if Instant::now() >= at {
                self.startup_frame_sync_at = None;
                if let Some(h) = self.hwnd {
                    sync_frameless_window_style(h, self.settings.custom_titlebar);
                    set_window_backdrop(h, self.settings.liquid_glass, self.settings.theme == ThemeMode::Dark);
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }
        if self.pending_frame_sync > 0 {
            self.pending_frame_sync -= 1;
            if self.pending_frame_sync == 0 {
                if let Some(h) = self.hwnd {
                    sync_frameless_window_style(h, self.settings.custom_titlebar);
                    set_window_backdrop(h, self.settings.liquid_glass, self.settings.theme == ThemeMode::Dark);
                }
            } else {
                ctx.request_repaint();
            }
        }
        self.poll_background_messages();
        self.maybe_poll_network();
        self.maybe_poll_live_metrics();

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(first) = dropped.first() {
            self.active_tab = MainTab::Cleaner;
            self.check_file_lock(first);
        }

        if self.busy_refresh
            || self.clean_busy
            || self.heavy_busy
            || self.bench_busy
            || self.net_ping_busy
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if self.active_tab == MainTab::Network && self.net_auto_refresh {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else if self.active_tab == MainTab::Diagnostics && self.live_graphs_enabled {
            ctx.request_repaint_after(Duration::from_millis(950));
        } else if self.active_tab == MainTab::Processes && self.proc_auto_refresh {
            if self.proc_last_poll.elapsed() >= Duration::from_secs(2) {
                self.refresh_processes_now();
            }
            ctx.request_repaint_after(Duration::from_millis(1000));
        }

        let p = palette();
        self.render_custom_titlebar(ctx);
        match self.settings.nav_layout {
            NavLayout::Sidebar => self.render_sidebar(ctx),
            NavLayout::TopBar => self.render_top_nav_bar(ctx),
        }
        self.render_header(ctx);
        self.render_demo_banner(ctx);

        if let Some((msg, at)) = &self.toast_msg {
            if at.elapsed() < Duration::from_secs(5) {
                egui::TopBottomPanel::bottom("toast_bar")
                    .show_separator_line(false)
                    .frame(Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(26, 8)))
                    .show(ctx, |ui| {
                        Frame::NONE
                            .fill(p.surface_hi)
                            .stroke(Stroke::new(1.0_f32, p.accent))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(14, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(with_icon(icons::CHECK, msg)).strong().color(p.text));
                            });
                    });
            }
        }

        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(p.bg).inner_margin(Margin { left: 26, right: 26, top: 6, bottom: 18 }))
            .show(ctx, |ui| {

                if self.settings.bg_grid {
                    draw_bg_grid(ui.painter(), ui.max_rect().expand(26.0));
                }

                let fade_out_dur = 0.14_f32;
                let fade_in_dur = 0.26_f32;
                let (display_tab, opacity) = if !animations_enabled() {
                    self.tab_switch_at = None;
                    self.tab_fade_from = None;
                    (self.active_tab, 1.0)
                } else if let Some(started) = self.tab_switch_at {
                    let elapsed = started.elapsed().as_secs_f32();
                    if elapsed < fade_out_dur {
                        ctx.request_repaint_after(Duration::from_micros(6944));
                        let t = (elapsed / fade_out_dur).clamp(0.0, 1.0);
                        let alpha = 1.0 - t * t;
                        let old_tab = self.tab_fade_from.unwrap_or(self.active_tab);
                        (old_tab, alpha)
                    } else if elapsed < fade_out_dur + fade_in_dur {
                        ctx.request_repaint_after(Duration::from_micros(6944));
                        let t = ((elapsed - fade_out_dur) / fade_in_dur).clamp(0.0, 1.0);
                        let alpha = 1.0 - (1.0 - t).powi(3);
                        (self.active_tab, alpha)
                    } else {
                        self.tab_switch_at = None;
                        self.tab_fade_from = None;
                        (self.active_tab, 1.0)
                    }
                } else {
                    (self.active_tab, 1.0)
                };
                if opacity < 0.999 {
                    ui.multiply_opacity(opacity);
                }

                if self.main_scroll_tab != display_tab {
                    self.main_scroll_tab = display_tab;
                    self.main_scroll_cur = 0.0;
                    self.main_scroll_target = 0.0;
                    self.main_scroll_max = 0.0;
                }

                let modal_open = self.show_settings
                    || self.show_ai_modal
                    || self.proc_props_pid.is_some()
                    || self.confirm_dialog.is_some()
                    || !self.settings.animations_prompted;
                let has_inner_table = matches!(display_tab, MainTab::Processes | MainTab::Network);
                let use_smooth = animations_enabled() && !modal_open && !has_inner_table;

                let panel_rect = ui.max_rect();
                let mut wheel_moved = false;
                if use_smooth {
                    let (hover_in, raw_dy, dt) = ctx.input(|i| {
                        let hov = i.pointer.hover_pos().map(|p| panel_rect.contains(p)).unwrap_or(false);
                        (hov, i.raw_scroll_delta.y, i.stable_dt.clamp(0.001, 0.05))
                    });
                    if hover_in && raw_dy.abs() > 0.01 {
                        self.main_scroll_target =
                            (self.main_scroll_target - raw_dy * 1.45).clamp(0.0, self.main_scroll_max.max(0.0));
                        wheel_moved = true;
                    }
                    let diff = self.main_scroll_target - self.main_scroll_cur;
                    if diff.abs() > 0.35 {
                        let k = 1.0 - (-15.0 * dt).exp();
                        self.main_scroll_cur += diff * k;
                        ctx.request_repaint_after(Duration::from_micros(6944));
                    } else {
                        self.main_scroll_cur = self.main_scroll_target;
                    }
                }

                let mut sa = ScrollArea::vertical()
                    .id_salt(("main_tab_scroll", display_tab as u8))
                    .auto_shrink([false, false]);
                if use_smooth {
                    sa = sa
                        .vertical_scroll_offset(self.main_scroll_cur)
                        .wheel_scroll_multiplier(egui::vec2(1.0, 0.0));
                }

                let sa_out = sa.show(ui, |ui| match display_tab {
                    MainTab::Cleaner => self.render_cleaner_tab(ui),
                    MainTab::Diagnostics => self.render_diagnostics_tab(ui),
                    MainTab::Recovery => self.render_recovery_tab(ui),
                    MainTab::LogsCrash => self.render_logs_crash_tab(ui),
                    MainTab::Security => self.render_security_tab(ui),
                    MainTab::Network => self.render_network_tab(ui),
                    MainTab::Processes => self.render_processes_tab(ui),
                    MainTab::PrivateHardware => self.render_private_hardware_tab(ui),
                });

                if use_smooth {
                    let new_max = (sa_out.content_size.y - sa_out.inner_rect.height()).max(0.0);
                    self.main_scroll_max = new_max;
                    self.main_scroll_target = self.main_scroll_target.clamp(0.0, new_max);

                    if !wheel_moved && (sa_out.state.offset.y - self.main_scroll_cur).abs() > 1.0 {
                        self.main_scroll_cur = sa_out.state.offset.y;
                        self.main_scroll_target = sa_out.state.offset.y;
                    }
                }
            });

        self.render_settings_window(ctx);
        self.render_process_properties_modal(ctx);
        self.render_ai_modal(ctx);
        self.render_confirm_dialog(ctx);
        self.render_first_run_animations_prompt(ctx);

        let frame_budget = Duration::from_micros(6944);
        let elapsed = self.last_frame_at.elapsed();
        if elapsed < frame_budget {
            let wait = frame_budget - elapsed;
            if wait >= Duration::from_millis(1) {
                std::thread::sleep(wait);
            }
        }
        self.last_frame_at = Instant::now();
    }
}

