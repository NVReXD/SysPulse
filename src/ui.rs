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
use crate::i18n::{Lang, tr};
use crate::logger;
use crate::logs_crash::{CrashReport, LogSummary, analyze_log_file, inspect_crash_report, scan_crash_reports};
use crate::net_monitor::{
    NetEvent, NetworkAdapterDump, PingDiagnostics, SocketRow, collect_network_adapter_dump,
    diff_socket_events, flush_dns_cache, run_ping_diagnostics, snapshot_sockets,
};
use crate::recovery::{RecoveryAction, run_recovery_action};
use crate::security::{
    FileCheckResult, SecurityAudit, apply_auto_fix, collect_security_audit,
    download_and_launch_kvrt, download_and_launch_minersearch, inspect_file_hashes_and_signature,
    query_or_upload_virustotal, run_defender_quick_scan,
};
use crate::settings::{AccentPreset, AppSettings, SettingsService, ThemeMode};
use crate::theme::{
    accent_button, accent_swatch, apply_theme, card_frame, chip, draw_brand_header, draw_ring,
    help_badge, ic, icons, install_windows_fonts, metric_bar, nav_item, palette,
    set_accent_preset, set_backdrop_ok, settings_row, sparkline_chart, toggle_switch, with_icon,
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
}

impl SysPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_lock_check: Option<PathBuf>) -> Self {
        let settings_svc = SettingsService::new();
        let settings = settings_svc.load();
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
            health_score: self.health_score,
            health_reasons: self.health_reasons.clone(),
            diagnostics: self.diag.clone(),
            benchmarks: self.benchmarks.clone(),
            security: self.sec.clone(),
            crash_count: self.crashes.len(),
            recent_crashes: self.crashes.iter().take(15).cloned().collect(),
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
                    let (dot_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_r.center(), 3.5, p.accent);
                    ui.label(RichText::new("SysPulse").size(12.5).strong().color(p.text_dim));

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

                ui.add_space(16.0);
                self.render_health_card(ui);
                ui.add_space(16.0);

                ui.label(RichText::new(tr(lang, "РАЗДЕЛЫ", "SECTIONS")).size(11.0).strong().color(p.text_dim));
                ui.add_space(4.0);

                for tab in [
                    MainTab::Diagnostics,
                    MainTab::Cleaner,
                    MainTab::Recovery,
                    MainTab::LogsCrash,
                    MainTab::Security,
                    MainTab::Network,
                ] {
                    let (glyph, title, _) = self.tab_meta(tab);
                    if nav_item(ui, glyph, title, self.active_tab == tab).clicked() && self.active_tab != tab {
                        self.active_tab = tab;
                        logger::log_action("NAV", &format!("Переход на вкладку {:?}", tab));
                        if tab == MainTab::Network {
                            self.refresh_network_now();
                        }
                    }
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    if nav_item(ui, icons::LINK, "GitHub ↗", false).clicked() {
                        logger::log_action("UI", &format!("Открыт GitHub: {}", self.settings.github_repo_url));
                        open_shell_target(&self.settings.github_repo_url);
                    }
                    if nav_item(ui, icons::SETTINGS, tr(lang, "Настройки", "Settings"), self.show_settings).clicked() {
                        self.show_settings = !self.show_settings;
                    }
                    ui.add_space(6.0);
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
        let (col, word) = if self.health_score >= 85 {
            (p.success, tr(lang, "Отлично", "Healthy"))
        } else if self.health_score >= 60 {
            (p.warning, tr(lang, "Внимание", "Warning"))
        } else {
            (p.danger, tr(lang, "Критично", "Critical"))
        };

        let resp = Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(56.0, 56.0), egui::Sense::hover());
                    draw_ring(
                        ui.painter(),
                        rect.center(),
                        24.0,
                        5.5,
                        self.health_score as f32 / 100.0,
                        col,
                        p.surface_hi,
                    );
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        format!("{}%", self.health_score),
                        FontId::proportional(14.5),
                        p.text,
                    );
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new(tr(lang, "Здоровье ПК", "PC Health")).size(12.0).color(p.text_dim));
                        ui.label(RichText::new(word).size(15.5).strong().color(col));
                        let sub = if self.busy_refresh {
                            tr(lang, "Обновление...", "Refreshing...").to_string()
                        } else if self.health_reasons.is_empty() {
                            tr(lang, "Замечаний нет", "No issues").to_string()
                        } else {
                            format!("{}: {}", tr(lang, "Замечаний", "Issues"), self.health_reasons.len())
                        };
                        ui.label(RichText::new(sub).size(11.5).color(p.text_dim));
                    });
                });
            })
            .response;

        resp.interact(egui::Sense::hover()).on_hover_ui(|ui| {
            ui.strong(tr(lang, "Состояние системы (Светофор здоровья)", "System Health Breakdown"));
            ui.separator();
            if self.health_reasons.is_empty() {
                ui.colored_label(p.success, tr(lang, "Проблем не обнаружено — все показатели в норме!", "No issues detected!"));
            } else {
                for reason in &self.health_reasons {
                    ui.label(format!("• {}", reason));
                }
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

                let mut render_actions = |ui: &mut egui::Ui, rtl: bool| {
                    let draw_btns = |ui: &mut egui::Ui| {
                        if ui.add(accent_button(with_icon(icons::ROBOT, tr(lang, "Отчёт для ИИ", "AI Report")))).clicked() {
                            logger::log_action("AI_EXPORT", "Открыто окно подготовки отчёта для ИИ");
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
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(RichText::new(title).size(24.0).strong().color(p.text));
                            ui.label(RichText::new(subtitle).size(13.0).color(p.text_dim));
                        });
                        render_actions(ui, true);
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new(title).size(24.0).strong().color(p.text));
                        ui.label(RichText::new(subtitle).size(13.0).color(p.text_dim));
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

        egui::Window::new(RichText::new(with_icon(icons::SETTINGS, tr(lang, "Настройки", "Settings"))).size(17.0).strong())
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(530.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(510.0);

                ui.label(RichText::new(tr(lang, "ОФОРМЛЕНИЕ", "APPEARANCE")).size(11.0).strong().color(p.text_dim));
                ui.add_space(2.0);
                settings_row(ui, tr(lang, "Тема", "Theme"), None, |ui| {
                    if chip(ui, tr(lang, "Светлая", "Light"), self.settings.theme == ThemeMode::Light).clicked() {
                        self.settings.theme = ThemeMode::Light;
                        visuals_changed = true;
                    }
                    if chip(ui, tr(lang, "Тёмная", "Dark"), self.settings.theme == ThemeMode::Dark).clicked() {
                        self.settings.theme = ThemeMode::Dark;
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

        let p = palette();
        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Оборудование и микрокод процессора", "Hardware & CPU Microcode"));
                help_badge(ui, lang, "Vmin Shift");
            });
            ui.add_space(4.0);
            egui::Grid::new("hw_specs_grid")
                .num_columns(2)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(tr(lang, "Система", "OS")).color(p.text_dim));
                    ui.strong(&self.diag.os_version);
                    ui.end_row();

                    ui.label(RichText::new("CPU").color(p.text_dim));
                    ui.strong(&self.diag.microcode.cpu_name);
                    ui.end_row();

                    ui.label(RichText::new(tr(lang, "Микрокод", "Microcode")).color(p.text_dim));
                    let mc_color = if self.diag.microcode.is_outdated { p.danger } else { p.success };
                    ui.colored_label(mc_color, &self.diag.microcode.message);
                    ui.end_row();

                    ui.label(RichText::new(tr(lang, "Материнская плата", "Motherboard")).color(p.text_dim));
                    ui.label(format!("{}  (BIOS: {})", self.diag.motherboard, self.diag.bios_version));
                    ui.end_row();

                    ui.label(RichText::new("GPU").color(p.text_dim));
                    ui.label(format!("{}  (драйвер: {})", self.diag.gpu_name, self.diag.gpu_driver));
                    ui.end_row();
                });

            ui.add_space(10.0);
            let ram_frac = if self.diag.ram_total_gb > 0.0 {
                (self.diag.ram_used_gb / self.diag.ram_total_gb) as f32
            } else {
                0.0
            };
            metric_bar(
                ui,
                tr(lang, "Оперативная память (RAM)", "Memory (RAM)"),
                &format!("{:.1} / {:.1} ГБ", self.diag.ram_used_gb, self.diag.ram_total_gb),
                ram_frac,
                p.accent,
            );

            ui.add_space(6.0);
            let c_used = (self.diag.c_total_gb - self.diag.c_free_gb).max(0.0);
            let c_frac = if self.diag.c_total_gb > 0.0 {
                (c_used / self.diag.c_total_gb) as f32
            } else {
                0.0
            };
            let c_col = if self.diag.c_total_gb > 0.0 && self.diag.c_free_gb < 15.0 { p.danger } else { p.success };
            metric_bar(
                ui,
                tr(lang, "Системный диск C:", "System Drive C:"),
                &format!(
                    "{}: {:.1} ГБ / {:.1} ГБ",
                    tr(lang, "свободно", "free"),
                    self.diag.c_free_gb,
                    self.diag.c_total_gb
                ),
                c_frac,
                c_col,
            );
        });

        ui.add_space(8.0);

        card_frame(mode).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "Мониторинг нагрузки и температур в реальном времени (60 сек)", "Live Hardware & Thermal Monitor (60s)"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.live_graphs_enabled, tr(lang, "Автообновление (1с)", "Live (1s)"));
                });
            });
            ui.add_space(6.0);

            let cpu_extra = match (self.live_cpu_mhz > 0, self.live_cpu_temp_c) {
                (true, Some(t)) => format!("{:.1}%  |  {} МГц  |  {:.1}°C", self.live_cpu_pct, self.live_cpu_mhz, t),
                (true, None) => format!("{:.1}%  |  {} МГц", self.live_cpu_pct, self.live_cpu_mhz),
                (false, Some(t)) => format!("{:.1}%  |  {:.1}°C", self.live_cpu_pct, t),
                (false, None) => format!("{:.1}%", self.live_cpu_pct),
            };
            let ram_pct = self.live_ram_hist.back().copied().unwrap_or(0.0);

            ui.columns(2, |cols| {
                sparkline_chart(
                    &mut cols[0],
                    tr(lang, "Процессор (CPU)", "CPU Load"),
                    &cpu_extra,
                    &self.live_cpu_hist,
                    p.accent,
                );
                sparkline_chart(
                    &mut cols[1],
                    tr(lang, "Оперативная память (RAM)", "Memory Usage"),
                    &format!("{:.1}%  ({:.1} ГБ)", ram_pct, self.diag.ram_used_gb),
                    &self.live_ram_hist,
                    p.success,
                );
            });

            ui.add_space(10.0);

            let gpu_load_txt = match (self.live_gpu_sample.gpu_load_pct, self.live_gpu_sample.gpu_clock_mhz) {
                (Some(l), Some(clk)) => format!("{:.0}%  |  {} МГц", l, clk),
                (Some(l), None) => format!("{:.0}%", l),
                _ => "н/д (NVIDIA SMI)".into(),
            };
            let (gpu_temp_txt, gpu_temp_col) = match self.live_gpu_sample.gpu_temp_c {
                Some(t) => {
                    let col = if t >= 80.0 { p.danger } else if t >= 68.0 { p.warning } else { p.success };
                    (format!("{:.1}°C", t), col)
                }
                None => ("н/д".into(), p.text_dim),
            };
            ui.columns(2, |cols| {
                sparkline_chart(
                    &mut cols[0],
                    tr(lang, "Видеокарта (GPU)", "GPU Load"),
                    &gpu_load_txt,
                    &self.live_gpu_load_hist,
                    Color32::from_rgb(56, 189, 248),
                );
                sparkline_chart(
                    &mut cols[1],
                    tr(lang, "Температура GPU (°C)", "GPU Temperature"),
                    &gpu_temp_txt,
                    &self.live_gpu_temp_hist,
                    gpu_temp_col,
                );
            });

            ui.add_space(10.0);

            let vram_txt = match (self.live_gpu_sample.vram_used_mb, self.live_gpu_sample.vram_total_mb) {
                (Some(u), Some(t)) => format!("{:.1} / {:.1} ГБ ({:.0}%)", u / 1024.0, t / 1024.0, (u / t) * 100.0),
                _ => "н/д".into(),
            };
            let net_txt = if self.live_net_kbps >= 1024.0 {
                format!("{:.2} МБ/с", self.live_net_kbps / 1024.0)
            } else {
                format!("{:.0} КБ/с", self.live_net_kbps)
            };
            ui.columns(2, |cols| {
                sparkline_chart(
                    &mut cols[0],
                    tr(lang, "Видеопамять (VRAM)", "GPU Memory (VRAM)"),
                    &vram_txt,
                    &self.live_vram_hist,
                    p.warning,
                );
                sparkline_chart(
                    &mut cols[1],
                    tr(lang, "Сетевой трафик (RX + TX)", "Network Traffic (RX + TX)"),
                    &net_txt,
                    &self.live_net_hist,
                    Color32::from_rgb(168, 85, 247),
                );
            });

            if self.live_cpu_temp_c.is_none() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Примечание: датчик температуры CPU на десктопных платах AMD/Intel недоступен стандартному Windows WMI без Ring0-драйвера — при запущенном LibreHardwareMonitor температура CPU подхватится автоматически.",
                        "Note: CPU die temperature is not exposed via stock Windows WMI on desktop boards without a Ring0 driver; if LibreHardwareMonitor is running, CPU temp is picked up automatically.",
                    ))
                    .size(11.5)
                    .color(p.text_dim),
                );
            }
        });

        ui.add_space(8.0);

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
                    ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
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

                    let mut proc_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
                    for r in &self.net_sockets {
                        if self.net_hide_loopback && r.scope == "Loopback" {
                            continue;
                        }
                        *proc_counts.entry(r.process_name.clone()).or_insert(0) += 1;
                    }
                    if !proc_counts.is_empty() {
                        ui.add_space(4.0);
                        ui.small(tr(
                            lang,
                            "Выберите один или несколько процессов для фильтрации:",
                            "Click one or more processes to filter:",
                        ));
                        ScrollArea::vertical().id_salt("net_proc_chips").max_height(88.0).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for (pname, cnt) in &proc_counts {
                                    let is_sel = self.net_selected_procs.contains(pname);
                                    if chip(ui, &format!("{} ({})", pname, cnt), is_sel).clicked() {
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
                    ScrollArea::vertical().id_salt("net_socket_rows").max_height(320.0).show(ui, |ui| {
                        for r in &self.net_sockets {
                            if self.net_hide_loopback && r.scope == "Loopback" {
                                continue;
                            }
                            if !self.net_selected_procs.is_empty() && !self.net_selected_procs.contains(&r.process_name) {
                                continue;
                            }
                            if !needle.is_empty()
                                && !r.process_name.to_lowercase().contains(&needle)
                                && !r.remote_addr.to_lowercase().contains(&needle)
                                && !r.local_addr.to_lowercase().contains(&needle)
                            {
                                continue;
                            }
                            ui.horizontal(|ui| {
                                ui.monospace(format!(
                                    "{:<3} {:<18} {:<21} -> {:<21} {:<11} [{}]",
                                    r.protocol, r.process_name, r.local_addr, r.remote_addr, r.state, r.scope
                                ));
                                if r.scope == "WAN" {
                                    let ip = r.remote_addr.split(':').next().unwrap_or("");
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

    fn render_ai_modal(&mut self, ctx: &egui::Context) {
        if !self.show_ai_modal {
            return;
        }
        let lang = self.settings.lang;
        let mut open = self.show_ai_modal;
        let mut changed = false;

        egui::Window::new(tr(lang, "Подготовка отчёта для анализа нейросетью", "Export Report for AI Analysis"))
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
        egui::Window::new("Подтверждение действия")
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
            || self.active_tab == MainTab::Network
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if self.active_tab == MainTab::Diagnostics && self.live_graphs_enabled {
            ctx.request_repaint_after(Duration::from_millis(950));
        }

        let p = palette();
        self.render_custom_titlebar(ctx);
        self.render_sidebar(ctx);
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
                ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.active_tab {
                    MainTab::Cleaner => self.render_cleaner_tab(ui),
                    MainTab::Diagnostics => self.render_diagnostics_tab(ui),
                    MainTab::Recovery => self.render_recovery_tab(ui),
                    MainTab::LogsCrash => self.render_logs_crash_tab(ui),
                    MainTab::Security => self.render_security_tab(ui),
                    MainTab::Network => self.render_network_tab(ui),
                });
            });

        self.render_settings_window(ctx);
        self.render_ai_modal(ctx);
        self.render_confirm_dialog(ctx);
    }
}

