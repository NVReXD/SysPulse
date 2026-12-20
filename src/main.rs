#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_export;
mod cleaner;
mod demo_stand;
mod diagnostics;
mod html_report;
mod i18n;
mod logger;
mod logs_crash;
mod net_monitor;
mod processes;
mod recovery;
mod security;
mod settings;
mod theme;
mod ui;
mod win32;

use crate::ai_export::{AiExportFormat, SystemSnapshot, build_ai_report, compute_health_score};
use crate::diagnostics::{BenchmarkResults, collect_quick_diagnostics, format_pc_passport};
use crate::logs_crash::scan_crash_reports;
use crate::security::collect_security_audit;
use chrono::Local;
use eframe::egui;
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() -> eframe::Result<()> {
    let settings_svc = settings::SettingsService::new();
    logger::init(settings_svc.debug_log_path());
    logger::log_action(
        "APP",
        &format!(
            "Старт SysPulse | Admin={} | Portable={} | Args={:?}",
            win32::is_running_as_admin(),
            settings_svc.is_portable,
            env::args().collect::<Vec<_>>()
        ),
    );

    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--export-ai" || a == "--quick-report" || a == "--export-html") {
        logger::log_action("CLI", "Запуск в консольном режиме экспорта");
        run_cli_export(&args);
        return Ok(());
    }

    let initial_lock_check = args
        .windows(2)
        .find(|w| w[0] == "--check-lock")
        .map(|w| PathBuf::from(&w[1]));
    let initial_tab = args
        .windows(2)
        .find(|w| w[0] == "--tab")
        .map(|w| w[1].clone());
    let open_settings = args.iter().any(|a| a == "--open-settings");

    let init_settings = settings_svc.load();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SysPulse")
            .with_icon(std::sync::Arc::new(theme::build_app_icon()))
            .with_decorations(!init_settings.custom_titlebar)
            .with_inner_size([1240.0, 780.0])
            .with_min_inner_size([960.0, 600.0])

            .with_transparent(init_settings.liquid_glass),
        ..Default::default()
    };

    eframe::run_native(
        "SysPulse",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ui::SysPulseApp::new(
                cc,
                initial_lock_check,
                initial_tab,
                open_settings,
            )))
        }),
    )
}

fn run_cli_export(args: &[String]) {
    let diag = collect_quick_diagnostics();
    let sec = collect_security_audit();
    let crashes = scan_crash_reports();
    let (health_score, health_reasons) = compute_health_score(&diag, &sec, &crashes);

    let is_html = args.iter().any(|a| a == "--export-html");
    let (out_text, fname) = if args.iter().any(|a| a == "--quick-report") {
        (format_pc_passport(&diag), "syspulse_report.md")
    } else {
        let snap = SystemSnapshot {
            created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            pc_host: std::env::var("COMPUTERNAME").unwrap_or_default(),
            pc_user: std::env::var("USERNAME").unwrap_or_default(),
            health_score,
            health_reasons,
            diagnostics: diag,
            benchmarks: BenchmarkResults::default(),
            security: sec,
            crash_count: crashes.len(),
            recent_crashes: crashes.into_iter().take(15).collect(),
            recent_win_events: Vec::new(),
            inspected_crashes: Vec::new(),
        };
        if is_html {
            (html_report::build_html_passport(&snap, false), "syspulse_passport.html")
        } else {
            (build_ai_report(&snap, AiExportFormat::MarkdownPrompt, true), "syspulse_report.md")
        }
    };

    let out_path = PathBuf::from(fname);
    let _ = fs::write(&out_path, out_text);
    logger::log_action("CLI", &format!("Отчёт сохранён в {}", out_path.display()));
}

