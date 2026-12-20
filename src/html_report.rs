// Генератор автономного инженерного HTML-паспорта ПК (100% офлайн, без внешних CDN и скриптов).
// Включает встроенную SVG-инфографику (кольцевая диаграмма здоровья, индикаторы ОЗУ и диска C:),
// таблицы оборудования, микрокода, бенчмарков, аудита безопасности, детектора маскировки процессов и крашей,
// а также CSS-правила `@media print` для чистой печати в PDF.

use crate::ai_export::{SystemSnapshot, anonymize_text};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Генерирует полный самодостаточный HTML5-документ инженерного паспорта системы
pub fn build_html_passport(s: &SystemSnapshot, anonymize: bool) -> String {
    let score = s.health_score.min(100);
    let (score_color, score_word) = if score >= 85 {
        ("#34d399", "Отлично")
    } else if score >= 60 {
        ("#fbbf24", "Внимание")
    } else {
        ("#f87171", "Критично")
    };

    // Длина окружности SVG при радиусе r = 52: C = 2 * pi * 52 ≈ 326.73
    let circ = 326.73_f64;
    let dash = circ * (score as f64 / 100.0);

    let ram_pct = if s.diagnostics.ram_total_gb > 0.0 {
        ((s.diagnostics.ram_used_gb / s.diagnostics.ram_total_gb) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let c_used = (s.diagnostics.c_total_gb - s.diagnostics.c_free_gb).max(0.0);
    let c_pct = if s.diagnostics.c_total_gb > 0.0 {
        ((c_used / s.diagnostics.c_total_gb) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let c_bar_col = if s.diagnostics.c_total_gb > 0.0 && s.diagnostics.c_free_gb < 15.0 {
        "#f87171"
    } else {
        "#34d399"
    };

    let boot_str = s
        .diagnostics
        .boot_time_sec
        .map(|v| format!("{:.1} сек", v))
        .unwrap_or_else(|| "н/д".into());

    let mut reasons_html = String::new();
    if s.health_reasons.is_empty() {
        reasons_html.push_str("<li class=\"ok\">Все диагностические и защитные показатели в норме.</li>");
    } else {
        for r in &s.health_reasons {
            reasons_html.push_str(&format!("<li>{}</li>", esc(r)));
        }
    }

    let mut shield_rows = String::new();
    for item in &s.security.shield_items {
        let (cls, badge) = if item.is_ok { ("badge-ok", "Норма") } else { ("badge-warn", "Риск") };
        shield_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
            esc(&item.title),
            esc(&item.status),
            cls,
            badge
        ));
    }

    let masq_summary = if s.security.masquerade_alerts.is_empty() {
        "<p class=\"ok-note\">Подмены системных служб и процессов-мимикрий (MITRE T1036) не обнаружено.</p>".to_string()
    } else {
        let mut items = String::from("<ul class=\"alert-list\">");
        for a in &s.security.masquerade_alerts {
            items.push_str(&format!(
                "<li><strong>{} (PID {})</strong> — {} <code>{}</code></li>",
                esc(&a.process_name),
                a.pid,
                esc(&a.reason),
                esc(&a.exe_path)
            ));
        }
        items.push_str("</ul>");
        items
    };

    let mut bench_html = String::new();
    if s.benchmarks.cpu_single_ms.is_some()
        || s.benchmarks.ram_mb_s.is_some()
        || s.benchmarks.ssd_read_mb_s.is_some()
        || s.benchmarks.scheduler_jitter.is_some()
    {
        bench_html.push_str("<section class=\"card\"><h2>Результаты стресс-тестов и точности планировщика</h2><div class=\"grid3\">");
        if let (Some(single), Some(multi), Some(sp)) = (
            s.benchmarks.cpu_single_ms,
            s.benchmarks.cpu_multi_ms,
            s.benchmarks.cpu_speedup,
        ) {
            bench_html.push_str(&format!(
                "<div class=\"stat\"><div class=\"stat-lbl\">CPU (1 поток / все потоки)</div><div class=\"stat-val\">{} мс / {} мс</div><div class=\"stat-sub\">Ускорение: {:.2}x</div></div>",
                single, multi, sp
            ));
        }
        if let (Some(mb), Some(ok)) = (s.benchmarks.ram_mb_s, s.benchmarks.ram_integrity_ok) {
            bench_html.push_str(&format!(
                "<div class=\"stat\"><div class=\"stat-lbl\">Пропускная способность ОЗУ</div><div class=\"stat-val\">{:.1} МБ/с</div><div class=\"stat-sub\">Целостность: {}</div></div>",
                mb,
                if ok { "OK" } else { "ОШИБКА" }
            ));
        }
        if let (Some(w), Some(r)) = (s.benchmarks.ssd_write_mb_s, s.benchmarks.ssd_read_mb_s) {
            bench_html.push_str(&format!(
                "<div class=\"stat\"><div class=\"stat-lbl\">Накопитель SSD (64 МБ)</div><div class=\"stat-val\">{:.0} / {:.0} МБ/с</div><div class=\"stat-sub\">Запись / Чтение</div></div>",
                w, r
            ));
        }
        if let Some(jit) = &s.benchmarks.scheduler_jitter {
            bench_html.push_str(&format!(
                "<div class=\"stat\"><div class=\"stat-lbl\">Джиттер планировщика ОС</div><div class=\"stat-val\">{:.0} мкс (P95)</div><div class=\"stat-sub\">Средний: {:.0} мкс • Пик: {:.0} мкс</div></div>",
                jit.p95_overshoot_us, jit.avg_overshoot_us, jit.max_overshoot_us
            ));
        }
        bench_html.push_str("</div></section>");
    }

    let energy_summary = if s.diagnostics.energy.has_battery {
        match (
            s.diagnostics.energy.wear_pct,
            s.diagnostics.energy.full_charge_capacity_mwh,
            s.diagnostics.energy.design_capacity_mwh,
        ) {
            (Some(w), Some(f), Some(d)) => format!(
                "АКБ ноутбука: износ {:.1}% ({} / {} мВт·ч) • SSD TRIM: {}",
                w,
                f,
                d,
                if s.diagnostics.energy.ssd_trim_enabled { "Активен" } else { "Отключён" }
            ),
            _ => format!(
                "АКБ ноутбука (заряд {:?}%) • SSD TRIM: {}",
                s.diagnostics.energy.charge_pct,
                if s.diagnostics.energy.ssd_trim_enabled { "Активен" } else { "Отключён" }
            ),
        }
    } else {
        format!(
            "Стационарный ПК (питание от сети AC) • Защита ресурса SSD TRIM: {}",
            if s.diagnostics.energy.ssd_trim_enabled { "Активна" } else { "Отключена" }
        )
    };

    let mut crash_html = String::new();
    if !s.recent_crashes.is_empty() || !s.inspected_crashes.is_empty() {
        crash_html.push_str("<section class=\"card\"><h2>Журнал сбоев и краш-репортов (Minidump / WER)</h2>");
        if !s.recent_crashes.is_empty() {
            crash_html.push_str("<table><thead><tr><th>Источник</th><th>Модуль / Приложение</th><th>Тип события</th></tr></thead><tbody>");
            for c in s.recent_crashes.iter().take(12) {
                crash_html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&c.source),
                    esc(&c.app_or_module),
                    esc(&c.event_type)
                ));
            }
            crash_html.push_str("</tbody></table>");
        }
        for insp in &s.inspected_crashes {
            crash_html.push_str(&format!("<h3>Детальный разбор: {}</h3><pre>", esc(&insp.file_name)));
            for line in &insp.sample_errors {
                crash_html.push_str(&format!("{}\n", esc(line)));
            }
            crash_html.push_str("</pre>");
        }
        crash_html.push_str("</section>");
    }

    let raw_html = format!(
        r##"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Инженерный паспорт ПК — SysPulse ({created})</title>
<style>
  :root {{
    --bg: #0b0e1a; --card: #13182b; --card-hi: #1c233d; --border: #283254;
    --text: #e6eaf5; --dim: #8f9bb8; --accent: #7c6cff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap;
    gap: 16px; margin-bottom: 22px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .logo {{
    width: 44px; height: 44px; border-radius: 12px; background: linear-gradient(135deg, #8a68ff, #4f8cff);
    display: flex; align-items: center; justify-content: center;
  }}
  h1 {{ margin: 0; font-size: 23px; letter-spacing: -0.3px; }}
  h1 span {{ color: var(--accent); }}
  .meta {{ color: var(--dim); font-size: 13px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 16px;
    padding: 22px; margin-bottom: 18px;
  }}
  h2 {{ margin: 0 0 14px 0; font-size: 17px; color: #fff; }}
  h3 {{ margin: 14px 0 8px 0; font-size: 14px; color: var(--dim); }}
  .hero {{ display: grid; grid-template-columns: 160px 1fr; gap: 24px; align-items: center; }}
  .ring-box {{ position: relative; width: 140px; height: 140px; margin: 0 auto; }}
  .ring-lbl {{
    position: absolute; inset: 0; display: flex; flex-direction: column;
    align-items: center; justify-content: center;
  }}
  .ring-num {{ font-size: 28px; font-weight: 700; }}
  .ring-word {{ font-size: 13px; color: {score_color}; font-weight: 600; }}
  ul.reasons {{ margin: 8px 0 0 0; padding-left: 20px; color: var(--text); font-size: 14px; }}
  ul.reasons li.ok, .ok-note {{ color: #34d399; font-weight: 600; }}
  .bar-group {{ margin-top: 12px; }}
  .bar-head {{ display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 5px; }}
  .bar-track {{ height: 10px; background: var(--card-hi); border-radius: 6px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--dim); font-weight: 600; font-size: 12.5px; text-transform: uppercase; }}
  td.k {{ color: var(--dim); width: 32%; }}
  .badge {{ padding: 3px 10px; border-radius: 99px; font-size: 12px; font-weight: 600; }}
  .badge-ok {{ background: rgba(52,211,153,0.16); color: #34d399; }}
  .badge-warn {{ background: rgba(248,113,113,0.18); color: #f87171; }}
  .grid3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
  .stat {{ background: var(--card-hi); border-radius: 12px; padding: 14px; }}
  .stat-lbl {{ color: var(--dim); font-size: 12.5px; }}
  .stat-val {{ font-size: 20px; font-weight: 700; margin: 4px 0; }}
  .stat-sub {{ color: var(--accent); font-size: 12.5px; }}
  pre {{
    background: var(--card-hi); padding: 12px; border-radius: 10px; overflow-x: auto;
    font-size: 12.5px; color: #cbd5e1; margin: 0;
  }}
  footer {{ text-align: center; color: var(--dim); font-size: 12px; margin-top: 22px; }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 0; }}
    .card {{ background: #fff; border-color: #cbd5e1; break-inside: avoid; }}
    h2, .ring-num {{ color: #111; }}
    td.k, .meta, th {{ color: #475569; }}
    .bar-track, .stat, pre {{ background: #f1f5f9; color: #0f172a; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">
        <svg width="28" height="28" viewBox="0 0 32 32" fill="none">
          <polyline points="3,17 10,17 14,7 18,25 22,13 25,17 29,17" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div>
        <h1>Sys<span>Pulse</span> — Инженерный паспорт ПК</h1>
        <div class="meta">Сформирован автономно • {created}</div>
      </div>
    </div>
    <div class="meta">Готов к печати в PDF (Ctrl + P)</div>
  </header>

  <section class="card hero">
    <div class="ring-box">
      <svg width="140" height="140" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="52" stroke="#1c233d" stroke-width="10" fill="none"/>
        <circle cx="60" cy="60" r="52" stroke="{score_color}" stroke-width="10" fill="none"
                stroke-linecap="round" transform="rotate(-90 60 60)"
                stroke-dasharray="{dash:.2} {circ:.2}"/>
      </svg>
      <div class="ring-lbl">
        <div class="ring-num">{score}%</div>
        <div class="ring-word">{score_word}</div>
      </div>
    </div>
    <div>
      <h2>Индекс технического состояния системы</h2>
      <ul class="reasons">{reasons_html}</ul>
      <div class="bar-group">
        <div class="bar-head"><span>Оперативная память (RAM)</span><span>{ram_used:.1} / {ram_tot:.1} ГБ ({ram_pct:.0}%)</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:{ram_pct:.1}%;background:#7c6cff;"></div></div>
      </div>
      <div class="bar-group">
        <div class="bar-head"><span>Системный накопитель C:</span><span>свободно {c_free:.1} из {c_tot:.1} ГБ</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:{c_pct:.1}%;background:{c_bar_col};"></div></div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Аппаратная конфигурация и микрокод</h2>
    <table>
      <tbody>
        <tr><td class="k">Операционная система</td><td>{os}</td></tr>
        <tr><td class="k">Процессор (CPU)</td><td><strong>{cpu}</strong></td></tr>
        <tr><td class="k">Ревизия микрокода</td><td>{mc_msg}</td></tr>
        <tr><td class="k">Материнская плата и BIOS</td><td>{mb} (BIOS: {bios})</td></tr>
        <tr><td class="k">Видеоадаптер (GPU)</td><td>{gpu} (драйвер: {gpu_drv})</td></tr>
        <tr><td class="k">Самодиагностика S.M.A.R.T.</td><td>{smart}</td></tr>
        <tr><td class="k">Энергоэффективность и ресурс</td><td>{energy}</td></tr>
        <tr><td class="k">Системный таймер ядра (ntdll)</td><td>{ktimer:.3} мс ({ktimer_note})</td></tr>
        <tr><td class="k">Время загрузки ОС (Event ID 100)</td><td>{boot}</td></tr>
        <tr><td class="k">Игровой и графический профиль</td><td>{hz} • Питание: {pwr} • HAGS: {hags} • Game Mode: {gm}</td></tr>
      </tbody>
    </table>
  </section>

  {bench_html}

  <section class="card">
    <h2>Аудит информационной безопасности и целостности процессов</h2>
    <table>
      <thead><tr><th>Защитный механизм</th><th>Статус</th><th>Оценка</th></tr></thead>
      <tbody>{shield_rows}</tbody>
    </table>
    <h3>Контроль подмены системных процессов (Process Masquerading)</h3>
    {masq_summary}
    <div class="meta" style="margin-top:10px;">
      Записей автозагрузки: <strong>{startup_cnt}</strong> •
      Пользовательских правил в hosts: <strong>{hosts_cnt}</strong> •
      Последнее обновление ОС: <strong>{last_upd}</strong>
    </div>
  </section>

  {crash_html}

  <footer>Автономный диагностический отчёт SysPulse (Rust System Diagnostic &amp; Security Suite)</footer>
</div>
</body>
</html>"##,
        created = esc(&s.created_at),
        score = score,
        score_color = score_color,
        score_word = score_word,
        dash = dash,
        circ = circ,
        reasons_html = reasons_html,
        ram_used = s.diagnostics.ram_used_gb,
        ram_tot = s.diagnostics.ram_total_gb,
        ram_pct = ram_pct,
        c_free = s.diagnostics.c_free_gb,
        c_tot = s.diagnostics.c_total_gb,
        c_pct = c_pct,
        c_bar_col = c_bar_col,
        os = esc(&s.diagnostics.os_version),
        cpu = esc(&s.diagnostics.microcode.cpu_name),
        mc_msg = esc(&s.diagnostics.microcode.message),
        mb = esc(&s.diagnostics.motherboard),
        bios = esc(&s.diagnostics.bios_version),
        gpu = esc(&s.diagnostics.gpu_name),
        gpu_drv = esc(&s.diagnostics.gpu_driver),
        smart = esc(&s.diagnostics.smart_summary),
        energy = esc(&energy_summary),
        ktimer = s.diagnostics.kernel_timer.current_ms,
        ktimer_note = esc(&s.diagnostics.kernel_timer.status_note),
        boot = esc(&boot_str),
        hz = esc(&s.diagnostics.gaming.refresh_rate_hz),
        pwr = esc(&s.diagnostics.gaming.power_plan),
        hags = if s.diagnostics.gaming.hags_enabled { "Вкл" } else { "Выкл" },
        gm = if s.diagnostics.gaming.game_mode_enabled { "Вкл" } else { "Выкл" },
        bench_html = bench_html,
        shield_rows = shield_rows,
        masq_summary = masq_summary,
        startup_cnt = s.security.startup_entries.len(),
        hosts_cnt = s.security.hosts_custom_lines.len(),
        last_upd = esc(&s.security.last_windows_update),
        crash_html = crash_html,
    );

    if anonymize {
        let user = env::var("USERNAME").unwrap_or_default();
        let host = env::var("COMPUTERNAME").unwrap_or_default();
        anonymize_text(&raw_html, &user, &host)
    } else {
        raw_html
    }
}

/// Сохраняет автономный HTML-паспорт в указанную папку и возвращает путь к файлу
pub fn save_html_passport(dir: &Path, snap: &SystemSnapshot, anonymize: bool) -> Option<PathBuf> {
    let fname = format!(
        "SysPulse_Passport_{}.html",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    );
    let path = dir.join(fname);
    let html = build_html_passport(snap, anonymize);
    if fs::write(&path, html).is_ok() {
        Some(path)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{BenchmarkResults, SystemDiagnostics};
    use crate::security::SecurityAudit;

    #[test]
    fn generates_self_contained_svg_html_passport() {
        let mut diag = SystemDiagnostics::default();
        diag.os_version = "Windows 11 Pro".into();
        diag.microcode.cpu_name = "AMD Ryzen 7 <Test>".into();
        let snap = SystemSnapshot {
            created_at: "2026-12-16 17:45:00".into(),
            pc_host: "TEST-PC".into(),
            pc_user: "TestUser".into(),
            health_score: 92,
            health_reasons: Vec::new(),
            diagnostics: diag,
            benchmarks: BenchmarkResults::default(),
            security: SecurityAudit::default(),
            crash_count: 0,
            recent_crashes: Vec::new(),
            recent_win_events: Vec::new(),
            inspected_crashes: Vec::new(),
        };
        let html = build_html_passport(&snap, false);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<svg"));
        assert!(html.contains("AMD Ryzen 7 &lt;Test&gt;"));
        assert!(html.contains("92%"));
    }
}
