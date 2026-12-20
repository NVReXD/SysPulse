// Модуль учебного демонстрационного стенда (Demo Mode) для наглядной защиты проекта перед жюри.
// Создаёт в изолированной папке `Demo_Stand` абсолютно безвредные синтетические артефакты:
// 1. Тестовый PE32+ бинарный образец `demo_packed_sample.pebin` с секцией `UPX1` высокой энтропии Шеннона (~7.95 бит/байт);
// 2. Учебный отчёт о сбое `Demo_CAD_Crash_Report.wer` в кодировке UTF-16LE;
// 3. Два JSON-снимка «До» и «После» обслуживания для демонстрации Diff-сравнения;
// 4. Учебную запись о мимикрии процесса `[ДЕМО] scvhost.exe` и пример износа АКБ ноутбука.

use crate::ai_export::{SystemSnapshot, diff_snapshots};
use crate::diagnostics::{BenchmarkResults, SystemDiagnostics, evaluate_intel_microcode};
use crate::logs_crash::{LogSummary, inspect_crash_report};
use crate::security::{
    FileCheckResult, MasqueradeAlert, SecurityAudit, analyze_pe_bytes,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub struct DemoStandBundle {
    pub demo_dir: PathBuf,
    pub file_check: FileCheckResult,
    pub crash_summary: LogSummary,
    pub diff_lines: Vec<String>,
    pub demo_masquerade: MasqueradeAlert,
}

/// Генерирует синтетический файл с валидным заголовком PE32+ (x86_64) и двумя секциями:
/// `.text` (низкая энтропия ~4.5) и `UPX1` (псевдослучайный поток с энтропией Шеннона ~7.95 бит/байт).
/// Файл не содержит исполняемого кода и полностью безопасен для антивирусов.
pub fn build_synthetic_packed_pe_bytes() -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let opt_hdr_size: u16 = 240; // Стандартный размер Optional Header PE32+
    let num_sections: u16 = 2;
    let sec_table_off = pe_offset + 24 + opt_hdr_size as usize;
    let raw_sec1_off: usize = 0x280;
    let raw_sec1_len: usize = 2048;
    let raw_sec2_off: usize = raw_sec1_off + raw_sec1_len;
    let raw_sec2_len: usize = 4096;
    let total_len = raw_sec2_off + raw_sec2_len;

    let mut buf = vec![0u8; total_len];
    // DOS Header: 'MZ' + e_lfanew = 0x80
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[60..64].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    // PE Signature + COFF Header (Machine = 0x8664 x64)
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    buf[pe_offset + 4..pe_offset + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[pe_offset + 6..pe_offset + 8].copy_from_slice(&num_sections.to_le_bytes());
    buf[pe_offset + 20..pe_offset + 22].copy_from_slice(&opt_hdr_size.to_le_bytes());

    // Секция 1: `.text` (обычная структурная энтропия)
    buf[sec_table_off..sec_table_off + 5].copy_from_slice(b".text");
    buf[sec_table_off + 16..sec_table_off + 20].copy_from_slice(&(raw_sec1_len as u32).to_le_bytes());
    buf[sec_table_off + 20..sec_table_off + 24].copy_from_slice(&(raw_sec1_off as u32).to_le_bytes());

    for i in 0..raw_sec1_len {
        buf[raw_sec1_off + i] = ((i * 7 + (i >> 3)) & 0x1F) as u8;
    }

    // Секция 2: `UPX1` (равномерное распределение SplitMix64 -> энтропия ~7.95 бит/байт)
    let s2 = sec_table_off + 40;
    buf[s2..s2 + 4].copy_from_slice(b"UPX1");
    buf[s2 + 16..s2 + 20].copy_from_slice(&(raw_sec2_len as u32).to_le_bytes());
    buf[s2 + 20..s2 + 24].copy_from_slice(&(raw_sec2_off as u32).to_le_bytes());

    let mut state: u64 = 0x5359_5350_554C_5345;
    for i in 0..raw_sec2_len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        buf[raw_sec2_off + i] = (z & 0xFF) as u8;
    }

    buf
}

/// Разворачивает учебный демо-стенд в `base_dir/Demo_Stand` и возвращает готовые результаты анализа
pub fn activate_demo_stand(
    base_dir: &Path,
    current_diag: &SystemDiagnostics,
    current_sec: &SecurityAudit,
) -> anyhow::Result<DemoStandBundle> {
    let demo_dir = base_dir.join("Demo_Stand");
    fs::create_dir_all(&demo_dir)?;

    // 1. Синтетический упакованный PE-образец
    let pe_path = demo_dir.join("demo_packed_sample.pebin");
    let pe_bytes = build_synthetic_packed_pe_bytes();
    fs::write(&pe_path, &pe_bytes)?;

    let mut sha = Sha256::new();
    sha.update(&pe_bytes);
    let sha_hex = format!("{:x}", sha.finalize());
    let b3_hex = blake3::hash(&pe_bytes).to_hex().to_string();
    let pe_report = analyze_pe_bytes(&pe_bytes);

    let file_check = FileCheckResult {
        file_name: "demo_packed_sample.pebin [УЧЕБНЫЙ СТЕНД]".into(),
        sha256: sha_hex.clone(),
        blake3_hash: b3_hex,
        signature_status: "NotSigned | Цифровая подпись отсутствует (учебный образец)".into(),
        vt_url: format!("https://www.virustotal.com/gui/file/{}", sha_hex),
        vt_api_summary: Some(
            "Демо-режим: офлайн-анализ Шеннона выявил упакованную секцию UPX1 без обращения к сети.".into(),
        ),
        pe_entropy: Some(pe_report),
    };

    // 2. Синтетический отчёт WER в кодировке UTF-16LE (с BOM FF FE)
    let wer_path = demo_dir.join("Demo_CAD_Crash_Report.wer");
    let wer_text = "\
Version=1\r\n\
EventType=APPCRASH\r\n\
EventTime=134098512000000000\r\n\
FriendlyEventName=Остановка работы графического модуля (Учебный стенд)\r\n\
AppName=CAD_Viewport3D.exe\r\n\
AppPath=C:\\Program Files\\School_IT_Polygon\\CAD_Viewport3D.exe\r\n\
OSVersion=10.0.26100.2.0.0.256.48\r\n\
Sig[0].Name=Имя приложения\r\n\
Sig[0].Value=CAD_Viewport3D.exe\r\n\
Sig[3].Name=Имя модуля с ошибкой\r\n\
Sig[3].Value=nvoglv64.dll\r\n\
Sig[6].Name=Код исключения\r\n\
Sig[6].Value=c0000005 (Access Violation)\r\n";

    let mut wer_utf16 = vec![0xFFu8, 0xFEu8];
    for u in wer_text.encode_utf16() {
        wer_utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&wer_path, wer_utf16)?;
    let crash_summary = inspect_crash_report(&wer_path);

    // 3. Два снимка «До» и «После» для демонстрации Diff-анализа
    let mut diag_before = current_diag.clone();
    diag_before.c_free_gb = 11.4;
    diag_before.microcode = evaluate_intel_microcode("Intel(R) Core(TM) i7-14700K [ДЕМО]", 0x123);

    let mut diag_after = current_diag.clone();
    diag_after.c_free_gb = 29.8;
    diag_after.microcode = evaluate_intel_microcode("Intel(R) Core(TM) i7-14700K [ДЕМО]", 0x12B);

    let snap_before = SystemSnapshot {
        created_at: "Демо: До обслуживания".into(),
        pc_host: "DEMO-PC".into(),
        pc_user: "DemoUser".into(),
        health_score: 55,
        health_reasons: vec![
            "Устаревший микрокод 0x123".into(),
            "Мало места на C: (11.4 ГБ)".into(),
        ],
        diagnostics: diag_before,
        benchmarks: BenchmarkResults::default(),
        security: current_sec.clone(),
        crash_count: 3,
        recent_crashes: Vec::new(),
        recent_win_events: Vec::new(),
        inspected_crashes: Vec::new(),
    };
    let snap_after = SystemSnapshot {
        created_at: "Демо: После обслуживания".into(),
        pc_host: "DEMO-PC".into(),
        pc_user: "DemoUser".into(),
        health_score: 95,
        health_reasons: Vec::new(),
        diagnostics: diag_after,
        benchmarks: BenchmarkResults::default(),
        security: current_sec.clone(),
        crash_count: 0,
        recent_crashes: Vec::new(),
        recent_win_events: Vec::new(),
        inspected_crashes: Vec::new(),
    };

    let _ = fs::write(
        demo_dir.join("demo_before.json"),
        serde_json::to_string_pretty(&snap_before).unwrap_or_default(),
    );
    let _ = fs::write(
        demo_dir.join("demo_after.json"),
        serde_json::to_string_pretty(&snap_after).unwrap_or_default(),
    );
    let diff_lines = diff_snapshots(&snap_before, &snap_after);

    // 4. Учебный пример мимикрии процесса (Дамерау — Левенштейн == 1: scvhost.exe вместо svchost.exe)
    let demo_masquerade = MasqueradeAlert {
        pid: 9420,
        process_name: "scvhost.exe [УЧЕБНЫЙ СТЕНД]".into(),
        exe_path: demo_dir.join("demo_packed_sample.pebin").display().to_string(),
        reason: "Учебная демонстрация MITRE T1036: транспозиция соседних букв (scvhost.exe <-> svchost.exe) и запуск вне System32".into(),
    };

    Ok(DemoStandBundle {
        demo_dir,
        file_check,
        crash_summary,
        diff_lines,
        demo_masquerade,
    })
}

/// Удаляет временную папку учебного стенда при выходе из демо-режима
pub fn cleanup_demo_stand(base_dir: &Path) {
    let demo_dir = base_dir.join("Demo_Stand");
    if demo_dir.exists() {
        let _ = fs::remove_dir_all(demo_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_pe_sample_triggers_shannon_packer_detection() {
        let bytes = build_synthetic_packed_pe_bytes();
        let rep = analyze_pe_bytes(&bytes);
        assert!(rep.is_pe);
        assert_eq!(rep.arch, "PE32+ (x86_64)");
        assert_eq!(rep.sections.len(), 2);
        assert!(rep.packed_suspect);
        assert!(rep.max_section_entropy > 7.5);
    }
}
