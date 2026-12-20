// Модуль 7: Встроенный диспетчер процессов (user-mode аналог Process Hacker 2).
// Реализует Базу (снимок процессов, CPU/RAM, поиск, фильтр системных) и Лёгкие функции:
// завершение процесса / дерева, заморозка и разморозка (NtSuspendProcess / NtResumeProcess),
// смена приоритета CPU (SetPriorityClass).

use crate::win32::CREATE_NO_WINDOW;
use serde::{Deserialize, Serialize};
use std::os::windows::process::CommandExt;
use std::process::Command;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSort {
    Cpu,
    Ram,
    Name,
    Type,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    pub cmd_line: String,
    pub cpu_pct: f32,
    pub ram_mb: f64,
    pub is_system: bool,
}

/// Определяет, относится ли процесс к системным процессам Windows
/// по эталонным путям (`System32` / `SysWOW64` / `SystemApps`) или системным именам.
pub fn is_system_process(name: &str, exe_path: &str) -> bool {
    let lower_name = name.trim().to_lowercase();
    if matches!(
        lower_name.as_str(),
        "system"
            | "system idle process"
            | "idle"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "memory compression"
    ) {
        return true;
    }
    let p = exe_path.trim().to_lowercase();
    p.contains(r"\windows\system32\")
        || p.contains(r"\windows\syswow64\")
        || p.contains(r"\windows\systemapps\")
}

/// Собирает актуальный снимок всех запущенных процессов через `sysinfo`.
/// Завершившиеся процессы автоматически удаляются (`remove_dead_processes = true`),
/// CPU и RAM обновляются в реальном времени, а неизменные `exe` и `cmd` читаются только для новых PID.
pub fn collect_processes(sys: &mut System) -> Vec<ProcessEntry> {
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let cpus = sys.cpus().len().max(1) as f32;
    let mut out = Vec::with_capacity(sys.processes().len());
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().to_string();
        let exe_path = proc_
            .exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let cmd_line = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        let is_system = is_system_process(&name, &exe_path);
        out.push(ProcessEntry {
            pid: pid.as_u32(),
            parent_pid: proc_.parent().map(|p| p.as_u32()),
            name,
            exe_path,
            cmd_line,
            cpu_pct: (proc_.cpu_usage() / cpus).clamp(0.0, 100.0),
            ram_mb: proc_.memory() as f64 / 1024.0 / 1024.0,
            is_system,
        });
    }
    out
}

/// Фильтрует и сортирует список процессов по заданным критериям и направлению (`ascending`).
pub fn filter_and_sort_processes(
    all: &[ProcessEntry],
    needle: &str,
    hide_system: bool,
    sort: ProcessSort,
    ascending: bool,
) -> Vec<ProcessEntry> {
    let q = needle.trim().to_lowercase();
    let mut list: Vec<ProcessEntry> = all
        .iter()
        .filter(|p| {
            if hide_system && p.is_system {
                return false;
            }
            if !q.is_empty()
                && !p.name.to_lowercase().contains(&q)
                && !p.exe_path.to_lowercase().contains(&q)
                && !p.pid.to_string().contains(&q)
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();

    list.sort_by(|a, b| {
        let ord = match sort {
            ProcessSort::Cpu => a
                .cpu_pct
                .partial_cmp(&b.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.ram_mb.partial_cmp(&b.ram_mb).unwrap_or(std::cmp::Ordering::Equal)),
            ProcessSort::Ram => a
                .ram_mb
                .partial_cmp(&b.ram_mb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
            ProcessSort::Name => a
                .name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.pid.cmp(&b.pid)),
            ProcessSort::Type => a
                .is_system
                .cmp(&b.is_system)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        };
        if ascending { ord } else { ord.reverse() }
    });
    list
}

/// Строит плоский список `(ProcessEntry, depth)` для отображения дерева процессов (PID / PPID).
pub fn build_process_tree(list: &[ProcessEntry]) -> Vec<(ProcessEntry, usize)> {
    use std::collections::{HashMap, HashSet};
    let present: HashSet<u32> = list.iter().map(|p| p.pid).collect();
    let mut children: HashMap<u32, Vec<&ProcessEntry>> = HashMap::new();
    let mut roots: Vec<&ProcessEntry> = Vec::new();

    for p in list {
        if let Some(ppid) = p.parent_pid {
            if ppid != p.pid && present.contains(&ppid) {
                children.entry(ppid).or_default().push(p);
                continue;
            }
        }
        roots.push(p);
    }

    fn dfs<'a>(
        node: &'a ProcessEntry,
        depth: usize,
        children: &HashMap<u32, Vec<&'a ProcessEntry>>,
        visited: &mut HashSet<u32>,
        out: &mut Vec<(ProcessEntry, usize)>,
    ) {
        if !visited.insert(node.pid) {
            return;
        }
        out.push((node.clone(), depth));
        if let Some(kids) = children.get(&node.pid) {
            for k in kids {
                dfs(k, (depth + 1).min(6), children, visited, out);
            }
        }
    }

    let mut out = Vec::with_capacity(list.len());
    let mut visited = HashSet::new();
    for r in roots {
        dfs(r, 0, &children, &mut visited, &mut out);
    }
    // Если вдруг остались циклы — дописываем их на верхнем уровне
    for p in list {
        if !visited.contains(&p.pid) {
            dfs(p, 0, &children, &mut visited, &mut out);
        }
    }
    out
}

/// Расширенная сводка одного процесса (дисковый I/O, дескрипторы, маска ядер CPU).
#[derive(Debug, Clone, Default)]
pub struct ProcessDetails {
    pub read_mb: f64,
    pub write_mb: f64,
    pub other_ops: u64,
    pub handle_count: u32,
    pub affinity_mask: Option<usize>,
    pub system_mask: Option<usize>,
}

/// Информация о потоке процесса.
#[derive(Debug, Clone)]
pub struct ThreadInfo {
    pub tid: u32,
    pub base_priority: i32,
}

/// Информация о службе Windows, связанной с процессом.
#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: String,
}

// --- Прямые FFI-вызовы ntdll.dll и kernel32.dll для заморозки, приоритетов, Affinity, EcoQoS, IO, DLL и потоков ---

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn TerminateProcess(process: isize, exit_code: u32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn SetPriorityClass(process: isize, priority_class: u32) -> i32;
    fn SetProcessAffinityMask(process: isize, affinity_mask: usize) -> i32;
    fn GetProcessAffinityMask(process: isize, proc_mask: *mut usize, sys_mask: *mut usize) -> i32;
    fn SetProcessInformation(
        process: isize,
        info_class: u32,
        info: *const std::ffi::c_void,
        info_size: u32,
    ) -> i32;
    fn GetProcessIoCounters(process: isize, counters: *mut IoCounters) -> i32;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Thread32First(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
}

#[link(name = "psapi")]
unsafe extern "system" {
    fn EnumProcessModulesEx(
        process: isize,
        modules: *mut isize,
        cb: u32,
        cb_needed: *mut u32,
        filter_flag: u32,
    ) -> i32;
    fn GetModuleFileNameExW(
        process: isize,
        module: isize,
        filename: *mut u16,
        size: u32,
    ) -> u32;
}

#[repr(C)]
struct IoCounters {
    read_op_count: u64,
    write_op_count: u64,
    other_op_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct PowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const LIST_MODULES_ALL: u32 = 0x03;

/// Устанавливает маску привязки процесса к логическим ядрам CPU (`Affinity`).
pub fn set_process_affinity(pid: u32, mask: usize, label: &str) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Нельзя менять привязку ядер для PID 0/4.".into());
    }
    if mask == 0 {
        return Err("Маска ядер не может быть пустой.".into());
    }
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, 0, pid);
        if h == 0 {
            return Err(format!("Не удалось открыть PID {} для смены Affinity (нужны права администратора).", pid));
        }
        let ok = SetProcessAffinityMask(h, mask) != 0;
        CloseHandle(h);
        if ok {
            Ok(format!("Affinity для PID {} изменён: {}.", pid, label))
        } else {
            Err(format!("Не удалось применить Affinity для PID {}.", pid))
        }
    }
}

/// Включает или выключает режим энергосбережения **EcoQoS / Efficiency Mode**.
pub fn set_process_ecoqos(pid: u32, enable: bool) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Нельзя менять EcoQoS для PID 0/4.".into());
    }
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h == 0 {
            return Err(format!("Не удалось открыть PID {} для EcoQoS (попробуйте от администратора).", pid));
        }
        let state = PowerThrottlingState {
            version: 1,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: if enable { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
        };
        let ok = SetProcessInformation(
            h,
            PROCESS_POWER_THROTTLING_INFO_CLASS,
            &state as *const PowerThrottlingState as *const std::ffi::c_void,
            std::mem::size_of::<PowerThrottlingState>() as u32,
        ) != 0;
        CloseHandle(h);
        if ok {
            if enable {
                Ok(format!("Режим эффективности (EcoQoS) включён для PID {}.", pid))
            } else {
                Ok(format!("Режим эффективности (EcoQoS) выключен для PID {}.", pid))
            }
        } else {
            Err(format!("ОС отклонила переключение EcoQoS для PID {}.", pid))
        }
    }
}

/// Читает дисковый I/O, число открытых дескрипторов (Handles) и маску привязки ядер CPU.
pub fn query_process_details(pid: u32) -> ProcessDetails {
    let mut d = ProcessDetails::default();
    if pid == 0 || pid == 4 {
        return d;
    }
    unsafe {
        let mut h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if h == 0 {
            h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        }
        if h == 0 {
            return d;
        }
        let mut io = IoCounters {
            read_op_count: 0,
            write_op_count: 0,
            other_op_count: 0,
            read_transfer_count: 0,
            write_transfer_count: 0,
            other_transfer_count: 0,
        };
        if GetProcessIoCounters(h, &mut io) != 0 {
            d.read_mb = io.read_transfer_count as f64 / 1024.0 / 1024.0;
            d.write_mb = io.write_transfer_count as f64 / 1024.0 / 1024.0;
            d.other_ops = io.other_op_count;
        }
        let mut hc: u32 = 0;
        if GetProcessHandleCount(h, &mut hc) != 0 {
            d.handle_count = hc;
        }
        let mut pm: usize = 0;
        let mut sm: usize = 0;
        if GetProcessAffinityMask(h, &mut pm, &mut sm) != 0 {
            d.affinity_mask = Some(pm);
            d.system_mask = Some(sm);
        }
        CloseHandle(h);
    }
    d
}

/// Возвращает список путей всех загруженных DLL/модулей в процессе (`EnumProcessModulesEx`).
pub fn list_process_modules(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    if pid == 0 || pid == 4 {
        return out;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if h == 0 {
            return out;
        }
        let mut mods = vec![0isize; 1024];
        let mut needed: u32 = 0;
        if EnumProcessModulesEx(
            h,
            mods.as_mut_ptr(),
            (mods.len() * std::mem::size_of::<isize>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        ) != 0
        {
            let count = (needed as usize / std::mem::size_of::<isize>()).min(mods.len());
            let mut buf = [0u16; 520];
            for &m in &mods[..count] {
                if m == 0 {
                    continue;
                }
                let n = GetModuleFileNameExW(h, m, buf.as_mut_ptr(), buf.len() as u32);
                if n > 0 {
                    out.push(String::from_utf16_lossy(&buf[..n as usize]));
                }
            }
        }
        CloseHandle(h);
    }
    out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    out
}

/// Возвращает список потоков (TID и базовый приоритет), принадлежащих указанному процессу.
pub fn list_process_threads(pid: u32) -> Vec<ThreadInfo> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == -1 || snap == 0 {
            return out;
        }
        let mut entry = ThreadEntry32 {
            size: std::mem::size_of::<ThreadEntry32>() as u32,
            usage: 0,
            thread_id: 0,
            owner_process_id: 0,
            base_pri: 0,
            delta_pri: 0,
            flags: 0,
        };
        if Thread32First(snap, &mut entry) != 0 {
            loop {
                if entry.owner_process_id == pid {
                    out.push(ThreadInfo {
                        tid: entry.thread_id,
                        base_priority: entry.base_pri,
                    });
                }
                if Thread32Next(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out.sort_by_key(|t| t.tid);
    out
}

/// Возвращает список служб Windows, запущенных в рамках указанного PID (актуально для `svchost.exe`).
pub fn list_services_for_pid(pid: u32) -> Vec<ServiceEntry> {
    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$svcs = Get-CimInstance Win32_Service -Filter "ProcessId={}" | ForEach-Object {{
    [PSCustomObject]@{{
        name = "$($_.Name)"
        display = "$($_.DisplayName)"
        state = "$($_.State)"
    }}
}}
if ($svcs) {{ $svcs | ConvertTo-Json -Depth 2 -Compress }}
"#,
        pid
    );
    let Ok(raw) = crate::win32::run_powershell(&script) else {
        return Vec::new();
    };
    #[derive(Deserialize)]
    struct RawSvc {
        #[serde(default)]
        name: String,
        #[serde(default)]
        display: String,
        #[serde(default)]
        state: String,
    }
    let t = raw.trim();
    if t.is_empty() {
        return Vec::new();
    }
    let parsed: Vec<RawSvc> = if t.starts_with('[') {
        serde_json::from_str(t).unwrap_or_default()
    } else if t.starts_with('{') {
        serde_json::from_str::<RawSvc>(t).into_iter().collect()
    } else {
        Vec::new()
    };
    parsed
        .into_iter()
        .map(|s| ServiceEntry {
            name: s.name,
            display_name: s.display,
            state: s.state,
        })
        .collect()
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetFileInfoW(
        path: *const u16,
        file_attributes: u32,
        sfi: *mut ShFileInfoW,
        size: u32,
        flags: u32,
    ) -> usize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn DestroyIcon(hicon: isize) -> i32;
    fn GetIconInfo(hicon: isize, info: *mut IconInfo) -> i32;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetDIBits(
        hdc: isize,
        hbmp: isize,
        start: u32,
        lines: u32,
        bits: *mut u8,
        bmi: *mut BitmapInfo,
        usage: u32,
    ) -> i32;
    fn DeleteObject(obj: isize) -> i32;
}

#[repr(C)]
struct ShFileInfoW {
    hicon: isize,
    i_icon: i32,
    attributes: u32,
    display_name: [u16; 260],
    type_name: [u16; 80],
}

#[repr(C)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: isize,
    hbm_color: isize,
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_pels_per_meter: i32,
    y_pels_per_meter: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [u32; 1],
}

const SHGFI_ICON: u32 = 0x0000_0100;
const SHGFI_SMALLICON: u32 = 0x0000_0001;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;

/// Извлекает маленькую иконку (16×16 RGBA) из `.exe`-файла через Windows Shell API.
/// Возвращает `(width, height, rgba_bytes)` или `None`, если иконка недоступна.
pub fn extract_exe_icon_rgba(exe_path: &str) -> Option<(usize, usize, Vec<u8>)> {
    if exe_path.trim().is_empty() {
        return None;
    }
    let wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut sfi = ShFileInfoW {
            hicon: 0,
            i_icon: 0,
            attributes: 0,
            display_name: [0; 260],
            type_name: [0; 80],
        };
        let res = SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut sfi,
            std::mem::size_of::<ShFileInfoW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        );
        if res == 0 || sfi.hicon == 0 {
            return None;
        }

        let mut info = IconInfo {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask: 0,
            hbm_color: 0,
        };
        if GetIconInfo(sfi.hicon, &mut info) == 0 || info.hbm_color == 0 {
            if info.hbm_mask != 0 {
                DeleteObject(info.hbm_mask);
            }
            if info.hbm_color != 0 {
                DeleteObject(info.hbm_color);
            }
            DestroyIcon(sfi.hicon);
            return None;
        }

        const W: usize = 16;
        const H: usize = 16;
        let mut bmi = BitmapInfo {
            header: BitmapInfoHeader {
                size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                width: W as i32,
                height: -(H as i32), // top-down DIB
                planes: 1,
                bit_count: 32,
                compression: BI_RGB,
                size_image: 0,
                x_pels_per_meter: 0,
                y_pels_per_meter: 0,
                clr_used: 0,
                clr_important: 0,
            },
            colors: [0; 1],
        };

        let mut bgra = vec![0u8; W * H * 4];
        let hdc = GetDC(0);
        let got = if hdc != 0 {
            let n = GetDIBits(
                hdc,
                info.hbm_color,
                0,
                H as u32,
                bgra.as_mut_ptr(),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            ReleaseDC(0, hdc);
            n
        } else {
            0
        };

        if info.hbm_mask != 0 {
            DeleteObject(info.hbm_mask);
        }
        DeleteObject(info.hbm_color);
        DestroyIcon(sfi.hicon);

        if got == 0 {
            return None;
        }

        // BGRA -> RGBA
        let mut has_alpha = false;
        for px in bgra.chunks_exact_mut(4) {
            px.swap(0, 2);
            if px[3] != 0 {
                has_alpha = true;
            }
        }
        if !has_alpha {
            for px in bgra.chunks_exact_mut(4) {
                px[3] = 255;
            }
        }
        Some((W, H, bgra))
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process_handle: isize) -> i32;
    fn NtResumeProcess(process_handle: isize) -> i32;
}

const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
const PROCESS_SET_INFORMATION: u32 = 0x0200;

pub const PRIORITY_IDLE: u32 = 0x0000_0040;
pub const PRIORITY_BELOW_NORMAL: u32 = 0x0000_4000;
pub const PRIORITY_NORMAL: u32 = 0x0000_0020;
pub const PRIORITY_ABOVE_NORMAL: u32 = 0x0000_8000;
pub const PRIORITY_HIGH: u32 = 0x0000_0080;

/// Замораживает (`suspend = true`) или размораживает (`suspend = false`) процесс по PID.
pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Нельзя замораживать системное ядро (PID 0/4).".into());
    }
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h == 0 {
            return Err(format!(
                "Не удалось открыть процесс PID {} (возможно, нужны права администратора или это защищённый PPL-процесс).",
                pid
            ));
        }
        let status = if suspend {
            NtSuspendProcess(h)
        } else {
            NtResumeProcess(h)
        };
        CloseHandle(h);
        if status == 0 {
            if suspend {
                Ok(format!("Процесс PID {} заморожен (Suspend).", pid))
            } else {
                Ok(format!("Процесс PID {} разморожен (Resume).", pid))
            }
        } else {
            Err(format!("NTSTATUS 0x{:08X} при изменении состояния PID {}.", status as u32, pid))
        }
    }
}

/// Устанавливает класс приоритета CPU для процесса по PID.
pub fn set_process_priority(pid: u32, class: u32, label: &str) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Нельзя менять приоритет системного ядра (PID 0/4).".into());
    }
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h == 0 {
            return Err(format!(
                "Не удалось открыть процесс PID {} для смены приоритета (попробуйте запуск от администратора).",
                pid
            ));
        }
        let ok = SetPriorityClass(h, class) != 0;
        CloseHandle(h);
        if ok {
            Ok(format!("Приоритет PID {} изменён на «{}».", pid, label))
        } else {
            Err(format!("Не удалось изменить приоритет для PID {}.", pid))
        }
    }
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize) -> i32;
    fn LookupPrivilegeValueW(system_name: *const u16, name: *const u16, luid: *mut Luid) -> i32;
    fn AdjustTokenPrivileges(
        token_handle: isize,
        disable_all: i32,
        new_state: *const TokenPrivileges,
        buffer_length: u32,
        previous_state: *mut std::ffi::c_void,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct Luid {
    low_part: u32,
    high_part: i32,
}

#[repr(C)]
struct LuidAndAttributes {
    luid: Luid,
    attributes: u32,
}

#[repr(C)]
struct TokenPrivileges {
    privilege_count: u32,
    privileges: [LuidAndAttributes; 1],
}

const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_QUERY: u32 = 0x0008;
const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
const PROCESS_TERMINATE: u32 = 0x0001;

/// Включает `SeDebugPrivilege` для текущего процесса (максимум user-mode прав при запуске от Администратора).
/// Безопасный официальный Win32 API: не требует драйверов и не конфликтует с античитами.
pub fn enable_se_debug_privilege() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
            || token == 0
        {
            return;
        }
        let name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
        let mut luid = Luid { low_part: 0, high_part: 0 };
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) != 0 {
            let tp = TokenPrivileges {
                privilege_count: 1,
                privileges: [LuidAndAttributes {
                    luid,
                    attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(
                token,
                0,
                &tp,
                std::mem::size_of::<TokenPrivileges>() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
        CloseHandle(token);
    });
}

fn terminate_single_pid_direct(pid: u32) -> bool {
    enable_se_debug_privilege();
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h != 0 {
            let ok = TerminateProcess(h, 1) != 0;
            CloseHandle(h);
            return ok;
        }
    }
    false
}

/// Завершает процесс (`tree = false`) или всё дерево дочерних процессов (`tree = true`).
/// Использует максимум user-mode прав: `SeDebugPrivilege` + прямой Win32 `TerminateProcess` с резервным `taskkill /F`.
pub fn terminate_process(pid: u32, tree: bool) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Нельзя завершать системное ядро (PID 0/4).".into());
    }
    enable_se_debug_privilege();

    if !tree && terminate_single_pid_direct(pid) {
        return Ok(format!("Процесс PID {} завершён (Win32 SeDebugPrivilege).", pid));
    }

    if tree {
        // Сначала пробуем напрямую завершить всех потомков (снизу вверх) и сам корневой PID
        let mut sys = System::new();
        let all = collect_processes(&mut sys);
        let mut to_kill = Vec::new();
        let mut stack = vec![pid];
        let mut seen = std::collections::HashSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            to_kill.push(cur);
            for p in &all {
                if p.parent_pid == Some(cur) {
                    stack.push(p.pid);
                }
            }
        }
        let mut killed_root = false;
        for &kpid in to_kill.iter().rev() {
            let ok = terminate_single_pid_direct(kpid);
            if kpid == pid && ok {
                killed_root = true;
            }
        }
        if killed_root {
            return Ok(format!(
                "Дерево процесса PID {} завершено ({} шт., Win32 SeDebugPrivilege).",
                pid,
                to_kill.len()
            ));
        }
    }

    // Резервный вариант — системный taskkill /F (если процесс требует иной дескриптор)
    let pid_s = pid.to_string();
    let args: Vec<&str> = if tree {
        vec!["/PID", &pid_s, "/T", "/F"]
    } else {
        vec!["/PID", &pid_s, "/F"]
    };
    let out = Command::new("taskkill")
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Ошибка запуска taskkill: {}", e))?;
    if out.status.success() {
        if tree {
            Ok(format!("Дерево процесса PID {} завершено.", pid))
        } else {
            Ok(format!("Процесс PID {} завершён.", pid))
        }
    } else {
        Err(format!(
            "Не удалось завершить PID {} (код {:?} — возможно, защищённый процесс PPL или нужны права администратора).",
            pid,
            out.status.code()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_system_vs_user_processes() {
        assert!(is_system_process("svchost.exe", r"C:\Windows\System32\svchost.exe"));
        assert!(is_system_process("System", ""));
        assert!(!is_system_process("steam.exe", r"C:\Program Files (x86)\Steam\steam.exe"));
        assert!(!is_system_process("my_app.exe", r"C:\Users\Test\Downloads\my_app.exe"));
    }

    #[test]
    fn filters_and_sorts_processes_accurately() {
        let sample = vec![
            ProcessEntry {
                pid: 100,
                parent_pid: None,
                name: "svchost.exe".into(),
                exe_path: r"C:\Windows\System32\svchost.exe".into(),
                cmd_line: String::new(),
                cpu_pct: 1.0,
                ram_mb: 50.0,
                is_system: true,
            },
            ProcessEntry {
                pid: 200,
                parent_pid: None,
                name: "chrome.exe".into(),
                exe_path: r"C:\Program Files\Google\Chrome\chrome.exe".into(),
                cmd_line: String::new(),
                cpu_pct: 12.5,
                ram_mb: 800.0,
                is_system: false,
            },
            ProcessEntry {
                pid: 300,
                parent_pid: None,
                name: "discord.exe".into(),
                exe_path: r"C:\Users\Test\AppData\Local\Discord\discord.exe".into(),
                cmd_line: String::new(),
                cpu_pct: 25.0,
                ram_mb: 320.0,
                is_system: false,
            },
        ];

        let by_cpu = filter_and_sort_processes(&sample, "", true, ProcessSort::Cpu, false);
        assert_eq!(by_cpu.len(), 2);
        assert_eq!(by_cpu[0].name, "discord.exe");

        let by_ram = filter_and_sort_processes(&sample, "", true, ProcessSort::Ram, false);
        assert_eq!(by_ram[0].name, "chrome.exe");

        let by_name = filter_and_sort_processes(&sample, "", false, ProcessSort::Name, true);
        assert_eq!(by_name[0].name, "chrome.exe");

        let by_type = filter_and_sort_processes(&sample, "", false, ProcessSort::Type, true);
        assert!(!by_type[0].is_system);
    }

    #[test]
    fn builds_process_tree_hierarchy() {
        let sample = vec![
            ProcessEntry {
                pid: 10,
                parent_pid: None,
                name: "parent.exe".into(),
                exe_path: String::new(),
                cmd_line: String::new(),
                cpu_pct: 2.0,
                ram_mb: 100.0,
                is_system: false,
            },
            ProcessEntry {
                pid: 20,
                parent_pid: Some(10),
                name: "child.exe".into(),
                exe_path: String::new(),
                cmd_line: String::new(),
                cpu_pct: 1.0,
                ram_mb: 50.0,
                is_system: false,
            },
            ProcessEntry {
                pid: 30,
                parent_pid: Some(20),
                name: "grandchild.exe".into(),
                exe_path: String::new(),
                cmd_line: String::new(),
                cpu_pct: 0.5,
                ram_mb: 25.0,
                is_system: false,
            },
        ];
        let tree = build_process_tree(&sample);
        assert_eq!(tree.len(), 3);
        assert_eq!((tree[0].0.pid, tree[0].1), (10, 0));
        assert_eq!((tree[1].0.pid, tree[1].1), (20, 1));
        assert_eq!((tree[2].0.pid, tree[2].1), (30, 2));
    }
}
