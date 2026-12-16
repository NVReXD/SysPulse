use anyhow::{Context, Result, bail};
use std::env;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, SYSTEMTIME};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink() || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub fn local_hms() -> String {
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

pub fn is_running_as_admin() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned_size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_size,
        ) != 0;
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn restart_as_admin() -> Result<()> {
    let exe = env::current_exe().context("не удалось определить путь к SysPulse.exe")?;
    let verb = to_wide("runas");
    let file = to_wide(exe.as_os_str());
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) <= 32 {
        bail!("Запрос UAC был отменён или завершился ошибкой (код {})", result as isize);
    }
    Ok(())
}

pub fn open_shell_target(target: &str) {
    let verb = to_wide("open");
    let file = to_wide(target);
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn reveal_in_explorer(path: &Path) {
    let arg = format!("/select,\"{}\"", path.display());
    let _ = Command::new("explorer.exe").raw_arg(arg).spawn();
}

pub fn run_powershell(script: &str) -> Result<String> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {}",
        script
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("не удалось запустить PowerShell")?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stdout.is_empty() && !stderr.is_empty() {
        return Ok(stderr);
    }
    Ok(stdout)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time_low: u32,
    process_start_time_high: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; 256],
    str_service_short_name: [u16; 64],
    application_type: u32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

#[link(name = "rstrtmgr")]
unsafe extern "system" {
    fn RmStartSession(p_session_handle: *mut u32, dw_session_flags: u32, str_session_key: *mut u16) -> u32;
    fn RmRegisterResources(
        dw_session_handle: u32,
        n_files: u32,
        rgs_file_names: *const *const u16,
        n_applications: u32,
        rg_applications: *const RmUniqueProcess,
        n_services: u32,
        rgs_service_names: *const *const u16,
    ) -> u32;
    fn RmGetList(
        dw_session_handle: u32,
        pn_proc_info_needed: *mut u32,
        pn_proc_info: *mut u32,
        rg_affected_apps: *mut RmProcessInfo,
        lpdw_reboot_reasons: *mut u32,
    ) -> u32;
    fn RmEndSession(dw_session_handle: u32) -> u32;
}

pub fn find_locking_processes(path: &Path) -> Result<Vec<(u32, String)>> {
    let wide_path = to_wide(path.as_os_str());
    let mut session: u32 = 0;
    let mut key_buf = [0u16; 64];

    unsafe {
        let rc = RmStartSession(&mut session, 0, key_buf.as_mut_ptr());
        if rc != 0 {
            bail!("RmStartSession вернул ошибку {}", rc);
        }

        let file_ptr = wide_path.as_ptr();
        let reg_rc = RmRegisterResources(
            session,
            1,
            &file_ptr,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        );
        if reg_rc != 0 {
            RmEndSession(session);
            bail!("RmRegisterResources вернул ошибку {}", reg_rc);
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;
        let first_rc = RmGetList(session, &mut needed, &mut count, std::ptr::null_mut(), &mut reasons);

        let mut result = Vec::new();

        if first_rc == 234 && needed > 0 {
            let mut infos = vec![std::mem::zeroed::<RmProcessInfo>(); needed as usize];
            count = needed;
            let second_rc = RmGetList(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons);
            if second_rc == 0 {
                for info in infos.into_iter().take(count as usize) {
                    let end = info.str_app_name.iter().position(|&c| c == 0).unwrap_or(info.str_app_name.len());
                    let name = String::from_utf16_lossy(&info.str_app_name[..end]);
                    result.push((info.process.dw_process_id, name));
                }
            }
        }

        RmEndSession(session);
        Ok(result)
    }
}

pub fn to_wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

#[repr(C)]
struct DwmMargins {
    left: i32,
    right: i32,
    top: i32,
    bottom: i32,
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attribute: u32, value: *const std::ffi::c_void, size: u32) -> i32;
    fn DwmExtendFrameIntoClientArea(hwnd: isize, margins: *const DwmMargins) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetWindowLongW(hwnd: isize, index: i32) -> i32;
    fn SetWindowLongW(hwnd: isize, index: i32, new_long: i32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        hwnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
}

const GWL_STYLE: i32 = -16;
const WS_CAPTION: i32 = 0x00C0_0000;
const WS_SYSMENU: i32 = 0x0008_0000;
const WS_MINIMIZEBOX: i32 = 0x0002_0000;
const WS_MAXIMIZEBOX: i32 = 0x0001_0000;
const FRAMELESS_STRIP_MASK: i32 = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;

pub fn sync_frameless_window_style(hwnd: isize, frameless: bool) {
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE);
        let new_style = if frameless {
            style & !FRAMELESS_STRIP_MASK
        } else {
            style | FRAMELESS_STRIP_MASK
        };
        if new_style != style {
            SetWindowLongW(hwnd, GWL_STYLE, new_style);
        }
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

pub fn ensure_frameless_style_clean(hwnd: isize) -> bool {
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE);
        if (style & FRAMELESS_STRIP_MASK) != 0 {
            SetWindowLongW(hwnd, GWL_STYLE, style & !FRAMELESS_STRIP_MASK);
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            return true;
        }
        false
    }
}

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;

const DWMWCP_ROUND: i32 = 2;
const DWMSBT_NONE: i32 = 1;
const DWMSBT_TRANSIENTWINDOW: i32 = 3;
const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;

pub fn set_window_backdrop(hwnd: isize, glass: bool, dark: bool) -> bool {
    unsafe {
        let dark_val: i32 = if dark { 1 } else { 0 };
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const i32 as *const std::ffi::c_void,
            4,
        );

        let corner = DWMWCP_ROUND;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner as *const i32 as *const std::ffi::c_void,
            4,
        );

        let caption_col: u32 = if glass {
            DWMWA_COLOR_NONE
        } else if dark {
            0x001D_100D
        } else {
            0x00FB_F6F4
        };
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            &caption_col as *const u32 as *const std::ffi::c_void,
            4,
        );

        let text_col: u32 = if dark { 0x00F5_EAE6 } else { 0x0027_1811 };
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            &text_col as *const u32 as *const std::ffi::c_void,
            4,
        );

        let kind: i32 = if glass { DWMSBT_TRANSIENTWINDOW } else { DWMSBT_NONE };
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            &kind as *const i32 as *const std::ffi::c_void,
            4,
        );

        let m = if glass {
            DwmMargins { left: -1, right: -1, top: -1, bottom: -1 }
        } else {
            DwmMargins { left: 0, right: 0, top: 0, bottom: 0 }
        };
        DwmExtendFrameIntoClientArea(hwnd, &m);

        hr == 0
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryTimerResolution(
        minimum_resolution: *mut u32,
        maximum_resolution: *mut u32,
        current_resolution: *mut u32,
    ) -> i32;
}

pub fn query_nt_timer_resolution() -> Option<(f64, f64, f64)> {
    let mut coarsest_100ns: u32 = 0;
    let mut finest_100ns: u32 = 0;
    let mut current_100ns: u32 = 0;
    let status = unsafe {
        NtQueryTimerResolution(&mut coarsest_100ns, &mut finest_100ns, &mut current_100ns)
    };
    if status == 0 && current_100ns > 0 {
        let to_ms = |v: u32| ((v as f64 / 10_000.0) * 1000.0).round() / 1000.0;
        Some((to_ms(current_100ns), to_ms(finest_100ns), to_ms(coarsest_100ns)))
    } else {
        None
    }
}

pub fn is_context_menu_installed() -> bool {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    hkcu.open_subkey(r"Software\Classes\*\shell\SysPulseLockCheck").is_ok()
}

pub fn set_context_menu_installed(enable: bool) -> Result<String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let key_path = r"Software\Classes\*\shell\SysPulseLockCheck";

    if !enable {
        let _ = hkcu.delete_subkey_all(key_path);
        return Ok("Пункт «Кто блокирует файл?» удалён из контекстного меню ПКМ.".into());
    }

    let exe = env::current_exe().context("не удалось определить путь к SysPulse.exe")?;
    let (key, _) = hkcu.create_subkey(key_path)?;
    key.set_value("", &"Кто блокирует файл? (SysPulse)")?;
    key.set_value("Icon", &exe.display().to_string())?;

    let (cmd_key, _) = key.create_subkey("command")?;
    let cmd_val = format!("\"{}\" --check-lock \"%1\"", exe.display());
    cmd_key.set_value("", &cmd_val)?;

    Ok("Пункт «Кто блокирует файл? (SysPulse)» добавлен в меню ПКМ Windows!".into())
}

