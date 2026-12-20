// Потокобезопасный модуль дебаг-логирования всех действий пользователя и фоновых операций.
// Записывает события в файл `syspulse_debug.log` (в %LOCALAPPDATA%\SysPulse или в SysPulseData\ при Portable Mode).

use chrono::Local;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

struct LoggerState {
    path: PathBuf,
    file: Option<File>,
}

static LOGGER: OnceLock<Mutex<LoggerState>> = OnceLock::new();

/// Инициализирует файл дебаг-лога и записывает маркер начала новой сессии
pub fn init(log_path: PathBuf) {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok();

    let _ = LOGGER.set(Mutex::new(LoggerState {
        path: log_path,
        file,
    }));

    log_action("APP", "================ Новая сессия SysPulse ================");
}

/// Возвращает путь к текущему файлу дебаг-лога
pub fn log_path() -> Option<PathBuf> {
    LOGGER
        .get()
        .and_then(|m| m.lock().ok().map(|st| st.path.clone()))
}

/// Записывает действие пользователя или завершение фоновой задачи в лог с немедленным сбросом на диск
pub fn log_action(category: &str, message: &str) {
    write_line(category, message);
}

/// Записывает ошибку в дебаг-лог
pub fn log_error(category: &str, message: &str) {
    write_line(&format!("ERROR/{}", category), message);
}

fn write_line(tag: &str, message: &str) {
    let Some(mutex) = LOGGER.get() else {
        return;
    };
    let Ok(mut state) = mutex.lock() else {
        return;
    };
    if let Some(file) = state.file.as_mut() {
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let _ = writeln!(file, "[{}] [{}] {}", ts, tag, message);
        let _ = file.flush();
    }
}
