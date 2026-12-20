// Модуль 3: Кнопки системного восстановления Windows (требуют прав администратора UAC):
// Точка восстановления, sfc /scannow, DISM /RestoreHealth и chkdsk /f /r с живым логом.

use crate::win32::{CREATE_NO_WINDOW, local_hms, run_powershell};
use crossbeam_channel::Sender;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    RestorePoint,
    SfcScannow,
    DismCheckHealth,
    DismRestoreHealth,
    ChkdskSystem,
}

/// Выполняет выбранную системную операцию и построчно отправляет вывод в интерфейс через канал
pub fn run_recovery_action(action: RecoveryAction, tx: Sender<String>) {
    let _ = tx.send(format!("[{}] Запуск операции: {:?}...", local_hms(), action));

    match action {
        RecoveryAction::RestorePoint => {
            let res = run_powershell(
                "Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue; \
                 Checkpoint-Computer -Description 'SysPulse Backup' -RestorePointType 'MODIFY_SETTINGS'; \
                 Write-Output 'Точка восстановления успешно создана.'"
            );
            match res {
                Ok(out) => { let _ = tx.send(format!("[{}] {}", local_hms(), out)); }
                Err(e) => { let _ = tx.send(format!("[{}] Ошибка создания точки восстановления: {}", local_hms(), e)); }
            }
        }
        RecoveryAction::SfcScannow => {
            stream_cmd("sfc.exe", &["/scannow"], &tx);
        }
        RecoveryAction::DismCheckHealth => {
            stream_cmd("DISM.exe", &["/Online", "/Cleanup-Image", "/CheckHealth"], &tx);
        }
        RecoveryAction::DismRestoreHealth => {
            stream_cmd("DISM.exe", &["/Online", "/Cleanup-Image", "/RestoreHealth"], &tx);
        }
        RecoveryAction::ChkdskSystem => {
            // Для системного диска C: chkdsk /f /r запрашивает Y/N для планирования при перезагрузке
            let res = run_powershell("echo Y | chkdsk C: /f /r");
            match res {
                Ok(out) => {
                    for line in out.lines() {
                        if !line.trim().is_empty() {
                            let _ = tx.send(line.to_string());
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(format!("Ошибка chkdsk: {}", e));
                }
            }
        }
    }

    let _ = tx.send(format!("[{}] Операция завершена.", local_hms()));
}

fn stream_cmd(program: &str, args: &[&str], tx: &Sender<String>) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let Ok(mut child) = cmd.spawn() else {
        let _ = tx.send(format!("Не удалось запустить {}", program));
        return;
    };

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().flatten() {
            let clean = line.replace('\0', "").trim().to_string();
            if !clean.is_empty() {
                let _ = tx.send(clean);
            }
        }
    }
    let _ = child.wait();
}
