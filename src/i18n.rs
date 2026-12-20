// Модуль локализации (RU / EN) и встроенного словаря всплывающих подсказок
// Позволяет переключать язык интерфейса на лету и объяснять сложные термины простым языком.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    Ru,
    En,
}

impl Default for Lang {
    fn default() -> Self {
        Lang::Ru
    }
}

/// Возвращает локализованную строку по ключу (русский или английский)
pub fn tr(lang: Lang, ru: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Ru => ru,
        Lang::En => en,
    }
}

/// Возвращает понятное объяснение технического термина для всплывающей подсказки (?)
pub fn term_tooltip(lang: Lang, term: &str) -> &'static str {
    match (term, lang) {
        ("Vmin Shift", Lang::Ru) => "Ошибка микрокода процессоров Intel 13/14 поколений (особенно i7/i9), вызывающая завышенное напряжение и постепенную деградацию кристалла. Лечится обновлением BIOS до ревизии микрокода 0x129 / 0x12B и новее.",
        ("Vmin Shift", Lang::En) => "Intel 13th/14th Gen CPU microcode issue causing elevated voltage and gradual instability. Fixed by updating BIOS to microcode 0x129 / 0x12B or newer.",

        ("S.M.A.R.T.", Lang::Ru) => "Встроенная система самодиагностики SSD/HDD. Предупреждает о перегреве, износе ячеек памяти и риске отказа накопителя заранее.",
        ("S.M.A.R.T.", Lang::En) => "Built-in SSD/HDD self-monitoring technology that predicts drive wear, overheating, and potential hardware failure.",

        ("HAGS", Lang::Ru) => "Hardware-Accelerated GPU Scheduling — аппаратное планирование графики. Переносит часть задач по управлению видеопамятью с процессора на видеокарту, снижая задержку в играх.",
        ("HAGS", Lang::En) => "Hardware-Accelerated GPU Scheduling offloads VRAM scheduling to the GPU to reduce latency in modern games.",

        ("DISM", Lang::Ru) => "Deployment Image Servicing and Management — штатная утилита Windows, которая восстанавливает повреждённое хранилище системных компонентов из официального образа.",
        ("DISM", Lang::En) => "Built-in Windows servicing tool that repairs a corrupted Windows component store image.",

        ("SFC", Lang::Ru) => "System File Checker (sfc /scannow) — проверяет целостность защищённых системных файлов Windows и заменяет повреждённые копиями из кэша.",
        ("SFC", Lang::En) => "System File Checker scans protected Windows system files and replaces corrupted ones.",

        ("CHKDSK", Lang::Ru) => "Check Disk (/f /r) — проверяет файловую систему на логические ошибки и ищет повреждённые физические сектора на диске. Для диска C: запускается при следующей перезагрузке.",
        ("CHKDSK", Lang::En) => "Checks filesystem integrity and scans for bad physical disk sectors. For C:, schedules check on next reboot.",

        ("Event ID 100", Lang::Ru) => "Системное событие журнала Windows Diagnostics-Performance, фиксирующее точное время загрузки ОС в миллисекундах и задержки драйверов/автозагрузки.",
        ("Event ID 100", Lang::En) => "Windows Diagnostics-Performance event recording exact OS boot duration in milliseconds.",

        ("UAC", Lang::Ru) => "Контроль учётных записей (User Account Control) — защитный механизм Windows, запрашивающий подтверждение перед изменением системных файлов и реестра.",
        ("UAC", Lang::En) => "User Account Control prompts before applications make administrative changes to Windows.",

        ("Dry Run", Lang::Ru) => "Безопасный режим анализа: программа только подсчитывает файлы и размер кэша, ничего не удаляя с диска.",
        ("Dry Run", Lang::En) => "Safe analysis mode: calculates file counts and sizes without deleting anything.",

        ("Authenticode", Lang::Ru) => "Цифровая подпись исполняемого файла (.exe), подтверждающая, что файл действительно выпущен указанным издателем и не был изменён.",
        ("Authenticode", Lang::En) => "Digital code signature verifying the publisher and integrity of an executable file.",

        ("RDP", Lang::Ru) => "Протокол удалённого рабочего стола (порт 3389). Если вы не подключаетесь к ПК удалённо, его рекомендуется держать выключенным.",
        ("RDP", Lang::En) => "Remote Desktop Protocol (port 3389). Should remain disabled if you do not use remote access.",

        ("Shannon Entropy", Lang::Ru) => "Информационная энтропия Шеннона H = -Σ p(x)·log₂ p(x) измеряет хаотичность байтов от 0 до 8 бит/байт. Обычный код программ имеет энтропию 5.0–6.6, а упакованные крипторами/протекторами вирусы и скрытые майнеры — выше 7.2 бит/байт.",
        ("Shannon Entropy", Lang::En) => "Shannon information entropy (0 to 8 bits/byte) measures byte randomness. Normal compiled code sits around 5.0–6.6, while packed or encrypted payloads typically exceed 7.2 bits/byte.",

        ("Masquerading", Lang::Ru) => "Маскировка процессов (MITRE ATT&CK T1036): техника вредоносного ПО, когда троян или майнер называет себя именем системной службы (например, svchost.exe в папке AppData или scvhost.exe с опечаткой).",
        ("Masquerading", Lang::En) => "Process Masquerading (MITRE ATT&CK T1036): malware disguising itself as a Windows system binary outside System32 or using lookalike typos/homoglyphs.",

        ("Battery & TRIM", Lang::Ru) => "Износ АКБ рассчитывается по отношению текущей полной ёмкости (FullChargedCapacity) к заводской (DesignedCapacity) из таблиц ACPI/WMI. TRIM (DisableDeleteNotify = 0) позволяет SSD заранее очищать неиспользуемые блоки NAND, снижая износ ячеек.",
        ("Battery & TRIM", Lang::En) => "Battery wear compares current FullChargedCapacity against factory DesignedCapacity via ACPI/WMI. TRIM prevents unnecessary SSD NAND write amplification.",

        ("Timer Resolution", Lang::Ru) => "NtQueryTimerResolution (ntdll.dll) показывает частоту прерываний системного таймера ядра Windows. Стандартный шаг — 15.625 мс, высокоточный для игр, аудио и САПР — 0.5..1.0 мс. Джиттер планировщика измеряет реальное отклонение пробуждения потока в микросекундах.",
        ("Timer Resolution", Lang::En) => "NtQueryTimerResolution (ntdll.dll) queries the Windows kernel clock tick (15.625 ms default vs 0.5–1.0 ms high-precision). Scheduler jitter measures thread wakeup latency variance in microseconds.",

        _ => "Системный параметр диагностики Windows.",
    }
}
