//! Local system audit: live processes and Windows Run-key autostart entries.
//!
//! No process is terminated and no registry key is modified — this module only
//! reads and classifies. Failures degrade to a smaller report, never a crash.

use crate::models::{now_rfc3339, AutostartEntry, ProcessInfo, SystemAudit};
use sysinfo::{ProcessesToUpdate, System};

const SUSPICIOUS_COMMAND_MARKERS: [&str; 10] = [
    "powershell -enc",
    "powershell.exe -enc",
    "frombase64string",
    "cmd.exe /c",
    "rundll32",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32 /s",
    "invoke-expression",
];

const SUSPICIOUS_PATH_MARKERS: [&str; 5] = [
    "\\temp\\",
    "\\appdata\\roaming\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\downloads\\",
];

pub fn collect_audit() -> SystemAudit {
    let processes = collect_processes();
    let (autostart, note) = collect_autostart();

    let unusual_processes = processes.iter().filter(|p| p.unusual_location).count() as i32;
    let suspicious_autostart = autostart.iter().filter(|e| e.suspicious).count() as i32;

    SystemAudit {
        collected_at: now_rfc3339(),
        processes,
        autostart,
        unusual_processes,
        suspicious_autostart,
        note,
    }
}

fn collect_processes() -> Vec<ProcessInfo> {
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);

    let mut processes: Vec<ProcessInfo> = system
        .processes()
        .iter()
        .map(|(pid, process)| {
            let name = process.name().to_string_lossy().trim().to_owned();
            let executable = process.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let (unusual, reason) = classify_process_path(&executable);
            ProcessInfo {
                pid: pid.as_u32() as i32,
                name: if name.is_empty() {
                    executable
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or("unknown")
                        .to_owned()
                } else {
                    name
                },
                executable_path: executable,
                memory_bytes: process.memory() as i64,
                unusual_location: unusual,
                reason,
            }
        })
        .collect();

    processes.sort_by(|a, b| {
        b.unusual_location
            .cmp(&a.unusual_location)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    processes
}

fn classify_process_path(path: &str) -> (bool, String) {
    if path.is_empty() {
        return (false, String::new());
    }
    let lowered = path.to_ascii_lowercase().replace('/', "\\");
    for marker in SUSPICIOUS_PATH_MARKERS {
        if lowered.contains(marker) {
            return (
                true,
                format!("Executable runs from an unusual folder ({marker})"),
            );
        }
    }
    let trusted = lowered.starts_with("c:\\windows\\")
        || lowered.starts_with("c:\\program files")
        || lowered.starts_with("c:\\programdata\\microsoft\\");
    if !trusted && lowered.ends_with(".exe") {
        return (true, "Executable outside trusted system directories".to_owned());
    }
    (false, String::new())
}

#[cfg(windows)]
fn collect_autostart() -> (Vec<AutostartEntry>, String) {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    let locations: [(&str, winreg::HKEY, &str); 6] = [
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];

    for (hive_label, hive, path) in locations {
        let key = match RegKey::predef(hive).open_subkey(path) {
            Ok(key) => key,
            Err(error) => {
                // Missing Wow6432Node on 32-bit systems is normal.
                if error.kind() != std::io::ErrorKind::NotFound {
                    skipped.push(format!("{hive_label}\\{path}: {error}"));
                }
                continue;
            }
        };

        for item in key.enum_values() {
            let (name, _) = match item {
                Ok(value) => value,
                Err(error) => {
                    skipped.push(format!("{hive_label}\\{path}: {error}"));
                    continue;
                }
            };

            // REG_SZ and REG_EXPAND_SZ both decode to String here.
            let command = match key.get_value::<String, _>(&name) {
                Ok(value) => value,
                Err(_) => match key.get_raw_value(&name) {
                    Ok(raw) => decode_reg_bytes(&raw.bytes),
                    Err(error) => {
                        skipped.push(format!("{hive_label}\\{path}\\{name}: {error}"));
                        continue;
                    }
                },
            };

            let (suspicious, reason) = classify_command(&command);
            entries.push(AutostartEntry {
                hive: hive_label.to_owned(),
                key: path.to_owned(),
                name,
                location: path.to_owned(),
                command,
                suspicious,
                reason,
            });
        }
    }

    entries.sort_by(|a, b| b.suspicious.cmp(&a.suspicious).then_with(|| a.name.cmp(&b.name)));
    let note = if skipped.is_empty() {
        format!("Read {} autostart entries from 6 registry keys.", entries.len())
    } else {
        format!(
            "Read {} entries; {} unreadable keys skipped (access denied or absent).",
            entries.len(),
            skipped.len()
        )
    };
    (entries, note)
}

#[cfg(not(windows))]
fn collect_autostart() -> (Vec<AutostartEntry>, String) {
    (
        Vec::new(),
        "Registry autostart is Windows-only. Run WardYou on Windows for full audit."
            .to_owned(),
    )
}

#[cfg(windows)]
fn decode_reg_bytes(bytes: &[u8]) -> String {
    if bytes.len() < 2 {
        return String::new();
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned()
}

fn classify_command(command: &str) -> (bool, String) {
    let lowered = command.to_ascii_lowercase().replace('/', "\\");
    let mut reasons: Vec<String> = Vec::new();

    for marker in SUSPICIOUS_COMMAND_MARKERS {
        if lowered.contains(marker) {
            reasons.push(format!("Command uses [{marker}]"));
        }
    }
    for marker in SUSPICIOUS_PATH_MARKERS {
        if lowered.contains(marker) {
            reasons.push(format!("Launches from unusual folder ({marker})"));
        }
    }

    if let Some(exe) = executable_from_command(command) {
        if let (true, reason) = classify_process_path(&exe) {
            reasons.push(reason);
        }
    }

    let suspicious = !reasons.is_empty();
    (suspicious, reasons.join("; "))
}

/// Extract the first quoted (or bare) executable token from a Run value.
fn executable_from_command(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("\"") {
        return trimmed[1..]
            .find("\"")
            .map(|end| trimmed[1..1 + end].to_owned());
    }
    trimmed
        .split_whitespace()
        .next()
        .filter(|token| token.to_ascii_lowercase().ends_with(".exe"))
        .map(|token| token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_powershell_is_suspicious() {
        let (suspicious, reason) = classify_command("powershell.exe -enc ZQBjAGgAbwA=");
        assert!(suspicious);
        assert!(reason.to_ascii_lowercase().contains("powershell"));
    }

    #[test]
    fn normal_program_is_not_suspicious() {
        let (suspicious, _) = classify_command(r#""C:\Program Files\Vendor\app.exe" --minimized"#);
        assert!(!suspicious);
    }
}
