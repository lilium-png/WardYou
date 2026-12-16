//! Functions exposed to Dart by `flutter_rust_bridge`.
//!
//! This is the *only* module the generated bridge talks to. It stays thin:
//! orchestration, initialization and delegation to the real modules.

use crate::allowlist;
use crate::audit;
use crate::frb_generated::StreamSink;
use crate::models::{
    AllowReason, AllowRule, EngineStatus, QuarantineEntry, QuarantineResult, ScanEvent,
    ScanSummary, SystemAudit, Threat,
};
use crate::quarantine;
use crate::scanner::{self, ScanConfig};
use crate::signatures::SignatureDb;
use crate::state::{lock_or_recover, AppDirs, CORE};
use anyhow::{bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

pub const APP_VERSION: &str = "0.1.0";

fn app_root() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("WardYou")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".wardyou")
    } else {
        std::env::temp_dir().join("WardYou")
    }
}

/// Create local storage and the AES key if needed. Idempotent.
pub fn init_engine() -> Result<EngineStatus> {
    if CORE.dirs.get().is_none() {
        let root = app_root();
        let quarantine = root.join("quarantine");
        fs::create_dir_all(&root)
            .with_context(|| format!("Cannot create WardYou data folder: {}", root.display()))?;
        fs::create_dir_all(&quarantine)?;

        let dirs = AppDirs {
            root: root.clone(),
            quarantine,
            manifest: root.join("manifest.json"),
            key_file: root.join("key.bin"),
            signature_file: root.join("signatures.txt"),
            allowlist: root.join("allowlist.json"),
        };

        let key: [u8; 32] = if dirs.key_file.exists() {
            let bytes = fs::read(&dirs.key_file)
                .with_context(|| format!("Cannot read key: {}", dirs.key_file.display()))?;
            if bytes.len() != 32 {
                bail!("WardYou key file is corrupt (expected 32 bytes, got {})", bytes.len());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            key
        } else {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            fs::write(&dirs.key_file, key)?;
            key
        };

        let _ = CORE.dirs.set(dirs);
        let _ = CORE.key.set(key);
    }
    Ok(status())
}

pub fn get_status() -> EngineStatus {
    status()
}

fn status() -> EngineStatus {
    let initialized = CORE.dirs.get().is_some();
    let quarantine_dir = CORE
        .dirs
        .get()
        .map(|d| d.quarantine.to_string_lossy().into_owned())
        .unwrap_or_default();
    let last_scan_at = lock_or_recover(&CORE.last_summary)
        .as_ref()
        .map(|summary| summary.finished_at.clone());

    EngineStatus {
        version: APP_VERSION.to_owned(),
        initialized,
        database_ready: initialized,
        signatures_count: SignatureDb::builtin().len() as i32,
        quarantine_dir,
        key_ready: CORE.key.get().is_some(),
        scan_in_progress: crate::state::is_scanning(),
        last_scan_at,
    }
}

/// Scan Downloads, Desktop, Documents and the current user's Temp folder.
pub fn quick_scan(sink: StreamSink<ScanEvent>) -> Result<()> {
    let config = ScanConfig {
        paths: default_scan_paths(),
        ..Default::default()
    };
    scanner::run_scan(config, sink).map(|_| ())
}

/// Scan exactly the paths chosen in the UI.
pub fn selective_scan(paths: Vec<String>, sink: StreamSink<ScanEvent>) -> Result<()> {
    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    let existing: Vec<PathBuf> = paths.into_iter().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        bail!("None of the selected paths exist");
    }
    let config = ScanConfig {
        paths: existing,
        ..Default::default()
    };
    scanner::run_scan(config, sink).map(|_| ())
}

pub fn cancel_scan() -> bool {
    crate::state::request_cancel()
}

pub fn get_last_summary() -> Option<ScanSummary> {
    lock_or_recover(&CORE.last_summary).clone()
}

pub fn get_threats() -> Vec<Threat> {
    lock_or_recover(&CORE.threats).clone()
}

pub fn get_audit() -> SystemAudit {
    audit::collect_audit()
}

pub fn quarantine_file(path: String, reason: String) -> Result<QuarantineResult> {
    quarantine::quarantine_file(&path, &reason)
}

pub fn restore_quarantine(id: String) -> Result<String> {
    quarantine::restore(&id)
}

pub fn delete_quarantine(id: String) -> Result<()> {
    quarantine::delete(&id)
}

pub fn list_quarantine() -> Vec<QuarantineEntry> {
    quarantine::list()
}

/// Добавить правило «одобрить / ложный детект / разрешить».
/// Пустой `sha256` создаёт правило по пути, пустой `path` — только по хешу.
pub fn add_allow_rule(
    sha256: String,
    path: String,
    reason: AllowReason,
    note: String,
) -> Result<AllowRule> {
    allowlist::add(sha256, path, reason, note)
}

pub fn list_allow_rules() -> Vec<AllowRule> {
    allowlist::load()
}

pub fn remove_allow_rule(id: String) -> Result<()> {
    allowlist::remove(&id)
}

/// Безопасное удаление найденного файла: проверяется SHA-256 и запрещено
/// удалять системные файлы и каталоги Program Files.
pub fn delete_detected_file(path: String, expected_sha256: String) -> Result<()> {
    let target = PathBuf::from(&path);
    let canonical = target
        .canonicalize()
        .with_context(|| format!("File is missing or unreadable: {path}"))?;
    if !canonical.is_file() {
        bail!("Refusing to delete a non-file: {}", canonical.display());
    }

    let lowered = canonical.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    for protected in ["c:\\windows\\", "c:\\program files", "c:\\program files (x86)"] {
        if lowered.starts_with(protected) {
            bail!("Refusing to delete a system file: {}", canonical.display());
        }
    }

    let bytes = fs::read(&canonical)
        .with_context(|| format!("Access denied reading {}", canonical.display()))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if !expected_sha256.is_empty() && !actual.eq_ignore_ascii_case(&expected_sha256) {
        bail!(
            "File changed since detection (expected {}, got {}); refusing to delete",
            expected_sha256,
            actual
        );
    }

    fs::remove_file(&canonical)
        .with_context(|| format!("Cannot delete {}", canonical.display()))
}

fn default_scan_paths() -> Vec<PathBuf> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    let mut paths = Vec::new();
    for folder in ["Downloads", "Desktop", "Documents"] {
        let candidate = PathBuf::from(&home).join(folder);
        if candidate.is_dir() {
            paths.push(candidate);
        }
    }
    for key in ["TEMP", "TMP"] {
        if let Ok(temp) = std::env::var(key) {
            let candidate = PathBuf::from(temp);
            if candidate.is_dir() && !paths.contains(&candidate) {
                paths.push(candidate);
            }
        }
    }
    paths
}
