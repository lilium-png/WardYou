//! Process-wide state. All mutable data is behind atomics or locks so that
//! rayon workers and the cancellation call from the UI can coexist safely.

use crate::models::{ScanSummary, Threat};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

pub struct AppDirs {
    #[allow(dead_code)]
    pub root: PathBuf,
    pub quarantine: PathBuf,
    pub manifest: PathBuf,
    pub key_file: PathBuf,
    pub signature_file: PathBuf,
    pub allowlist: PathBuf,
}

pub struct CoreState {
    pub dirs: OnceLock<AppDirs>,
    pub key: OnceLock<[u8; 32]>,
    pub cancel: AtomicBool,
    pub scanning: AtomicBool,
    pub last_summary: Mutex<Option<ScanSummary>>,
    pub threats: Mutex<Vec<Threat>>,
}

impl CoreState {
    pub const fn new() -> Self {
        Self {
            dirs: OnceLock::new(),
            key: OnceLock::new(),
            cancel: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            last_summary: Mutex::new(None),
            threats: Mutex::new(Vec::new()),
        }
    }
}

pub static CORE: CoreState = CoreState::new();

pub fn is_scanning() -> bool {
    CORE.scanning.load(Ordering::SeqCst)
}

/// Ignore a late cancel that arrives after a scan has finished.
pub fn request_cancel() -> bool {
    if is_scanning() {
        CORE.cancel.store(true, Ordering::SeqCst);
        true
    } else {
        false
    }
}

/// Best-effort lock helper: a poisoned mutex must not crash a system scanner.
pub fn lock_or_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
