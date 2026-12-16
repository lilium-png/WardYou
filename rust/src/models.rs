//! Data contracts shared with Flutter through `flutter_rust_bridge`.
//!
//! Everything here is plain data: no I/O, no platform calls. Keeping the
//! bridge surface in one place makes the generated Dart classes predictable.

use chrono::{DateTime, Utc};
use flutter_rust_bridge::frb;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// UTC timestamp in RFC 3339 — easy to display on both sides.
pub(crate) fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

pub(crate) fn new_id() -> String {
    Uuid::new_v4().to_string()
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub version: String,
    pub initialized: bool,
    pub database_ready: bool,
    pub signatures_count: i32,
    pub quarantine_dir: String,
    pub key_ready: bool,
    pub scan_in_progress: bool,
    pub last_scan_at: Option<String>,
}

#[frb]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanPhase {
    Idle,
    Enumerating,
    Hashing,
    Analyzing,
    Finishing,
    Cancelled,
    Done,
    Failed,
}

#[frb]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatKind {
    KnownHash,
    HighEntropy,
    SuspiciousSignature,
    SuspiciousLocation,
}

#[frb]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Threat {
    pub id: String,
    pub path: String,
    pub kind: ThreatKind,
    pub severity: Severity,
    pub sha256: String,
    pub entropy: f64,
    pub size: i64,
    pub reason: String,
    pub detected_at: String,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEvent {
    pub phase: ScanPhase,
    pub current_file: String,
    pub files_scanned: i64,
    pub files_total: i64,
    pub bytes_scanned: i64,
    pub speed_bps: f64,
    pub elapsed_ms: i64,
    pub findings: i32,
    pub errors: i32,
    /// Сколько находок подавлено локальными правилами разрешения.
    pub suppressed: i32,
    pub message: String,
    pub threat: Option<Threat>,
}

impl ScanEvent {
    pub(crate) fn progress(
        phase: ScanPhase,
        current_file: String,
        files_scanned: i64,
        files_total: i64,
        bytes_scanned: i64,
        speed_bps: f64,
        elapsed_ms: i64,
        findings: i32,
        errors: i32,
        suppressed: i32,
        message: String,
    ) -> Self {
        Self {
            phase,
            current_file,
            files_scanned,
            files_total,
            bytes_scanned,
            speed_bps,
            elapsed_ms,
            findings,
            errors,
            suppressed,
            message,
            threat: None,
        }
    }

    pub(crate) fn detection(current_file: String, threat: Threat, findings: i32) -> Self {
        Self {
            phase: ScanPhase::Analyzing,
            current_file,
            files_scanned: 0,
            files_total: 0,
            bytes_scanned: 0,
            speed_bps: 0.0,
            elapsed_ms: 0,
            findings,
            errors: 0,
            suppressed: 0,
            message: String::new(),
            threat: Some(threat),
        }
    }

    pub(crate) fn notice(phase: ScanPhase, message: String) -> Self {
        Self {
            phase,
            current_file: String::new(),
            files_scanned: 0,
            files_total: 0,
            bytes_scanned: 0,
            speed_bps: 0.0,
            elapsed_ms: 0,
            findings: 0,
            errors: 0,
            suppressed: 0,
            message,
            threat: None,
        }
    }
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub started_at: String,
    pub finished_at: String,
    pub files_scanned: i64,
    pub bytes_scanned: i64,
    pub errors: i32,
    pub suppressed: i32,
    pub cancelled: bool,
    pub threats: Vec<Threat>,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i32,
    pub name: String,
    pub executable_path: String,
    pub memory_bytes: i64,
    pub unusual_location: bool,
    pub reason: String,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutostartEntry {
    pub hive: String,
    pub key: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub suspicious: bool,
    pub reason: String,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemAudit {
    pub collected_at: String,
    pub processes: Vec<ProcessInfo>,
    pub autostart: Vec<AutostartEntry>,
    pub unusual_processes: i32,
    pub suspicious_autostart: i32,
    pub note: String,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub size: i64,
    pub reason: String,
    pub sha256: String,
    pub quarantined_at: String,
    pub encrypted: bool,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineResult {
    pub entry: QuarantineEntry,
    pub success: bool,
    pub message: String,
}

#[frb]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowReason {
    /// Пользователь подтвердил файл именно на этом устройстве.
    ApprovedOnDevice,
    /// Пользователь пометил срабатывание как ложное.
    FalsePositive,
    /// Общее разрешение без уточнения причины.
    Allowed,
}

#[frb]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowScope {
    /// Правило действует по SHA-256, независимо от пути.
    Hash,
    /// Правило действует на конкретный путь.
    Path,
}

#[frb]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowRule {
    pub id: String,
    pub scope: AllowScope,
    pub reason: AllowReason,
    /// Заполняется для правил по хешу.
    pub sha256: String,
    /// Заполняется для правил по пути.
    pub path: String,
    pub file_name: String,
    pub note: String,
    pub created_at: String,
}

/// Parses an optional RFC3339 value coming from bridge-generated Dart code.
#[allow(dead_code)]
pub(crate) fn parse_timestamp(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}
