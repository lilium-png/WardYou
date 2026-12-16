//! Multi-threaded, cancellable, streaming local scanner.
//!
//! Design rules:
//!   * one read pass per file (hash + heuristic sample together);
//!   * permission and I/O failures are counted, never propagated to the UI;
//!   * the `StreamSink` is throttled so the UI is not flooded from 16 threads;
//!   * cancellation is checked between files via a single `AtomicBool`.

use crate::allowlist::AllowRules;
use crate::entropy;
use crate::frb_generated::StreamSink;
use crate::models::{
    format_bytes, new_id, now_rfc3339, ScanEvent, ScanPhase, ScanSummary, Severity, Threat,
    ThreatKind,
};
use crate::signatures::SignatureDb;
use crate::state::{lock_or_recover, CORE};
use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Tuned for an interactive desktop app. All values are local-only policy.
pub struct ScanConfig {
    pub paths: Vec<PathBuf>,
    pub max_file_size: u64,
    pub entropy_sample: usize,
    pub entropy_threshold: f64,
    pub scan_content: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            max_file_size: 512 * 1024 * 1024,
            entropy_sample: 256 * 1024,
            entropy_threshold: 7.4,
            scan_content: true,
        }
    }
}

#[derive(Debug, Clone)]
struct Inspection {
    bytes: u64,
    threat: Option<Threat>,
    suppressed: bool,
}

const EXECUTABLE_EXTENSIONS: [&str; 7] = ["exe", "dll", "scr", "com", "cpl", "efi", "sys"];
const SCRIPT_EXTENSIONS: [&str; 5] = ["ps1", "bat", "cmd", "vbs", "js"];

/// Run a full scan. Safe to call only when no other scan is active.
pub fn run_scan(config: ScanConfig, sink: StreamSink<ScanEvent>) -> Result<ScanSummary> {
    if CORE
        .scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        anyhow::bail!("A scan is already running");
    }

    CORE.cancel.store(false, Ordering::SeqCst);
    lock_or_recover(&CORE.threats).clear();
    let started_wall = now_rfc3339();
    let started = Instant::now();
    let db = SignatureDb::builtin();
    let allow = AllowRules::load();

    // ---------------------------------------------------------------- enumerate
    let mut files: Vec<PathBuf> = Vec::new();
    let mut enumeration_errors = 0i64;
    let mut last_enumeration_notice = Instant::now();
    for root in &config.paths {
        if CORE.cancel.load(Ordering::SeqCst) {
            break;
        }
        if !root.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false) // never chase symlinks out of the scan root
            .same_file_system(false)
            .into_iter()
        {
            match entry {
                Ok(entry) if entry.file_type().is_file() => files.push(entry.into_path()),
                Ok(_) => {}
                Err(error) => {
                    enumeration_errors += 1;
                    // Access-denied folders are expected; keep walking.
                    // Throttled so a locked-down profile cannot flood the UI.
                    if last_enumeration_notice.elapsed() >= Duration::from_millis(250) {
                        last_enumeration_notice = Instant::now();
                        let _ = sink.add(ScanEvent::notice(
                            ScanPhase::Enumerating,
                            format!(
                                "Skipped {enumeration_errors} unreadable entries so far, latest: {error}"
                            ),
                        ));
                    }
                }
            }
        }
    }
    files.sort_unstable();
    let files_total = files.len() as i64;
    let _ = sink.add(ScanEvent::notice(
        ScanPhase::Enumerating,
        format!(
            "Found {files_total} files ({}), {} unreadable entries skipped",
            format_bytes(files.iter().map(|p| meta_len(p)).sum()),
            enumeration_errors
        ),
    ));

    // ------------------------------------------------------------------ process
    let files_done = AtomicI64::new(0);
    let bytes_done = AtomicI64::new(0);
    let findings = AtomicI64::new(0);
    let errors = AtomicI64::new(enumeration_errors);
    let suppressed = AtomicI64::new(0);
    let last_emit_ms = AtomicU64::new(0);
    // Отдельный троттлинг для ошибок: при массовом Access Denied иначе
    // поток событий завалит UI десятками тысяч сообщений в секунду.
    let last_notice_ms = AtomicU64::new(0);

    files.par_iter().for_each(|path| {
        if CORE.cancel.load(Ordering::Relaxed) {
            return;
        }

        match inspect_file(path, &config, &db, &allow) {
            Ok(inspection) => {
                bytes_done.fetch_add(inspection.bytes as i64, Ordering::Relaxed);
                if inspection.suppressed {
                    suppressed.fetch_add(1, Ordering::Relaxed);
                } else if let Some(threat) = inspection.threat {
                    let count = findings.fetch_add(1, Ordering::Relaxed) + 1;
                    lock_or_recover(&CORE.threats).push(threat.clone());
                    let event = ScanEvent::detection(
                        path.to_string_lossy().into_owned(),
                        threat,
                        count as i32,
                    );
                    let _ = sink.add(event);
                }
            }
            Err(error) => {
                let error_count = errors.fetch_add(1, Ordering::Relaxed) + 1;
                let now_ms = started.elapsed().as_millis() as u64;
                let previous = last_notice_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(previous) >= 250
                    && last_notice_ms
                        .compare_exchange(
                            previous,
                            now_ms,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    let _ = sink.add(ScanEvent::notice(
                        ScanPhase::Hashing,
                        format!(
                            "Skipped {error_count} file(s) so far, latest: {} — {error}",
                            path.display()
                        ),
                    ));
                }
            }
        }

        let done = files_done.fetch_add(1, Ordering::Relaxed) + 1;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let previous = last_emit_ms.load(Ordering::Relaxed);
        let should_emit = elapsed_ms.saturating_sub(previous) >= 120 || done == files_total;
        if should_emit
            && last_emit_ms
                .compare_exchange(previous, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let bytes = bytes_done.load(Ordering::Relaxed) as f64;
            let seconds = started.elapsed().as_secs_f64().max(0.001);
            let phase = if done >= files_total {
                ScanPhase::Finishing
            } else {
                ScanPhase::Hashing
            };
            let event = ScanEvent::progress(
                phase,
                path.to_string_lossy().into_owned(),
                done,
                files_total,
                bytes as i64,
                bytes / seconds,
                elapsed_ms as i64,
                findings.load(Ordering::Relaxed) as i32,
                errors.load(Ordering::Relaxed) as i32,
                suppressed.load(Ordering::Relaxed) as i32,
                String::new(),
            );
            let _ = sink.add(event);
        }
    });

    // ------------------------------------------------------------------ finish
    let cancelled = CORE.cancel.load(Ordering::SeqCst);
    let phase = if cancelled {
        ScanPhase::Cancelled
    } else {
        ScanPhase::Done
    };
    let summary = ScanSummary {
        started_at: started_wall,
        finished_at: now_rfc3339(),
        files_scanned: files_done.load(Ordering::Relaxed),
        bytes_scanned: bytes_done.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed) as i32,
        suppressed: suppressed.load(Ordering::Relaxed) as i32,
        cancelled,
        threats: lock_or_recover(&CORE.threats).clone(),
    };
    *lock_or_recover(&CORE.last_summary) = Some(summary.clone());
    CORE.scanning.store(false, Ordering::SeqCst);

    let _ = sink.add(ScanEvent::progress(
        phase,
        String::new(),
        summary.files_scanned,
        files_total,
        summary.bytes_scanned,
        summary.bytes_scanned as f64 / started.elapsed().as_secs_f64().max(0.001),
        started.elapsed().as_millis() as i64,
        summary.threats.len() as i32,
        summary.errors,
        summary.suppressed,
        if cancelled {
            "Scan cancelled — partial results kept".to_owned()
        } else {
            format!(
                "Scan complete: {} file(s), {} finding(s), {} suppressed, {} skipped",
                summary.files_scanned,
                summary.threats.len(),
                summary.suppressed,
                summary.errors
            )
        },
    ));

    Ok(summary)
}

fn meta_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// One file, one pass. Any I/O problem becomes an `Err` that the caller skips.
fn inspect_file(
    path: &Path,
    config: &ScanConfig,
    db: &SignatureDb,
    allow: &AllowRules,
) -> Result<Inspection> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot read metadata for {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Ok(Inspection {
            bytes: 0,
            threat: None,
            suppressed: false,
        });
    }
    let size = metadata.len();
    if size > config.max_file_size {
        // Oversized archives/installers are intentionally skipped rather than
        // risking memory pressure; still counted as scanned.
        return Ok(Inspection {
            bytes: 0,
            threat: None,
            suppressed: false,
        });
    }

    let file = File::open(path)
        .with_context(|| format!("access denied or file vanished: {}", path.display()))?;
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let mut hasher = Sha256::new();
    let mut sample = Vec::with_capacity(config.entropy_sample.min(size as usize));
    let mut chunk = [0u8; 64 * 1024];

    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
        if sample.len() < config.entropy_sample {
            let remaining = config.entropy_sample - sample.len();
            let take = remaining.min(read);
            sample.extend_from_slice(&chunk[..take]);
        }
    }

    let digest = hex::encode(hasher.finalize());

    // Локальные правила пользователя имеют приоритет над сигнатурами и
    // эвристикой: если файл одобрен, он больше не попадает в список угроз.
    if allow.matches(&digest, &path.to_string_lossy()) {
        return Ok(Inspection {
            bytes: size,
            threat: None,
            suppressed: true,
        });
    }

    let mut reasons: Vec<String> = Vec::new();
    let mut severity = Severity::Info;
    let mut kind = ThreatKind::SuspiciousSignature;
    let mut entropy = 0.0;

    if let Some(record) = db.match_hash(&digest) {
        reasons.push(format!("Known hash: {}", record.name));
        severity = record.severity;
        kind = ThreatKind::KnownHash;
    }

    if config.scan_content && !sample.is_empty() {
        for hit in db.scan_markers(&sample) {
            reasons.push(hit.label);
            promote(&mut severity, hit.severity);
        }
    }

    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_executable = EXECUTABLE_EXTENSIONS.contains(&extension.as_str());
    let is_script = SCRIPT_EXTENSIONS.contains(&extension.as_str());

    if is_executable && !sample.is_empty() {
        entropy = entropy::shannon_entropy(&sample);
        if entropy >= config.entropy_threshold {
            reasons.push(format!(
                "High Shannon entropy {:.2} ({}) — likely packed/encrypted",
                entropy,
                entropy::band(entropy)
            ));
            if Severity::High > severity {
                severity = Severity::High;
                kind = ThreatKind::HighEntropy;
            }
        }
    }

    if let Some(reason) = unusual_location(path, is_executable || is_script) {
        reasons.push(reason);
        if Severity::Medium > severity {
            severity = Severity::Medium;
            kind = ThreatKind::SuspiciousLocation;
        }
    }

    if reasons.is_empty() {
        return Ok(Inspection {
            bytes: size,
            threat: None,
            suppressed: false,
        });
    }

    // A known hash always wins over a weak location signal.
    if kind == ThreatKind::KnownHash {
        severity = Severity::Critical;
    }

    let threat = Threat {
        id: new_id(),
        path: path.to_string_lossy().into_owned(),
        kind,
        severity,
        sha256: digest,
        entropy,
        size: size as i64,
        reason: reasons.join("; "),
        detected_at: now_rfc3339(),
    };

    Ok(Inspection {
        bytes: size,
        threat: Some(threat),
        suppressed: false,
    })
}

fn promote(current: &mut Severity, incoming: Severity) {
    if incoming > *current {
        *current = incoming;
    }
}

fn unusual_location(path: &Path, is_executable: bool) -> Option<String> {
    if !is_executable {
        return None;
    }
    let text = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    for (needle, label) in [
        ("\\temp\\", "Temp directory"),
        ("\\appdata\\roaming\\", "AppData\\Roaming"),
        ("\\users\\public\\", "Public user profile"),
        ("\\programdata\\", "ProgramData"),
        ("\\downloads\\", "Downloads folder"),
    ] {
        if text.contains(needle) {
            return Some(format!("Executable launched from unusual location: {label}"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_executable_is_unusual() {
        let path = Path::new(r"C:\Users\Bob\AppData\Local\Temp\payload.exe");
        assert!(unusual_location(path, true).is_some());
        assert!(unusual_location(path, false).is_none());
    }

    #[test]
    fn program_files_is_fine() {
        let path = Path::new(r"C:\Program Files\Vendor\tool.exe");
        assert!(unusual_location(path, true).is_none());
    }
}
