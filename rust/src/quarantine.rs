//! Local, encrypted quarantine.
//!
//! Layout under `%APPDATA%\WardYou`:
//!   key.bin        – 32-byte AES-256 key, generated once, never leaves disk
//!   quarantine/    – `<uuid>.ward` blobs: MAGIC | nonce(12) | AES-GCM ciphertext
//!   manifest.json  – original path, timestamp, reason, SHA-256, blob + nonce
//!
//! Restore verifies the SHA-256 of the decrypted bytes before touching disk.

use crate::models::{new_id, now_rfc3339, QuarantineEntry, QuarantineResult};
use crate::state::CORE;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"WARDYOU1";
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestRecord {
    entry: QuarantineEntry,
    blob: String,
    nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    records: Vec<ManifestRecord>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            version: 1,
            records: Vec::new(),
        }
    }
}

fn quarantine_dir() -> Result<&'static Path> {
    CORE.dirs
        .get()
        .map(|dirs| dirs.quarantine.as_path())
        .ok_or_else(|| anyhow!("Engine is not initialized"))
}

fn manifest_path() -> Result<PathBuf> {
    let dirs = CORE
        .dirs
        .get()
        .ok_or_else(|| anyhow!("Engine is not initialized"))?;
    Ok(dirs.manifest.clone())
}

fn cipher() -> Result<Aes256Gcm> {
    let key = CORE
        .key
        .get()
        .ok_or_else(|| anyhow!("Encryption key is not initialized"))?;
    Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("Invalid AES-256 key length"))
}

fn read_manifest() -> Result<Manifest> {
    let path = manifest_path()?;
    if !path.exists() {
        return Ok(Manifest::default());
    }
    let text = fs::read_to_string(&path)
        .with_context(|| format!("Cannot read quarantine manifest: {}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(Manifest::default());
    }
    let manifest: Manifest = serde_json::from_str(&text)
        .with_context(|| format!("Quarantine manifest is corrupt: {}", path.display()))?;
    Ok(manifest)
}

fn write_manifest(manifest: &Manifest) -> Result<()> {
    let path = manifest_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(manifest)?;
    // Write-then-rename keeps the manifest usable if the app is killed mid-write.
    // On Windows `rename` refuses to overwrite an existing destination, so the
    // old manifest must be removed first. The temp file is always written
    // before that, so a crash leaves at least one complete copy on disk.
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, text)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    fs::rename(&temp, &path)?;
    Ok(())
}

fn decrypt_blob(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < MAGIC.len() + NONCE_LEN {
        bail!("Quarantine blob is truncated");
    }
    if &blob[..MAGIC.len()] != MAGIC {
        bail!("Quarantine blob has an invalid header");
    }
    let nonce = &blob[MAGIC.len()..MAGIC.len() + NONCE_LEN];
    let ciphertext = &blob[MAGIC.len() + NONCE_LEN..];
    cipher()?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .map_err(|_| anyhow!("Decryption failed — wrong key or tampered blob"))
}

pub fn list() -> Vec<QuarantineEntry> {
    match read_manifest() {
        Ok(manifest) => manifest.records.into_iter().map(|r| r.entry).collect(),
        Err(_) => Vec::new(),
    }
}

/// Encrypt `source`, write the blob, then remove the original.
pub fn quarantine_file(source: &str, reason: &str) -> Result<QuarantineResult> {
    let quarantine = quarantine_dir()?;
    fs::create_dir_all(quarantine)?;

    let source_path = Path::new(source);
    let canonical = source_path
        .canonicalize()
        .with_context(|| format!("Source file is missing or unreadable: {source}"))?;
    if !canonical.is_file() {
        bail!("Quarantine accepts files only: {}", canonical.display());
    }

    let plaintext = fs::read(&canonical)
        .with_context(|| format!("Access denied reading {}", canonical.display()))?;
    if plaintext.is_empty() {
        bail!("Refusing to quarantine an empty file");
    }
    let sha256 = hex::encode(Sha256::digest(&plaintext));

    let id = new_id();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = cipher()?
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &[],
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    let mut blob = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    let blob_name = format!("{id}.ward");
    let blob_path = quarantine.join(&blob_name);
    fs::write(&blob_path, &blob)?;

    // Round-trip verification before we touch the original.
    let roundtrip = decrypt_blob(&fs::read(&blob_path)?)?;
    if hex::encode(Sha256::digest(&roundtrip)) != sha256 {
        let _ = fs::remove_file(&blob_path);
        bail!("Quarantine verification failed; original file was not touched");
    }

    let file_name = canonical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    let entry = QuarantineEntry {
        id: id.clone(),
        original_path: display_path(&canonical),
        file_name,
        size: plaintext.len() as i64,
        reason: reason.to_owned(),
        sha256,
        quarantined_at: now_rfc3339(),
        encrypted: true,
    };

    let mut manifest = read_manifest()?;
    manifest.records.push(ManifestRecord {
        entry: entry.clone(),
        blob: blob_name,
        nonce: hex::encode(nonce_bytes),
    });
    if let Err(error) = write_manifest(&manifest) {
        let _ = fs::remove_file(&blob_path);
        return Err(error.context("Cannot update quarantine manifest"));
    }

    if let Err(error) = fs::remove_file(&canonical) {
        // Roll back the manifest and blob; the original stays where it was.
        if let Ok(mut rollback) = read_manifest() {
            rollback.records.retain(|r| r.entry.id != id);
            let _ = write_manifest(&rollback);
        }
        let _ = fs::remove_file(&blob_path);
        bail!("Encrypted copy created but original could not be removed: {error}");
    }

    Ok(QuarantineResult {
        entry,
        success: true,
        message: "File encrypted and moved to local quarantine".to_owned(),
    })
}

/// Decrypt and put a file back. Refuses to overwrite anything at the target.
pub fn restore(id: &str) -> Result<String> {
    let quarantine = quarantine_dir()?;
    let mut manifest = read_manifest()?;
    let index = manifest
        .records
        .iter()
        .position(|record| record.entry.id == id)
        .ok_or_else(|| anyhow!("No quarantine entry with id {id}"))?;
    let record = manifest.records[index].clone();

    let blob_path = quarantine.join(&record.blob);
    let blob = fs::read(&blob_path)
        .with_context(|| format!("Quarantine blob missing: {}", blob_path.display()))?;
    let plaintext = decrypt_blob(&blob)?;

    if hex::encode(Sha256::digest(&plaintext)) != record.entry.sha256 {
        bail!("Integrity check failed — quarantined data was modified");
    }

    let target = PathBuf::from(&record.entry.original_path);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.exists() {
        bail!("Target already exists; refusing to overwrite: {}", target.display());
    }
    fs::write(&target, &plaintext)?;
    fs::remove_file(&blob_path)?;

    manifest.records.remove(index);
    write_manifest(&manifest)?;
    Ok(display_path(&target))
}

/// Permanently delete one quarantined blob and its metadata.
pub fn delete(id: &str) -> Result<()> {
    let quarantine = quarantine_dir()?;
    let mut manifest = read_manifest()?;
    let index = manifest
        .records
        .iter()
        .position(|record| record.entry.id == id)
        .ok_or_else(|| anyhow!("No quarantine entry with id {id}"))?;
    let record = manifest.records.remove(index);
    write_manifest(&manifest)?;

    let blob_path = quarantine.join(&record.blob);
    if blob_path.exists() {
        fs::remove_file(&blob_path)?;
    }
    Ok(())
}

fn display_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}
