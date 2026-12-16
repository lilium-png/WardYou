//! Локальные правила разрешения/одобрения файлов.
//!
//! Хранятся в `%APPDATA%\WardYou\allowlist.json`. Никакой сети: правила
//! создаёт только пользователь через UI и читает только сканер.

use crate::models::{new_id, now_rfc3339, AllowReason, AllowRule, AllowScope};
use crate::state::CORE;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
struct AllowStore {
    version: u32,
    rules: Vec<AllowRule>,
}

impl Default for AllowStore {
    fn default() -> Self {
        Self {
            version: 1,
            rules: Vec::new(),
        }
    }
}

fn store_path() -> Result<PathBuf> {
    CORE.dirs
        .get()
        .map(|dirs| dirs.allowlist.clone())
        .ok_or_else(|| anyhow::anyhow!("Engine is not initialized"))
}

fn read() -> Result<AllowStore> {
    let path = store_path()?;
    if !path.exists() {
        return Ok(AllowStore::default());
    }
    let text = fs::read_to_string(&path)
        .with_context(|| format!("Cannot read allowlist: {}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(AllowStore::default());
    }
    serde_json::from_str(&text)
        .with_context(|| format!("Allowlist is corrupt: {}", path.display()))
}

fn write(store: &AllowStore) -> Result<()> {
    let path = store_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(store)?;
    // Атомарная замена с учётом того, что Windows не перезаписывает
    // существующий файл через rename.
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, text)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    fs::rename(&temp, &path)?;
    Ok(())
}

pub fn load() -> Vec<AllowRule> {
    read().map(|store| store.rules).unwrap_or_default()
}

/// Правила, загруженные один раз за сканирование (чтобы не читать JSON
/// на каждый файл).
pub struct AllowRules {
    rules: Vec<AllowRule>,
}

impl AllowRules {
    pub fn load() -> Self {
        Self { rules: load() }
    }

    /// True, если файл разрешён по хешу или по пути.
    pub fn matches(&self, sha256: &str, path: &str) -> bool {
        let path = normalize_path(path);
        self.rules.iter().any(|rule| {
            (!rule.sha256.is_empty() && rule.sha256.eq_ignore_ascii_case(sha256))
                || (!rule.path.is_empty() && normalize_path(&rule.path) == path)
        })
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

pub fn add(
    sha256: String,
    path: String,
    reason: AllowReason,
    note: String,
) -> Result<AllowRule> {
    let sha = sha256.trim().to_ascii_lowercase();
    if !sha.is_empty()
        && (sha.len() != 64 || !sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        bail!("SHA-256 must contain exactly 64 hexadecimal characters");
    }
    let path = path.trim().to_owned();
    if sha.is_empty() && path.is_empty() {
        bail!("An allow rule needs either a SHA-256 hash or a path");
    }

    let scope = if sha.is_empty() {
        AllowScope::Path
    } else {
        AllowScope::Hash
    };
    let file_name = Path::new(&path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut store = read()?;
    if let Some(existing) = store.rules.iter_mut().find(|rule| {
        rule.sha256.eq_ignore_ascii_case(&sha) && normalize_path(&rule.path) == normalize_path(&path)
    }) {
        existing.reason = reason;
        existing.note = note;
        existing.created_at = now_rfc3339();
        let updated = existing.clone();
        write(&store)?;
        return Ok(updated);
    }

    let rule = AllowRule {
        id: new_id(),
        scope,
        reason,
        sha256: sha,
        path,
        file_name,
        note,
        created_at: now_rfc3339(),
    };
    store.rules.push(rule.clone());
    write(&store)?;
    Ok(rule)
}

pub fn remove(id: &str) -> Result<()> {
    let mut store = read()?;
    let before = store.rules.len();
    store.rules.retain(|rule| rule.id != id);
    if store.rules.len() == before {
        bail!("No allow rule with id {id}");
    }
    write(&store)
}

#[allow(dead_code)]
pub fn clear() -> Result<()> {
    write(&AllowStore::default())
}

fn normalize_path(value: &str) -> String {
    value.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_is_case_insensitive() {
        assert_eq!(
            normalize_path("C:/Users/Bob/Downloads/a.exe"),
            normalize_path(r"c:\users\bob\downloads\a.exe\")
        );
    }
}
