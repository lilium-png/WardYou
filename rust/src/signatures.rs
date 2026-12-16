//! Fully local signature store.
//!
//! Built-in records ship with the binary. Users can append their own
//! `SHA256 <space> name` lines to `<appdata>/WardYou/signatures.txt`;
//! nothing is ever fetched from the network.

use crate::models::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashRecord {
    pub name: String,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
pub struct MarkerHit {
    pub label: String,
    pub severity: Severity,
}

pub struct SignatureDb {
    hashes: HashMap<String, HashRecord>,
    markers: Vec<(Vec<u8>, String, Severity)>,
}

impl SignatureDb {
    /// Build the database from embedded rules plus the optional local file.
    pub fn builtin() -> Self {
        let mut hashes = HashMap::new();

        // The EICAR test string is the industry-standard, harmless sample
        // every engine must detect. Its SHA-256 is stable and public.
        hashes.insert(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".to_owned(),
            HashRecord {
                name: "EICAR standard antivirus test file".to_owned(),
                severity: Severity::Critical,
            },
        );

        // Text markers are matched case-insensitively against the first
        // sampled bytes of a file. Each one is a weak signal on its own.
        let markers: Vec<(Vec<u8>, String, Severity)> = vec![
            (
                b"eicar-standard-antivirus-test-file".to_vec(),
                "EICAR test marker".to_owned(),
                Severity::Critical,
            ),
            (
                b"powershell -enc ".to_vec(),
                "Encoded PowerShell invocation".to_owned(),
                Severity::High,
            ),
            (
                b"frombase64string".to_vec(),
                "Base64 payload decoding".to_owned(),
                Severity::High,
            ),
            (
                b"createremotethread".to_vec(),
                "Remote thread injection API".to_owned(),
                Severity::High,
            ),
            (
                b"writeprocessmemory".to_vec(),
                "Process memory write API".to_owned(),
                Severity::High,
            ),
            (
                b"virtualallocex".to_vec(),
                "Remote memory allocation API".to_owned(),
                Severity::Medium,
            ),
            (
                b"isdebuggerpresent".to_vec(),
                "Anti-debug check".to_owned(),
                Severity::Low,
            ),
            (
                b"software\\microsoft\\windows\\currentversion\\run".to_vec(),
                "Registry autorun persistence string".to_owned(),
                Severity::Medium,
            ),
        ];

        let mut db = Self { hashes, markers };
        db.load_local_file();
        db
    }

    fn load_local_file(&mut self) {
        let Some(dirs) = crate::state::CORE.dirs.get() else {
            return;
        };
        let path: &Path = &dirs.signature_file;
        let Ok(contents) = fs::read_to_string(path) else {
            return; // missing or unreadable file is not an error
        };

        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
                continue;
            };
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.hashes.insert(
                    hash.to_ascii_lowercase(),
                    HashRecord {
                        name: name.trim().to_owned(),
                        severity: Severity::Critical,
                    },
                );
            }
        }
    }

    pub fn len(&self) -> usize {
        self.hashes.len() + self.markers.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn match_hash(&self, sha256_hex: &str) -> Option<&HashRecord> {
        self.hashes.get(&sha256_hex.to_ascii_lowercase())
    }

    /// Case-insensitive substring scan of the sampled bytes.
    pub fn scan_markers(&self, bytes: &[u8]) -> Vec<MarkerHit> {
        let lowered: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
        self.markers
            .iter()
            .filter(|(needle, _, _)| contains_bytes(&lowered, needle))
            .map(|(_, label, severity)| MarkerHit {
                label: label.clone(),
                severity: *severity,
            })
            .collect()
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eicar_hash_is_known() {
        let db = SignatureDb::builtin();
        assert!(db
            .match_hash("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F")
            .is_some());
    }

    #[test]
    fn markers_are_case_insensitive() {
        let db = SignatureDb::builtin();
        let hits = db.scan_markers(b"Invoke Powershell -ENC AAAA");
        assert!(hits.iter().any(|h| h.label.contains("PowerShell")));
    }
}
