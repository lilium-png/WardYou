//! WardYou core — local-only scanning, auditing and quarantine engine.
//!
//! No module in this crate performs network I/O. The Flutter application is a
//! pure presentation layer; every security decision is made here.

mod allowlist;
mod api;
mod audit;
mod entropy;
mod frb_generated;
mod models;
mod quarantine;
mod scanner;
mod signatures;
mod state;

pub use api::*;
pub use models::*;

#[cfg(test)]
mod tests {
    #[test]
    fn engine_has_no_network_surface() {
        // Documentation guard: this crate intentionally depends only on local
        // crates. Keep this test as a reminder when adding dependencies.
        let manifest = include_str!("../Cargo.toml");
        for forbidden in ["reqwest", "ureq", "hyper", "tokio-tungstenite", "aws-sdk"] {
            assert!(!manifest.contains(forbidden), "network crate added: {forbidden}");
        }
    }
}
