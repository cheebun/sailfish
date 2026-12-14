//! sailfish — self-hostable pull-through accelerator for container registries.
//!
//! The behaviour is specified rule by rule in SPEC.md; comments cite the rule
//! IDs (`A5`, `C4`, …) and every rule has a test named after it.

pub mod accesslog;
pub mod app;
pub mod auth;
pub mod cache;
pub mod config;
pub mod defaults;
pub mod log;
pub mod metrics;
pub mod reference;
pub mod routes;
pub mod server;
pub mod startup;
pub mod upstream;
pub mod util;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Install the TLS crypto provider (ring) for reqwest's rustls once per process.
pub fn init_crypto() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // ring, not aws-lc-rs: it cross-compiles for all six image platforms
        // without cmake. Its provider lacks post-quantum key exchange, which
        // registries do not require.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
