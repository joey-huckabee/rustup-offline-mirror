//! Explicit, shared cryptographic provider; never inherit a process-wide default.
use std::sync::Arc;

// Rustls deprecated ring's helper because ring lacks post-quantum key exchange.
// Owner decision (2026-12-13): keep ring explicitly, avoiding a new C-based
// aws-lc-rs dependency pending a provider decision. Trust and verification do not change.
#[allow(deprecated)]
pub(crate) fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
