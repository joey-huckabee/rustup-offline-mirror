//! Offline authentication of Rust channel manifests under a pinned release key.
use crate::{Error, ErrorKind, Result};
mod verification;
use verification::{refusal, ARMOR_LIMIT};
pub use verification::{
    validate_key, ManifestVerification, VerificationResult, RUST_RELEASE_FINGERPRINT,
    RUST_RELEASE_KEY,
};

/// Authenticate original manifest bytes with the compiled-in Rust release certificate.
/// An explicit opt-out permits only a missing signature, never an invalid present signature.
pub fn verify(
    manifest: &[u8],
    signature: &[u8],
    allow_unsigned_manifest: bool,
) -> Result<ManifestVerification> {
    let evidence = verification::verify(manifest, signature, allow_unsigned_manifest)?;
    report_unsigned(manifest, evidence)
}
/// Authenticate with a refreshed copy of the same pinned primary certificate.
/// No network access or external programs are used; a different primary key is refused.
pub fn verify_with_key(
    manifest: &[u8],
    signature: &[u8],
    allow_unsigned_manifest: bool,
    armor: &[u8],
) -> Result<ManifestVerification> {
    let evidence =
        verification::verify_with_key(manifest, signature, allow_unsigned_manifest, armor)?;
    report_unsigned(manifest, evidence)
}
fn report_unsigned(
    manifest: &[u8],
    evidence: ManifestVerification,
) -> Result<ManifestVerification> {
    if evidence.result == VerificationResult::AllowedUnsigned {
        crate::events::unsigned_manifest(manifest)?;
    }
    Ok(evidence)
}

pub(crate) fn invalid(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    refusal(message)
}
/// Fetch only the matching sidecar from the fixed official origin and authenticate
/// before returning it. Opt-out permits HTTP 404 only, never transport failures or
/// malformed present signatures. Verification itself never makes requests.
pub(crate) fn fetch(
    source: &(impl crate::Source + ?Sized),
    path: &str,
    manifest: &[u8],
    allow: bool,
) -> Result<Vec<u8>> {
    crate::safe_path(path)?;
    let mut signature = Vec::new();
    match source.fetch(
        &format!("{}{path}.asc", crate::ORIGIN),
        &mut signature,
        ARMOR_LIMIT as u64,
    ) {
        Ok(()) if signature.is_empty() => return Err(refusal("empty manifest signature armor")),
        Ok(()) => {}
        Err(error)
            if error
                .downcast_ref::<Error>()
                .filter(|e| e.kind == ErrorKind::Network)
                .and_then(|e| e.report.as_ref())
                .and_then(|r| r.get("status"))
                .and_then(toml::Value::as_integer)
                == Some(404) =>
        {
            signature.clear();
        }
        Err(error) => return Err(error),
    }
    verify(manifest, &signature, allow)?;
    Ok(signature)
}

#[cfg(test)]
mod transport_policy_tests {
    use super::*;
    struct Fails(ErrorKind, i64);
    impl crate::Source for Fails {
        fn fetch(&self, _: &str, _: &mut dyn std::io::Write, _: u64) -> Result<()> {
            let mut error = Error::new(self.0, "fixture transport refusal");
            error.report = Some(
                toml::Value::try_from(std::collections::BTreeMap::from([("status", self.1)]))
                    .unwrap(),
            );
            Err(error.into())
        }
    }
    #[test]
    fn unsigned_policy_never_masks_auth_tls_or_other_transport_failures() {
        let manifest = b"unsigned fixture";
        assert!(fetch(
            &Fails(ErrorKind::Network, 404),
            "dist/channel-rust-1.10.0.toml",
            manifest,
            true
        )
        .unwrap()
        .is_empty());
        for (kind, status) in [
            (ErrorKind::Auth, 404),
            (ErrorKind::Tls, 404),
            (ErrorKind::Network, 500),
        ] {
            let error = fetch(
                &Fails(kind, status),
                "dist/channel-rust-1.10.0.toml",
                manifest,
                true,
            )
            .unwrap_err();
            assert_eq!(crate::error_kind(error.as_ref()), kind);
        }
    }
}
