//! Offline authentication of Rust channel manifests under a pinned release key.
use crate::{Error, ErrorKind, Result};
use pgp::{
    composed::{Deserializable, DetachedSignature, SignedPublicKey},
    crypto::hash::HashAlgorithm,
    packet::{Packet, PacketParser, RevocationCode, Signature, SignatureType},
    types::{KeyDetails, Tag},
};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

/// Pinned primary fingerprint, independently checked against official Rust sources.
pub const RUST_RELEASE_FINGERPRINT: &str = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE";
/// Compiled-in ASCII-armored release certificate. No keyserver is consulted.
pub const RUST_RELEASE_KEY: &str = include_str!("signatures/rust-release-key.asc");
const ARMOR_LIMIT: usize = 64 * 1024;

/// Recorded authentication outcome; an unsigned result requires an explicit opt-out.
#[non_exhaustive]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationResult {
    /// Original manifest bytes have a valid signature by the pinned certificate.
    Verified,
    /// No signature was supplied and unsigned historical manifests were explicitly allowed.
    AllowedUnsigned,
}

/// Authentication evidence for one original manifest, not a substitute for re-verification.
#[non_exhaustive]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestVerification {
    /// Authentication result.
    pub result: VerificationResult,
    /// Whether the user explicitly permitted missing signatures for this manifest.
    pub allow_unsigned_manifest: bool,
    /// Pinned primary fingerprint, absent for unsigned manifests.
    pub primary_fingerprint: Option<String>,
    /// Fingerprint of the actual signing primary key or subkey.
    pub signer_fingerprint: Option<String>,
    /// Authenticated signature creation time as Unix seconds.
    pub signature_created_at: Option<u64>,
}
fn refusal(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    Error::new(ErrorKind::Signature, message).into()
}
fn key(armor: &[u8], fingerprint: &str) -> Result<SignedPublicKey> {
    if armor.is_empty() || armor.len() > ARMOR_LIMIT {
        return Err(refusal("release key armor is missing or oversized"));
    }
    let (mut keys, _) = SignedPublicKey::from_armor_many(armor)
        .map_err(|_| refusal("malformed release key armor"))?;
    let key = keys
        .next()
        .ok_or_else(|| refusal("missing release key"))?
        .map_err(|_| refusal("malformed release key packets"))?;
    if keys.next().is_some() || hex::encode_upper(key.fingerprint().as_bytes()) != fingerprint {
        return Err(refusal(
            "release key primary fingerprint differs from pinned trust anchor",
        ));
    }
    Ok(key)
}
/// Validate a refreshed release certificate without changing the pinned primary identity.
/// This performs no network access and accepts no alternate trust anchor.
pub fn validate_key(armor: &[u8]) -> Result<()> {
    key(armor, RUST_RELEASE_FINGERPRINT).map(|_| ())
}
fn active(sig: &Signature, at: u64) -> bool {
    sig.created().is_some_and(|t| {
        let created = u64::from(t.as_secs());
        created <= at
            && sig.signature_expiration_time().is_none_or(|d| {
                d.as_secs()
                    .is_none_or(|seconds| seconds == 0 || at < created + u64::from(seconds))
            })
    })
}
fn latest<'a>(signatures: impl Iterator<Item = &'a Signature>, at: u64) -> Result<&'a Signature> {
    signatures
        .filter(|s| active(s, at))
        .max_by_key(|s| s.created())
        .ok_or_else(|| refusal("no valid key binding at manifest signing time"))
}
fn lifetime(created: u64, binding: &Signature, at: u64) -> Result<()> {
    if at < created
        || binding.key_expiration_time().is_some_and(|d| {
            d.as_secs()
                .is_some_and(|seconds| seconds != 0 && at >= created + u64::from(seconds))
        })
    {
        return Err(refusal(
            "release key or subkey was expired or not yet valid at signing time",
        ));
    }
    Ok(())
}
// A compromise (including unspecified/unknown reasons) invalidates all signatures;
// only explicit retirement/supersession preserves signatures predating revocation.
fn revocation_applies(signature: &Signature, at: u64) -> bool {
    !matches!(
        signature.revocation_reason_code(),
        Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired)
    ) || signature
        .created()
        .is_none_or(|t| u64::from(t.as_secs()) <= at)
}
const SHA1_MANIFEST_CUTOFF: u64 = 1_546_300_800; // 2019-01-01 00:00:00 UTC
fn manifest_signature_policy(signature: &Signature, at: u64) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| refusal("system clock is before the Unix epoch"))?
        .as_secs();
    if at > now.saturating_add(24 * 60 * 60) {
        return Err(refusal(
            "manifest signature creation time is more than 24 hours in the future",
        ));
    }
    match signature.hash_alg() {
        Some(HashAlgorithm::Sha224 | HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512) => Ok(()),
        Some(HashAlgorithm::Sha1) if at < SHA1_MANIFEST_CUTOFF => Ok(()),
        _ => Err(refusal("manifest signature hash algorithm is not permitted (SHA-2 required; SHA-1 only before 2019-01-01)")),
    }
}
fn detached_signature(bytes: &[u8]) -> Result<DetachedSignature> {
    const BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
    const END: &str = "-----END PGP SIGNATURE-----";
    let text = std::str::from_utf8(bytes)
        .map_err(|_| refusal("malformed manifest signature armor"))?
        .trim_matches(|c: char| c.is_ascii_whitespace());
    if text.lines().next() != Some(BEGIN)
        || text.lines().last() != Some(END)
        || text.lines().filter(|l| l.trim() == BEGIN).count() != 1
        || text.lines().filter(|l| l.trim() == END).count() != 1
    {
        return Err(refusal("expected exactly one armored manifest signature block with only surrounding whitespace"));
    }
    let mut armor = pgp::armor::Dearmor::with_options(
        Cursor::new(text.as_bytes()),
        pgp::armor::DearmorOptions::new().set_limit(ARMOR_LIMIT),
    );
    armor
        .read_header()
        .map_err(|_| refusal("malformed manifest signature armor"))?;
    if armor.typ != Some(pgp::armor::BlockType::Signature) {
        return Err(refusal("expected manifest signature armor"));
    }
    let mut decoded = Vec::new();
    (&mut armor)
        .take(ARMOR_LIMIT as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| refusal("malformed manifest signature armor"))?;
    if decoded.len() > ARMOR_LIMIT {
        return Err(refusal(
            "decoded manifest signature exceeds verification limits",
        ));
    }
    // Use the unfiltered packet iterator: high-level composition parsing may skip
    // unsupported packets, which would violate our exact-one-packet contract.
    let mut packets = PacketParser::new(Cursor::new(decoded));
    let signature = match packets.next() {
        Some(Ok(Packet::Signature(signature))) => signature,
        _ => return Err(refusal("malformed detached signature packet")),
    };
    if packets.next().is_some() {
        return Err(refusal("expected exactly one detached signature packet"));
    }
    Ok(DetachedSignature::new(signature))
}
/// Authenticate original manifest bytes with the compiled-in Rust release certificate.
/// An explicit opt-out permits only a missing signature, never an invalid present signature.
pub fn verify(
    manifest: &[u8],
    signature: &[u8],
    allow_unsigned_manifest: bool,
) -> Result<ManifestVerification> {
    verify_with_key(
        manifest,
        signature,
        allow_unsigned_manifest,
        RUST_RELEASE_KEY.as_bytes(),
    )
}
/// Authenticate with a refreshed copy of the same pinned primary certificate.
/// No network access or external programs are used; a different primary key is refused.
pub fn verify_with_key(
    manifest: &[u8],
    signature: &[u8],
    allow_unsigned_manifest: bool,
    armor: &[u8],
) -> Result<ManifestVerification> {
    verify_pinned(
        manifest,
        signature,
        allow_unsigned_manifest,
        armor,
        RUST_RELEASE_FINGERPRINT,
    )
}
fn verify_pinned(
    manifest: &[u8],
    signature: &[u8],
    allow_unsigned_manifest: bool,
    armor: &[u8],
    fingerprint: &str,
) -> Result<ManifestVerification> {
    let key = key(armor, fingerprint)?;
    if signature.is_empty() {
        if !allow_unsigned_manifest {
            return Err(refusal("missing manifest .asc; for unsigned historical data set allow_unsigned_manifest = true in the selection and recreate the plan; fetch, assemble and publish use the recorded policy"));
        }
        crate::events::unsigned_manifest(manifest)?;
        return Ok(ManifestVerification {
            result: VerificationResult::AllowedUnsigned,
            allow_unsigned_manifest,
            primary_fingerprint: None,
            signer_fingerprint: None,
            signature_created_at: None,
        });
    }
    if signature.len() > ARMOR_LIMIT || manifest.len() > 4 * 1024 * 1024 {
        return Err(refusal(
            "manifest or armored signature exceeds verification limits",
        ));
    }
    let sig = detached_signature(signature)?;
    if sig.signature.typ() != Some(SignatureType::Binary) {
        return Err(refusal(
            "expected exactly one binary detached manifest signature",
        ));
    }
    let at = u64::from(
        sig.signature
            .created()
            .ok_or_else(|| refusal("manifest signature has no authenticated creation time"))?
            .as_secs(),
    );
    manifest_signature_policy(&sig.signature, at)?;
    let primary = &key.primary_key;
    if key
        .details
        .revocation_signatures
        .iter()
        .any(|s| revocation_applies(s, at) && s.verify_key(primary).is_ok())
    {
        return Err(refusal(
            "release primary key is revoked under manifest signature policy",
        ));
    }
    let certifications = key.details.users.iter().flat_map(|u| {
        u.signatures
            .iter()
            .filter(|s| s.verify_certification(primary, Tag::UserId, &u.id).is_ok())
    });
    let direct = key
        .details
        .direct_signatures
        .iter()
        .filter(|s| s.verify_key(primary).is_ok());
    let binding = latest(certifications.chain(direct), at)?;
    lifetime(u64::from(primary.created_at().as_secs()), binding, at)?;
    let signer = if sig.verify(primary, manifest).is_ok() {
        if !binding.key_flags().sign() {
            return Err(refusal("primary key is not authorized to sign manifests"));
        }
        hex::encode_upper(primary.fingerprint().as_bytes())
    } else {
        let sub = key
            .public_subkeys
            .iter()
            .find(|s| sig.verify(&s.key, manifest).is_ok())
            .ok_or_else(|| {
                refusal("manifest signature is invalid or made by a different signer")
            })?;
        if sub.signatures.iter().any(|s| {
            s.typ() == Some(SignatureType::SubkeyRevocation)
                && revocation_applies(s, at)
                && s.verify_subkey_binding(primary, &sub.key).is_ok()
        }) {
            return Err(refusal(
                "release signing subkey is revoked under manifest signature policy",
            ));
        }
        let binding = latest(
            sub.signatures.iter().filter(|s| {
                s.typ() == Some(SignatureType::SubkeyBinding)
                    && s.verify_subkey_binding(primary, &sub.key).is_ok()
            }),
            at,
        )?;
        if !binding.key_flags().sign() {
            return Err(refusal("subkey is not authorized to sign manifests"));
        }
        binding
            .embedded_signature()
            .filter(|cross| active(cross, at))
            .ok_or_else(|| refusal("missing signing subkey cross-certification"))?
            .verify_primary_key_binding(&sub.key, primary)
            .map_err(|_| refusal("invalid signing subkey cross-certification"))?;
        lifetime(u64::from(sub.key.created_at().as_secs()), binding, at)?;
        hex::encode_upper(sub.key.fingerprint().as_bytes())
    };
    Ok(ManifestVerification {
        result: VerificationResult::Verified,
        allow_unsigned_manifest,
        primary_fingerprint: Some(fingerprint.into()),
        signer_fingerprint: Some(signer),
        signature_created_at: Some(at),
    })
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
mod tests {
    use super::*;
    const MANIFEST: &[u8] = include_bytes!("../tests/fixtures/openpgp/channel-rust-1.10.0.toml");
    const SIGNATURE: &[u8] =
        include_bytes!("../tests/fixtures/openpgp/channel-rust-1.10.0.toml.asc");
    #[test]
    fn real_rust_manifest_verifies_and_mutation_missing_and_wrong_key_refuse() {
        let evidence = verify(MANIFEST, SIGNATURE, false).unwrap();
        assert_eq!(evidence.result, VerificationResult::Verified);
        assert_eq!(
            evidence.primary_fingerprint.as_deref(),
            Some(RUST_RELEASE_FINGERPRINT)
        );
        assert!(evidence.signature_created_at.is_some());
        let mut tampered = MANIFEST.to_vec();
        tampered[0] ^= 1;
        assert!(verify(&tampered, SIGNATURE, false).is_err());
        assert!(verify(MANIFEST, b"not armor", true).is_err());
        assert!(verify(MANIFEST, &[], false).is_err());
        assert_eq!(
            verify(MANIFEST, &[], true).unwrap().result,
            VerificationResult::AllowedUnsigned
        );
        assert!(verify_pinned(
            MANIFEST,
            SIGNATURE,
            false,
            RUST_RELEASE_KEY.as_bytes(),
            &"0".repeat(40)
        )
        .is_err());
        // Refreshing armor headers preserves the actual primary identity.
        let refreshed = RUST_RELEASE_KEY.replacen(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: refreshed same-key copy",
            1,
        );
        assert!(verify_with_key(MANIFEST, SIGNATURE, false, refreshed.as_bytes()).is_ok());
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use pgp::{
        composed::SignedSecretKey,
        crypto::hash::HashAlgorithm,
        packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData},
        types::{ExpirationDuration, Password, Timestamp},
    };
    fn config(secret: &SignedSecretKey, kind: SignatureType, at: u32) -> SignatureConfig {
        let mut cfg =
            SignatureConfig::v4(kind, secret.primary_key.algorithm(), HashAlgorithm::Sha512);
        cfg.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                at,
            )))
            .unwrap(),
        );
        cfg
    }
    fn material() -> (SignedSecretKey, SignedPublicKey, Vec<u8>, u32) {
        // Publicly distributed upstream test material, never a production key.
        let (secret, _) = SignedSecretKey::from_armor_single(
            include_bytes!("../tests/fixtures/openpgp/alice-test-secret.asc").as_slice(),
        )
        .unwrap();
        let public = secret.to_public_key();
        let at = secret.primary_key.created_at().as_secs() + 10;
        let signature = config(&secret, SignatureType::Binary, at)
            .sign(
                &secret.primary_key,
                &Password::empty(),
                b"manifest".as_slice(),
            )
            .unwrap();
        (
            secret,
            public,
            DetachedSignature::new(signature)
                .to_armored_bytes(Default::default())
                .unwrap(),
            at,
        )
    }
    fn check(public: &SignedPublicKey, signature: &[u8]) -> Result<ManifestVerification> {
        verify_pinned(
            b"manifest",
            signature,
            false,
            &public.to_armored_bytes(Default::default()).unwrap(),
            &hex::encode_upper(public.fingerprint().as_bytes()),
        )
    }
    #[test]
    fn valid_signature_from_a_revoked_primary_is_refused() {
        let (secret, mut public, signature, at) = material();
        check(&public, &signature).unwrap();
        public.details.revocation_signatures.push(
            config(&secret, SignatureType::KeyRevocation, at - 1)
                .sign_key(&secret.primary_key, &Password::empty(), &public.primary_key)
                .unwrap(),
        );
        let error = check(&public, &signature).unwrap_err();
        assert_eq!(crate::error_kind(error.as_ref()), ErrorKind::Signature);
        assert!(error.to_string().contains("revoked"));
    }
    #[test]
    fn expired_primary_refused_and_same_primary_expiry_refresh_accepted() {
        let (secret, mut public, signature, at) = material();
        let created = secret.primary_key.created_at().as_secs();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        flags.set_certify(true);
        let mut binding = config(&secret, SignatureType::CertPositive, created + 1);
        binding
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap());
        binding.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::try_from(std::time::Duration::from_secs(2)).unwrap(),
            ))
            .unwrap(),
        );
        let certification = binding
            .sign_certification(
                &secret.primary_key,
                &public.primary_key,
                &Password::empty(),
                Tag::UserId,
                &public.details.users[0].id,
            )
            .unwrap();
        for user in &mut public.details.users {
            user.signatures.clear();
        }
        public.details.direct_signatures.clear();
        public.details.users[0].signatures.push(certification);
        assert!(check(&public, &signature)
            .unwrap_err()
            .to_string()
            .contains("expired"));
        let mut refreshed = config(&secret, SignatureType::CertPositive, at - 1);
        refreshed
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        let certification = refreshed
            .sign_certification(
                &secret.primary_key,
                &public.primary_key,
                &Password::empty(),
                Tag::UserId,
                &public.details.users[0].id,
            )
            .unwrap();
        public.details.users[0].signatures.push(certification);
        check(&public, &signature).unwrap();
        assert!(validate_key(&public.to_armored_bytes(Default::default()).unwrap()).is_err());
    }
    #[test]
    fn signing_subkey_expiry_revocation_and_cross_certification_are_enforced() {
        let (secret, mut public, _, at) = material();
        let (bob, _) = SignedSecretKey::from_armor_single(
            include_bytes!("../tests/fixtures/openpgp/bob-test-secret.asc").as_slice(),
        )
        .unwrap();
        let primary = &secret.primary_key;
        let material = &bob.primary_key;
        let sub = pgp::packet::PublicSubkey::new(
            primary.version(),
            primary.algorithm(),
            Timestamp::from_secs(primary.created_at().as_secs() + 1),
            None,
            material.public_params().clone(),
        )
        .unwrap();
        let signing =
            pgp::packet::SecretSubkey::new(sub.clone(), material.secret_params().clone()).unwrap();
        let signature = config(&secret, SignatureType::Binary, at)
            .sign(&signing, &Password::empty(), b"manifest".as_slice())
            .unwrap();
        let signature = DetachedSignature::new(signature)
            .to_armored_bytes(Default::default())
            .unwrap();
        let cross = config(&secret, SignatureType::KeyBinding, at - 2)
            .sign_primary_key_binding(&signing, &sub, &Password::empty(), &public.primary_key)
            .unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut cfg = config(&secret, SignatureType::SubkeyBinding, at - 1);
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(cross))).unwrap());
        let binding = cfg
            .clone()
            .sign_subkey_binding(primary, &public.primary_key, &Password::empty(), &sub)
            .unwrap();
        public.public_subkeys.clear();
        public
            .public_subkeys
            .push(pgp::composed::SignedPublicSubKey::new(
                sub.clone(),
                vec![binding.clone()],
            ));
        assert_eq!(
            check(&public, &signature).unwrap().signer_fingerprint,
            Some(hex::encode_upper(sub.fingerprint().as_bytes()))
        );
        let revocation = config(&secret, SignatureType::SubkeyRevocation, at - 1)
            .sign_subkey_binding(primary, &public.primary_key, &Password::empty(), &sub)
            .unwrap();
        public.public_subkeys[0].signatures.push(revocation);
        assert!(check(&public, &signature)
            .unwrap_err()
            .to_string()
            .contains("revoked"));
        cfg.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::try_from(std::time::Duration::from_secs(2)).unwrap(),
            ))
            .unwrap(),
        );
        let expired = cfg
            .sign_subkey_binding(primary, &public.primary_key, &Password::empty(), &sub)
            .unwrap();
        public.public_subkeys[0].signatures = vec![expired];
        assert!(check(&public, &signature)
            .unwrap_err()
            .to_string()
            .contains("expired"));
        public.public_subkeys[0].signatures = vec![binding];
        let mut tampered = signature.clone();
        let pos = tampered.iter().position(|c| *c == b'\n').unwrap() + 3;
        tampered[pos] = b'!';
        assert!(check(&public, &tampered).is_err());
        assert!(verify(b"manifest", &signature, true).is_err());
        assert!(verify_with_key(
            b"manifest",
            &[],
            true,
            &public.to_armored_bytes(Default::default()).unwrap()
        )
        .is_err());
    }
    fn revocation_config(
        secret: &SignedSecretKey,
        kind: SignatureType,
        at: u32,
        reason: Option<pgp::packet::RevocationCode>,
    ) -> SignatureConfig {
        let mut cfg = config(secret, kind, at);
        if let Some(reason) = reason {
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::RevocationReason(
                    reason,
                    pgp::bytes::Bytes::new(),
                ))
                .unwrap(),
            );
        }
        cfg
    }
    fn sub_material() -> (
        SignedSecretKey,
        SignedPublicKey,
        pgp::packet::SecretSubkey,
        Vec<u8>,
        u32,
    ) {
        let (secret, mut public, _, at) = material();
        let (bob, _) = SignedSecretKey::from_armor_single(
            include_bytes!("../tests/fixtures/openpgp/bob-test-secret.asc").as_slice(),
        )
        .unwrap();
        let sub = pgp::packet::PublicSubkey::new(
            secret.primary_key.version(),
            secret.primary_key.algorithm(),
            Timestamp::from_secs(secret.primary_key.created_at().as_secs() + 1),
            None,
            bob.primary_key.public_params().clone(),
        )
        .unwrap();
        let signing =
            pgp::packet::SecretSubkey::new(sub.clone(), bob.primary_key.secret_params().clone())
                .unwrap();
        let sig = config(&secret, SignatureType::Binary, at)
            .sign(&signing, &Password::empty(), b"manifest".as_slice())
            .unwrap();
        let cross = config(&secret, SignatureType::KeyBinding, at - 2)
            .sign_primary_key_binding(&signing, &sub, &Password::empty(), &public.primary_key)
            .unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut cfg = config(&secret, SignatureType::SubkeyBinding, at - 1);
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(cross))).unwrap());
        let binding = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                &public.primary_key,
                &Password::empty(),
                &sub,
            )
            .unwrap();
        public.public_subkeys = vec![pgp::composed::SignedPublicSubKey::new(sub, vec![binding])];
        (
            secret,
            public,
            signing,
            DetachedSignature::new(sig)
                .to_armored_bytes(Default::default())
                .unwrap(),
            at,
        )
    }
    #[test]
    fn compromise_missing_and_unknown_revocations_refuse_backdated_primary_and_subkey_signatures() {
        use pgp::packet::RevocationCode::*;
        for reason in [None, Some(NoReason), Some(KeyCompromised), Some(Other(99))] {
            let (secret, mut public, signature, at) = material();
            public.details.revocation_signatures.push(
                revocation_config(&secret, SignatureType::KeyRevocation, at + 1, reason)
                    .sign_key(&secret.primary_key, &Password::empty(), &public.primary_key)
                    .unwrap(),
            );
            assert!(
                check(&public, &signature)
                    .unwrap_err()
                    .to_string()
                    .contains("revoked"),
                "primary {reason:?}"
            );
            let (secret, mut public, _, signature, at) = sub_material();
            let rev = revocation_config(&secret, SignatureType::SubkeyRevocation, at + 1, reason)
                .sign_subkey_binding(
                    &secret.primary_key,
                    &public.primary_key,
                    &Password::empty(),
                    &public.public_subkeys[0].key,
                )
                .unwrap();
            public.public_subkeys[0].signatures.push(rev);
            assert!(
                check(&public, &signature)
                    .unwrap_err()
                    .to_string()
                    .contains("revoked"),
                "subkey {reason:?}"
            );
        }
    }
    #[test]
    fn superseded_and_retired_revocations_preserve_only_older_primary_and_subkey_signatures() {
        use pgp::packet::RevocationCode::*;
        for reason in [KeySuperseded, KeyRetired] {
            for (offset, accepted) in [(1, true), (0, false), (-1, false)] {
                let (secret, mut public, signature, at) = material();
                let when = at.checked_add_signed(offset).unwrap();
                public.details.revocation_signatures.push(
                    revocation_config(&secret, SignatureType::KeyRevocation, when, Some(reason))
                        .sign_key(&secret.primary_key, &Password::empty(), &public.primary_key)
                        .unwrap(),
                );
                assert_eq!(
                    check(&public, &signature).is_ok(),
                    accepted,
                    "primary {reason:?}"
                );
                let (secret, mut public, _, signature, at) = sub_material();
                let rev = revocation_config(
                    &secret,
                    SignatureType::SubkeyRevocation,
                    at.checked_add_signed(offset).unwrap(),
                    Some(reason),
                )
                .sign_subkey_binding(
                    &secret.primary_key,
                    &public.primary_key,
                    &Password::empty(),
                    &public.public_subkeys[0].key,
                )
                .unwrap();
                public.public_subkeys[0].signatures.push(rev);
                assert_eq!(
                    check(&public, &signature).is_ok(),
                    accepted,
                    "subkey {reason:?}"
                );
            }
        }
    }
    fn without_key_expiry(secret: &SignedSecretKey, public: &mut SignedPublicKey) {
        let mut cfg = config(
            secret,
            SignatureType::CertPositive,
            secret.primary_key.created_at().as_secs() + 1,
        );
        // SHA-1 key certifications remain allowed independently of the manifest policy.
        cfg.hash_alg =
            if secret.primary_key.algorithm() == pgp::crypto::public_key::PublicKeyAlgorithm::RSA {
                HashAlgorithm::Sha1
            } else {
                HashAlgorithm::Sha512
            };
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        flags.set_certify(true);
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        let sig = cfg
            .sign_certification(
                &secret.primary_key,
                &public.primary_key,
                &Password::empty(),
                Tag::UserId,
                &public.details.users[0].id,
            )
            .unwrap();
        public.details.direct_signatures.clear();
        for user in &mut public.details.users {
            user.signatures.clear();
        }
        public.details.users[0].signatures.push(sig);
    }
    fn rsa_material() -> (SignedSecretKey, SignedPublicKey, pgp::packet::SecretSubkey) {
        let (mut secret, _) = SignedSecretKey::from_armor_single(
            include_bytes!("../tests/fixtures/openpgp/rsa-test-secret.asc").as_slice(),
        )
        .unwrap();
        let original = &secret.primary_key;
        let primary = pgp::packet::PublicKey::new(
            original.version(),
            original.algorithm(),
            Timestamp::from_secs(1_400_000_000),
            None,
            original.public_params().clone(),
        )
        .unwrap();
        secret.primary_key =
            pgp::packet::SecretKey::new(primary, original.secret_params().clone()).unwrap();
        let mut public = secret.to_public_key();
        without_key_expiry(&secret, &mut public);
        let material = &secret.secret_subkeys[0].key;
        let sub = pgp::packet::PublicSubkey::new(
            secret.primary_key.version(),
            secret.primary_key.algorithm(),
            Timestamp::from_secs(1_400_000_001),
            None,
            material.public_params().clone(),
        )
        .unwrap();
        let signing =
            pgp::packet::SecretSubkey::new(sub.clone(), material.secret_params().clone()).unwrap();
        let cross = config(&secret, SignatureType::KeyBinding, 1_400_000_002)
            .sign_primary_key_binding(&signing, &sub, &Password::empty(), &public.primary_key)
            .unwrap();
        let mut cfg = config(&secret, SignatureType::SubkeyBinding, 1_400_000_003);
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(cross))).unwrap());
        let binding = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                &public.primary_key,
                &Password::empty(),
                &sub,
            )
            .unwrap();
        public.public_subkeys = vec![pgp::composed::SignedPublicSubKey::new(sub, vec![binding])];
        (secret, public, signing)
    }
    #[test]
    fn manifest_hash_policy_covers_primary_subkey_and_historical_sha1_cutoff() {
        for sub in [false, true] {
            let (secret, public, subkey) = rsa_material();
            for (hash, at, accepted) in [
                (HashAlgorithm::Sha224, 1_600_000_000, true),
                (HashAlgorithm::Sha256, 1_600_000_000, true),
                (HashAlgorithm::Sha384, 1_600_000_000, true),
                (HashAlgorithm::Sha512, 1_600_000_000, true),
                (HashAlgorithm::Sha1, 1_546_300_799, true),
                (HashAlgorithm::Sha1, 1_546_300_800, false),
                (HashAlgorithm::Sha1, 1_600_000_000, false),
                (HashAlgorithm::Md5, 1_500_000_000, false),
                (HashAlgorithm::Ripemd160, 1_500_000_000, false),
                (HashAlgorithm::Sha3_256, 1_600_000_000, false),
            ] {
                let mut cfg = config(&secret, SignatureType::Binary, at);
                cfg.hash_alg = hash;
                let sig = if sub {
                    cfg.sign(&subkey, &Password::empty(), b"manifest".as_slice())
                } else {
                    cfg.sign(
                        &secret.primary_key,
                        &Password::empty(),
                        b"manifest".as_slice(),
                    )
                }
                .unwrap();
                let armor = DetachedSignature::new(sig)
                    .to_armored_bytes(Default::default())
                    .unwrap();
                let result = check(&public, &armor);
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "subkey={sub}, {hash:?} at {at}: {result:?}"
                );
                if accepted {
                    let expected = if sub {
                        subkey.fingerprint()
                    } else {
                        public.primary_key.fingerprint()
                    };
                    assert_eq!(
                        result.unwrap().signer_fingerprint,
                        Some(hex::encode_upper(expected.as_bytes()))
                    );
                } else {
                    assert!(result.unwrap_err().to_string().contains("hash"));
                }
            }
        }
    }
    #[test]
    fn real_historical_fixtures_match_hash_cutoff_and_still_verify() {
        for (manifest, signature) in [
            (
                include_bytes!("../tests/fixtures/openpgp/channel-rust-1.10.0.toml").as_slice(),
                include_bytes!("../tests/fixtures/openpgp/channel-rust-1.10.0.toml.asc").as_slice(),
            ),
            (
                include_bytes!("../tests/fixtures/openpgp/channel-rust-1.40.0.toml").as_slice(),
                include_bytes!("../tests/fixtures/openpgp/channel-rust-1.40.0.toml.asc").as_slice(),
            ),
        ] {
            let (sig, _) = DetachedSignature::from_armor_single(signature).unwrap();
            eprintln!(
                "real fixture: {:?}, {}",
                sig.signature.hash_alg(),
                sig.signature.created().unwrap().as_secs()
            );
            if sig.signature.hash_alg() == Some(HashAlgorithm::Sha1) {
                assert!(sig.signature.created().unwrap().as_secs() < 1_546_300_800);
            }
            verify(manifest, signature, false).unwrap();
        }
    }
    #[test]
    fn signature_envelope_refuses_concatenation_junk_and_multiple_packets() {
        let (_, public, signature, _) = material();
        let (sig, _) = DetachedSignature::from_armor_single(signature.as_slice()).unwrap();
        let mut packets = Vec::new();
        pgp::armor::write(
            &vec![sig.signature.clone(), sig.signature],
            pgp::armor::BlockType::Signature,
            &mut packets,
            None,
            true,
        )
        .unwrap();
        for invalid in [
            [signature.as_slice(), signature.as_slice()].concat(),
            [signature.as_slice(), b"trailing junk"].concat(),
            [b"leading junk".as_slice(), signature.as_slice()].concat(),
            packets,
        ] {
            assert!(check(&public, &invalid).is_err());
        }
        check(
            &public,
            &[b" \r\n\t".as_slice(), signature.as_slice(), b" \n"].concat(),
        )
        .unwrap();
    }
    #[test]
    fn future_dated_manifest_signature_is_refused() {
        let (secret, mut public, _, _) = material();
        without_key_expiry(&secret, &mut public);
        let sig = config(&secret, SignatureType::Binary, 3_976_142_400)
            .sign(
                &secret.primary_key,
                &Password::empty(),
                b"manifest".as_slice(),
            )
            .unwrap();
        let sig = DetachedSignature::new(sig)
            .to_armored_bytes(Default::default())
            .unwrap();
        assert!(check(&public, &sig)
            .unwrap_err()
            .to_string()
            .contains("24 hours"));
    }
    #[test]
    fn missing_signature_points_to_recorded_selection_policy() {
        let error = verify(b"manifest", &[], false).unwrap_err().to_string();
        assert!(error.contains("allow_unsigned_manifest = true"), "{error}");
        assert!(!error.contains("--allow-unsigned-manifest"), "{error}");
    }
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
