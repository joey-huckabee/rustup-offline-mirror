// Compile the production verification core privately so synthetic trust-anchor
// tests need no public alternate-key API. Fixture material stays checkout-only.
use rust_mirror::{Error, ErrorKind, Result};
#[path = "../src/signatures/verification.rs"]
mod verification;
use pgp::{
    composed::{Deserializable, DetachedSignature, SignedPublicKey},
    packet::SignatureType,
    types::{KeyDetails, Tag},
};
use verification::*;

mod tests {
    use super::*;
    const MANIFEST: &[u8] = include_bytes!("fixtures/openpgp/channel-rust-1.10.0.toml");
    const SIGNATURE: &[u8] = include_bytes!("fixtures/openpgp/channel-rust-1.10.0.toml.asc");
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
            include_bytes!("fixtures/openpgp/alice-test-secret.asc").as_slice(),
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
        assert_eq!(
            rust_mirror::error_kind(error.as_ref()),
            ErrorKind::Signature
        );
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
            include_bytes!("fixtures/openpgp/bob-test-secret.asc").as_slice(),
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
            include_bytes!("fixtures/openpgp/bob-test-secret.asc").as_slice(),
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
            include_bytes!("fixtures/openpgp/rsa-test-secret.asc").as_slice(),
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
                include_bytes!("fixtures/openpgp/channel-rust-1.10.0.toml").as_slice(),
                include_bytes!("fixtures/openpgp/channel-rust-1.10.0.toml.asc").as_slice(),
            ),
            (
                include_bytes!("fixtures/openpgp/channel-rust-1.40.0.toml").as_slice(),
                include_bytes!("fixtures/openpgp/channel-rust-1.40.0.toml.asc").as_slice(),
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
