mod common;
use common::{hash, Fixture, HOST, ORIGIN};
use rust_mirror::{
    selection::{self, Config, Selection},
    signatures::VerificationResult,
    ErrorKind,
};
use std::{fs, sync::Mutex};
const MANIFEST: &[u8] = include_bytes!("fixtures/openpgp/channel-rust-1.40.0.toml");
const SIGNATURE: &[u8] = include_bytes!("fixtures/openpgp/channel-rust-1.40.0.toml.asc");
fn config(allow: bool) -> Config {
    Config {
        schema: 1,
        retention: None,
        network: None,
        rustup_version: "1.28.2".into(),
        max_download_bytes: 10 * 1024 * 1024 * 1024,
        selections: vec![Selection {
            name: "signed".into(),
            toolchain: "1.40.0".into(),
            hosts: vec![HOST.into()],
            profile: "minimal".into(),
            components: vec![],
            targets: vec![],
            allow_unsigned_manifest: allow,
        }],
    }
}
fn source() -> Fixture {
    let mut f = Fixture::new();
    let path = format!("{ORIGIN}dist/channel-rust-1.40.0.toml");
    f.files.insert(path.clone(), MANIFEST.into());
    f.files
        .insert(format!("{path}.sha256"), hash(MANIFEST).into_bytes());
    f.files.insert(format!("{path}.asc"), SIGNATURE.into());
    f
}
#[test]
fn signed_plan_records_evidence_and_preserves_original_bytes() {
    let t = tempfile::tempdir().unwrap();
    let plan = selection::resolve(&config(false), "signed", &source()).unwrap();
    assert_eq!(
        plan.plan.verification.as_ref().unwrap().result,
        VerificationResult::Verified
    );
    let root = t.path().join("plan");
    plan.save(&root).unwrap();
    assert_eq!(fs::read(root.join("manifest.toml")).unwrap(), MANIFEST);
    assert_eq!(fs::read(root.join("manifest.asc")).unwrap(), SIGNATURE);
    assert_eq!(selection::load_plan(&root).unwrap().plan, plan.plan);
}
#[test]
fn missing_signature_refuses_before_parsing_or_trusting_forged_hashes_and_opt_out_is_recorded() {
    let mut f = source();
    let path = format!("{ORIGIN}dist/channel-rust-1.40.0.toml.asc");
    f.files.remove(&path);
    let error = selection::resolve(&config(false), "signed", &f)
        .err()
        .unwrap();
    assert_eq!(
        rust_mirror::error_kind(error.as_ref()),
        ErrorKind::Signature
    );
    let unsigned = selection::resolve(&config(true), "signed", &f).unwrap();
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("unsigned");
    unsigned.save(&root).unwrap();
    assert!(!root.join("manifest.asc").exists());
    assert!(unsigned.plan.selection.allow_unsigned_manifest);
    assert_eq!(
        unsigned.plan.verification.as_ref().unwrap().result,
        VerificationResult::AllowedUnsigned
    );
    assert_eq!(selection::load_plan(&root).unwrap().plan, unsigned.plan);
    for invalid in [Vec::new(), b"malformed".to_vec()] {
        f.files.insert(path.clone(), invalid);
        assert_eq!(
            rust_mirror::error_kind(
                selection::resolve(&config(true), "signed", &f)
                    .err()
                    .unwrap()
                    .as_ref()
            ),
            ErrorKind::Signature
        );
    }
    f.files.insert(path, SIGNATURE.into());
    f.files.insert(
        format!("{ORIGIN}dist/channel-rust-1.40.0.toml"),
        b"not TOML".to_vec(),
    );
    f.files.insert(
        format!("{ORIGIN}dist/channel-rust-1.40.0.toml.sha256"),
        hash(b"not TOML").into_bytes(),
    );
    assert_eq!(
        rust_mirror::error_kind(
            selection::resolve(&config(true), "signed", &f)
                .err()
                .unwrap()
                .as_ref()
        ),
        ErrorKind::Signature
    );
}
struct Recorded {
    f: Fixture,
    urls: Mutex<Vec<String>>,
}
impl rust_mirror::Source for Recorded {
    fn fetch(
        &self,
        url: &str,
        out: &mut dyn std::io::Write,
        limit: u64,
    ) -> rust_mirror::Result<()> {
        self.urls.lock().unwrap().push(url.into());
        rust_mirror::Source::fetch(&self.f, url, out, limit)
    }
}
#[test]
fn old_cache_requires_online_signature_repair_without_mutating_original_or_refreshing_metadata() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("old");
    let mut plan = selection::resolve(&config(false), "signed", &source()).unwrap();
    plan.plan.verification = None;
    plan.save(&root).unwrap();
    fs::remove_file(root.join("manifest.asc")).unwrap();
    let original = fs::read(root.join("plan.toml")).unwrap();
    assert_eq!(
        rust_mirror::error_kind(selection::load_plan(&root).err().unwrap().as_ref()),
        ErrorKind::Signature
    );
    let f = Recorded {
        f: source(),
        urls: Mutex::new(vec![]),
    };
    let repaired = selection::load_plan_with_source(&root, &f).unwrap();
    assert_eq!(
        repaired.plan.verification.unwrap().result,
        VerificationResult::Verified
    );
    assert_eq!(
        *f.urls.lock().unwrap(),
        vec![format!("{ORIGIN}dist/channel-rust-1.40.0.toml.asc")]
    );
    assert_eq!(fs::read(root.join("plan.toml")).unwrap(), original);
    assert!(!root.join("manifest.asc").exists());
    // A present broken sidecar is never replaced with an online good one.
    fs::write(root.join("manifest.asc"), b"bad armor").unwrap();
    f.urls.lock().unwrap().clear();
    assert!(selection::load_plan_with_source(&root, &f).is_err());
    assert!(f.urls.lock().unwrap().is_empty());
}
