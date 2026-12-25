# rust-mirror 0.7.0 publication — 2026-12-25

## Immutable publication and interrupted first attempt

Owner-authorized release PR #111 merged at
`dedfc60994cbcbd6ac4cfe713055f4990f3d794d`, the source of tag `v0.7.0`.
The [GitHub Release](https://github.com/rustcommons/rust-mirror/releases/tag/v0.7.0)
was published at 2026-12-25T02:00:13Z with ten assets, not a draft.

[Trusted Publishing run 51697627149](https://github.com/rustcommons/rust-mirror/actions/runs/51697627149)
succeeded on attempt 2. Attempt 1 lost the macOS arm64 runner; that build was
cancelled and collector/sign/publish/release/verification jobs were skipped.
The owner reran failed jobs. The completed chain passed gate, all five builds,
crate/SBOM, the single checksum collector, attestations, protected-environment
publication, draft-first ten-asset release and GNU/musl/Windows verification.
The initial runner interruption remains part of the record.

## Registry, documentation and clean installation

A separate read-only `verify_registry_release.py --tag v0.7.0` check passed:
crates.io metadata, sparse index and downloaded archive agree, the version is
not yanked, the clean VCS identity matches the tag, normalized manifest/dependencies
match, and every allowed payload byte matches tagged source. SHA-256:

`0f9ea090a1340919c5dbacb8153c4131950088fe08b294c26e0c55021e9b8519`

The shared exact payload policy excludes tests/fixtures/openpgp and test secret
keys. The coordinator independently confirmed their absence and equality of the
crate checksum with SHA256SUMS. The 0.6.2 nested-README exception is not applied
to this release.

[docs.rs status](https://docs.rs/crate/rust-mirror/0.7.0/status.json) returned
HTTP 200 and `doc_status: true`; the [API page](https://docs.rs/rust-mirror/0.7.0/rust_mirror/)
returned HTTP 200 on 2026-12-25.

The successful [GNU verify job](https://github.com/rustcommons/rust-mirror/actions/runs/51697627149/job/159838088455)
used a fresh Cargo home and install root, ran
`cargo install rust-mirror --version =0.7.0 --locked` from crates.io, and installed
the executable at 02:03:26 UTC. Its version assertion and protocol-1 JSON hello
assertion passed. This is hosted clean-install evidence, not a claimed additional
local install. [Machine-readable evidence](publication-0.7.0.json) records the
registry result, docs status, published assets and job identity.

## Cryptographic and native verification

The coordinator reported GOODSIG using signing subkey
`248DFD639B75D1EFF2A87289D7C7DE7BBCCF35EC`, pinned release primary
`B281C3010A76A11737B4D066C7396F6EA7647CC6`. All three successful hosted publication
verify legs independently ran the maintained public-download verifier, covering
checksums, exact source/signer attestations, bundle/store equality, SBOM bindings
and native execution. These release signatures are separate from the compiled
Rust toolchain manifest trust anchor ending FA1BE5FE.

This publication-record PR advances all public-download defaults to v0.7.0 and
runs that workflow again against the already-published release. Its run result
is linked in the PR before review. No immutable notes, source tag, registry
archive, asset, signing key or verifier policy is changed. Existing target,
revocation/freshness, dependency and reproducibility limits remain as documented
in the versioned release notes.
