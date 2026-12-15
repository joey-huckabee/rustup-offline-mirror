# rust-mirror 0.6.2 publication — 2026-12-15

## Immutable publication and known archive limit

Owner-authorized [release PR #105](https://github.com/rustcommons/rust-mirror/pull/105)
was merged at `ced1805c4e9e376026352b0ee79c6c909c760c3f`, the source of tag
`v0.6.2`. The changelog's 2026-12-14 release-preparation date is unchanged.
The [GitHub Release](https://github.com/rustcommons/rust-mirror/releases/tag/v0.6.2)
was published at **2026-12-15T05:34:35Z**, with ten assets, not a draft or prerelease.
This is the first release with OpenPGP-signed `SHA256SUMS.asc`.

[Trusted Publishing run 49309006733](https://github.com/rustcommons/rust-mirror/actions/runs/49309006733)
**failed overall**: gate, all five builds, crate/SBOM, checksum collection,
attestation signing, crates.io publication and GitHub release succeeded; musl and
Windows publication verification passed. GNU public binary verification also
passed, but its following registry payload step failed at 05:35:49 UTC with
`unexpected registry payload paths`. Its docs.rs and fresh registry-install
steps were consequently skipped. Do not describe that run as wholly green.

The published crate contains **49 regular members**, including one unintended,
harmless documentation file, `tests/corpus/README.md`. Cargo interprets unanchored
`README.md`, `CHANGELOG.md` and `LICENSE` include entries at every directory depth.
The CI audit checked tracked bytes but lacked an exact path set; the post-publish
checker allowed only the root README. This was an audit-policy disagreement,
not checksum corruption or an extra executable. The owner directed **no yank**.
The original published archive, tag, release notes and assets remain unchanged.

Future packages anchor all root include patterns and use the same exact path
allowlist in CI and registry checks. The corrected package list has **48 members**
and omits the nested README. For the immutable published commit above only, the
shared policy permits the single historical extra and still compares its bytes
against that commit. It grants no exception to later commits, other nested docs,
changed bytes, duplicate paths or a dirty/wrong VCS identity. Tests reproduce the
old CI acceptance, prove both checks now refuse a new nested README, exercise
Cargo's actual include semantics, and bound the historical exception.

## Registry, docs.rs and fresh installation

crates.io metadata, its sparse-index entry, the downloaded registry crate and the
GitHub `.crate` asset agree on SHA-256:

`217b6c05055ddb61c0739b8a493aa63ad75ff692c560a9d56c12644da1a1af28`

A read-only check with the corrected `verify_registry_release.py --tag v0.6.2`
passed: not yanked, exact source/VCS, normalized manifest/dependencies, all intended
paths plus the documented historical file, and every original byte equal to the
tag. This is a new bounded manual check, not a successful rerun of the original
GNU publication leg.

On 2026-12-15, the [docs.rs status endpoint](https://docs.rs/crate/rust-mirror/0.6.2/status.json)
returned HTTP 200 and `doc_status: true`; the
[API page](https://docs.rs/rust-mirror/0.6.2/rust_mirror/) returned HTTP 200.
A separate local `cargo install rust-mirror --version =0.6.2 --locked` uses new
Cargo home, target and install directories, without the checkout as a package
source. Its version and protocol-1 hello checks are recorded in the accompanying
[JSON evidence](publication-0.6.2.json). This replaces the missing install evidence,
not the historical CI outcome.

## Public cryptographic and native verification

The owner reported a local GOODSIG with signing subkey
`248DFD639B75D1EFF2A87289D7C7DE7BBCCF35EC` and primary
`B281C3010A76A11737B4D066C7396F6EA7647CC6`. An independent local download of all
ten release assets rechecked the same signature with the production verifier
in a temporary public-only keyring, and verified every one of the seven
SHA256SUMS entries. The committed public key, primary pin and revocation/expiry
rules were unchanged. GitHub's published asset digests also match local hashes.

[Public-download run 49472432267](https://github.com/rustcommons/rust-mirror/actions/runs/49472432267)
completed **successfully on GNU, musl and Windows**. Its saved reports verify
checksums, exact source/signer attestations, attached bundle/store equality,
CycloneDX bindings and notes before native execution. GNU reports maximum GLIBC
2.17, musl no dynamic interpreter/needed libraries, and Windows no external CRT
imports. Every binary reports 0.6.2 and protocol 1. This separate public asset
verification does not itself run the registry payload/docs.rs/install checks.
The download workflow's default is advanced to `v0.6.2` in this publication PR.

The JSON evidence records exact asset digests and the three hosted reports.
No signing secret, tag, registry version or release asset is modified here.
