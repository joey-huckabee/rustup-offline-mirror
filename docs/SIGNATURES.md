# Rust manifest signatures

rust-mirror 0.7.0 introduces strict toolchain manifest authentication. See the
[0.7.0 release notes](releases/v0.7.0.md#upgrade) for CLI and library migration.

Every Rust toolchain channel manifest is authenticated before its component hashes
are trusted. Verification uses rPGP in process, without GnuPG, a keyserver, shell
commands or network access during verification. The matching `.asc` is fetched
from the same fixed `https://static.rust-lang.org/` origin as the manifest.
Original manifest and signature bytes are retained beside one another in output.
Component archives are bound by the authenticated manifest's SHA-256 entries;
archive `.asc` files are not separately fetched or verified. Rustup bootstrap
installers, crates.io index entries and release-discovery metadata are outside
this OpenPGP guarantee. Their existing TLS/checksum protections still apply.

## Pinned trust anchor

The compiled-in [certificate](../src/signatures/rust-release-key.asc) has primary
fingerprint `108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE`. On 2026-12-14 we checked
identical 5,326-byte armor at three independently hosted official source locations:

- [Rust distribution key](https://static.rust-lang.org/rust-key.gpg.ascii).
- [Rustup's pinned embedded copy](https://raw.githubusercontent.com/rust-lang/rustup/bb60b1e89cc01a682dd16f2854329030938d3fe3/src/rust-key.pgp.ascii).
- [Archived Rust website copy](https://raw.githubusercontent.com/rust-lang/prev.rust-lang.org/3c8d24f62264c5dd1bd8cb4acc29c2fa2bbc678e/rust-key.gpg.ascii).

All copies have SHA-256
`e54b09a439647e006b4831eec9785cbaaf3e07ab371c3a6ee6a68e1bdb9fbc6b`.
The parser computes the primary fingerprint; it does not trust an armor header.
A refreshed certificate can add bindings, extend expiry or add subkeys only under
this same primary identity. A different primary key requires a new release.
There is no arbitrary key override in the CLI or configuration.

Verification requires exactly one ASCII-armored signature block, with only ASCII
whitespace around it, containing exactly one binary detached signature packet.
Concatenated blocks, extra packets, and leading/trailing non-whitespace are refused;
accepted sidecar bytes are still retained unchanged. An authenticated creation time
is required and must be no more than 24 hours ahead of the current system clock.

Manifest signatures permit SHA-224, SHA-256, SHA-384 and SHA-512. SHA-1 is permitted
only when the authenticated creation time is **before 2019-01-01 00:00:00 UTC**.
MD5, RIPEMD-160 and every other algorithm are refused. This manifest rule does not
reject SHA-1 self-signatures inside the pinned certificate. The checked-in real
Rust 1.10.0 fixture uses SHA-1 at Unix time 1467687571 (2016-07-05 UTC); Rust 1.40.0
uses SHA-512 at 1576769007 (2019-12-19 UTC). Both verify under this policy; those two
fixtures do not qualify every historical channel.

Primary self-certifications and signing-subkey bindings must be valid at signing
time. Signing capability, subkey cross-certification, key/subkey creation and expiry
are checked. A key that expired after signing can still verify historical data.
Authenticated primary or signing-subkey revocations with no reason, compromise,
or an unknown reason apply **at all times**, including to backdated signatures.
Only explicit superseded or retired revocations are time-bounded: signatures made
strictly before that revocation remain eligible. Signatures at or after such a
revocation are refused. Missing revocation dates are treated conservatively.

This is not a real-time revocation or freshness service: the compiled certificate
bounds knowledge of revocations. It does not prevent replay of a legitimately
signed old manifest. Original dated metadata remains the historical cohort's proof.

## Explicit historical opt-out

Strict verification is the default. Missing, empty, malformed, tampered or
wrong-signer signatures are hard refusals, with typed error kind `signature` in
library and protocol-1 events results. Authentication failures never fall back to
unsigned mode. Transport, TLS and authentication failures fetching a sidecar also
never mean unsigned. Only an absent sidecar (HTTP 404) may be explicitly allowed.

For an old unsigned channel, set `allow_unsigned_manifest = true` in its
`[[selections]]` table, or pass `--allow-unsigned-manifest` to `list`, `plan`,
`sync` or legacy `fetch-toolchain`. The flag applies to the command's selections.
The policy and per-manifest `verification` evidence appear in previews, saved
plans and inventories. Each manifest actually accepted unsigned also emits an
`unsigned_manifest` warning event and a plain stderr warning in either CLI mode.
Repeated checks of identical manifest bytes within one invocation produce one
warning, identified by SHA-256; see [EVENTS.md](EVENTS.md#unsigned-manifest-warnings).
Fetch, assemble and publish use the saved policy rather than accepting this flag.
Evidence records `verified` or `allowed_unsigned`, the
policy, primary and actual signer fingerprints, and authenticated creation time
(Unix seconds). Unsigned evidence has no signer or creation time. No dummy `.asc`
is produced. A present invalid signature is refused even with the opt-out.

`fetch`, `assemble` and `publish` cannot take a policy override: they honor the
recorded selection/inventory policy. Start a newly reviewed plan to change it.
Fetch and sync preserve the frozen unsigned outcome rather than silently
upgrading the same plan from today's metadata.

## Old caches and mirrors

Pre-feature plans and inventories have no verification evidence. They are never
trusted merely because a saved checksum or a claimed verification result matches.
They are reconstructed and authenticated against original bytes.

Online fetch/resume can re-fetch a missing cached `.asc` from its original official
manifest path; online CLI assembly can repair missing sidecars into private
storage for the new generation. It does not rewrite previous inputs. Claimed old
signature hashes and lengths must still match. Present invalid sidecars are never
replaced. Missing moving/numeric alias signatures are recovered only from the
matching authenticated dated manifest, never from today's moving channel.

Online assembly accepts selected schema-2 and collection schema-3 mirrors. Legacy
schema-1 snapshots must instead be recreated in a fresh output using
`fetch-toolchain` or the selection workflow; assembly does not accept schema 1.

Completed fetch/sync outputs are reverified without rewriting their original
inventories. If an already-completed output lacks sidecars, use online assembly
to produce a repaired generation instead of modifying its original proof.

Offline `load_plan`/`assemble` and publication cannot repair missing signatures.
They refuse unless the explicit unsigned policy is already recorded. A new
verified generation must be assembled online before publication of an old mirror
without sidecars. The native Rust publisher re-verifies local manifest bytes before remote
writes. Legacy stdlib Python HTTP proof helpers do not implement OpenPGP; use the
Rust publisher for authenticated publication. Evidence is diagnostic, not permission to skip cryptographic verification.

## Upgrade and dependencies

The 0.7.0 API adds policy/evidence fields to public `Options`, `Selection`,
`Plan`, `Catalog`, `Snapshot`, `SelectionSnapshot`, collection `ToolchainRecord`
and sync `SelectionStatus`. Downstream struct literals must initialize the new
fields; exhaustive `ErrorKind` matches must handle `Signature`, and `EventKind`
matches must accommodate the new `Warning` variant. New authentication
result/evidence types are non-exhaustive. Old schema-1/2/3 data can be read with
the migration above; new evidence fields are not readable by older strict readers.
No patch compatibility is claimed. Derived evidence is excluded from resume plan
identity; the opt-out and original metadata hashes remain identity inputs.

The feature uses crates.io pgp 0.23 with default features disabled. Both locks
pin pgp 0.23.0, rsa 0.10.0 and crypto-bigint 0.7.12. Advisory, bans, license and
source checks require no new exceptions. See the [dependency inventory](evals/2026-12-14-openpgp-dependencies.md)
for the exact versions and the two mandatory transitive additions compared with
the accepted prototype. Feature PR #104 and its package/warning follow-up #109
passed repository review and were merged before release preparation.

OpenPGP test vectors, private test keys and full historical manifests remain in
the repository only. The 0.7.0 package uses anchored root/src/example includes
and excludes `tests/fixtures/openpgp`; the shared CI/registry allowlist agrees.
